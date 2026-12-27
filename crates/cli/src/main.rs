//! rghidra command-line interface.

mod debugger;
mod gdb;
mod live;
mod native;
mod script;
mod trace;

use rghidra::analysis::{Analysis, BlockEnd, XrefKind};
use rghidra::arch::x86::lift;
use rghidra::decompiler::Decompiler;
use rghidra::loader::{self, LoadOptions};
use rghidra::program::{Arch, Program};
use rghidra::project::Project;
use rghidra::util::hex_dump_line;
use rghidra::Addr;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

const USAGE: &str = "\
rghidra - a small Ghidra-like reverse engineering tool (x86 / x86-64, ELF / PE / raw)

USAGE:
    rghidra [OPTIONS] <FILE> [COMMAND [ARGS...]]

With no COMMAND an interactive shell is started.

COMMANDS:
    info                         program summary
    sections                     memory blocks
    symbols [FILTER]             symbol table
    imports                      imported functions
    exports                      exported symbols
    functions [FILTER]           discovered functions
    strings [MINLEN]             defined strings
    disasm <ADDR> [COUNT]        disassemble COUNT instructions (default 32)
    listing <FUNC|ADDR>          annotated listing of a function
    decompile <FUNC|ADDR|all>    pseudo-C
    types [filter]               data types from debug info and the project
    pcode <FUNC|ADDR>            p-code (intermediate representation)
    cfg <FUNC|ADDR>              control-flow graph in Graphviz dot format
    xrefs <ADDR>                 references to an address
    calls <FUNC|ADDR>            call graph edges of a function
    hexdump <ADDR> [LEN]         raw bytes
    search <PATTERN>             hex bytes ('48 8b ?? 05') or \"text\"
    rename <ADDR> <NAME>         rename a function/label (saved in FILE.rgproj)
    comment <ADDR> <TEXT>        set a comment (empty text removes it)
    classes [FILTER]             C++ classes, their bases and virtual methods
    asm <ADDR> <CODE>            assemble over instructions ('mov eax, 1; ret')
    patch <ADDR> <HEX>           overwrite bytes
    csource <FUNC>               decompiled C with declarations, to edit
    compile <FUNC> <FILE.c> [replace|jump|bytes <OUT>]
    hook <ADDR> <CODE>           jump from ADDR into CODE and back
    redirect <IMPORT> <CODE>     run CODE instead of an imported function
    reimport <IMPORT> <DLL> [F]  take an imported function from another DLL
    unpatch <ADDR|IMPORT>        drop the patch that covers ADDR, or restore IMPORT
    patches                      list the patched bytes
    export <OUT>                 write a patched copy of the file
    script <FILE.rhai> [ARGS]    run a script
    analyze [NAME]               static analyzers (security, entropy, crypto, imports,
                                 danger, strings, antidebug, metrics)
    coverage [ARGS]              RUN the program and report which code executed
    trace [ARGS]                 RUN the program and log its library calls
    gui                          graphical code browser (native window)

OPTIONS:
    --raw <x86|x64>              load as raw binary for the given architecture
    --base <ADDR>                base address for raw binaries (default 0)
    --project <PATH>             project file (default: FILE.rgproj)
    --no-project                 do not load/save a project file
    -h, --help                   show this help

`rghidra gui` with no FILE opens a file chooser.

ADDR may be a hex address (0x401000 / 401000), a symbol or function name, or 'entry'.
";

/// The group of patches that replaced an import, named with or without its DLL.
fn import_label(name: &str) -> String {
    format!("import:{}", name.split_once('!').map_or(name, |n| n.1))
}

struct Session {
    path: PathBuf,
    opts: LoadOptions,
    prog: Program,
    an: Analysis,
    project: Project,
    use_project: bool,
    /// Project entries that no longer apply.
    warnings: Vec<String>,
}

impl Session {
    /// A session without a program, standing in while a script owns the real one.
    fn empty() -> Session {
        Session {
            path: PathBuf::new(),
            opts: LoadOptions::default(),
            prog: Program::new("", rghidra::program::Format::Raw, Arch::X86_64),
            an: Analysis::default(),
            project: Project::default(),
            use_project: false,
            warnings: Vec::new(),
        }
    }

    /// Change bytes, keep them in the project and re-analyze.
    fn patch_bytes(&mut self, a: Addr, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() || !self.prog.memory.write(a, bytes) {
            return Err(format!("no initialized bytes at {}", self.prog.format_addr(a)));
        }
        self.project.set_patch(a, bytes);
        self.commit().map_err(|e| e.0)
    }

    fn patch_asm(&mut self, a: Addr, code: &str) -> Result<usize, String> {
        let bytes = rghidra::patch::assemble(&self.prog, &self.an, a, code)?;
        self.patch_bytes(a, &bytes)?;
        Ok(bytes.len())
    }

    /// Send execution at `a` through the user's code and back.
    fn hook(&mut self, a: Addr, code: &str) -> Result<rghidra::patch::Hook, String> {
        let hook = rghidra::patch::hook(&self.prog, &self.an, &self.project.patches, a, code)?;
        self.apply_hook("hook", hook)
    }

    fn redirect(&mut self, name: &str, code: &str) -> Result<rghidra::patch::Hook, String> {
        let hook = rghidra::patch::redirect_import(&self.prog, &self.an, &self.project.patches, name, code)?;
        self.apply_hook(&import_label(name), hook)
    }

    fn reimport(&mut self, name: &str, dll: &str, new_name: Option<&str>) -> Result<rghidra::patch::Hook, String> {
        let hook = rghidra::patch::reimport(&self.prog, &self.an, &self.project.patches, name, dll, new_name)?;
        self.apply_hook(&import_label(name), hook)
    }

    /// Put compiled code over its function, or apart with a jump to it.
    fn place(&mut self, c: &rghidra::recompile::Compiled, apart: bool) -> Result<rghidra::patch::Hook, String> {
        let hook = if apart {
            rghidra::recompile::place_apart(&self.prog, &self.an, &self.project.patches, c)?
        } else {
            rghidra::recompile::replace_in_place(&self.prog, &self.an, c)?
        };
        self.apply_hook("code", hook)
    }

    fn apply_hook(&mut self, label: &str, hook: rghidra::patch::Hook) -> Result<rghidra::patch::Hook, String> {
        for (at, bytes) in hook.writes.iter().chain(&hook.keep) {
            self.project.set_patch(*at, bytes);
        }
        self.project.add_group(label, &hook.writes);
        self.commit().map_err(|e| e.0)?;
        Ok(hook)
    }

    fn unpatch(&mut self, a: Addr) -> Result<(), String> {
        if !self.project.revert_patch(a) {
            return Err(format!("nothing is patched at {}", self.prog.format_addr(a)));
        }
        self.commit().map_err(|e| e.0)
    }

    /// Undo what was done to an import.
    fn restore_import(&mut self, name: &str) -> Result<(), String> {
        if !self.project.revert_group(&import_label(name)) {
            return Err(format!("'{}' has not been replaced", name));
        }
        self.commit().map_err(|e| e.0)
    }

    /// Write the file with the patches applied. Never overwrites a file.
    fn export_patched(&self, out: &Path) -> Result<(), String> {
        let original = std::fs::read(&self.path).map_err(|e| format!("cannot read {}: {}", self.path.display(), e))?;
        let data = rghidra::patch::patched_file(&self.prog, &original, &self.project.patches)?;
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(out).map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => format!("{} exists already; choose another name", out.display()),
            _ => format!("cannot create {}: {}", out.display(), e),
        })?;
        file.write_all(&data).map_err(|e| format!("cannot write {}: {}", out.display(), e))
    }

    fn findings(&self, only: Option<&str>) -> Result<Vec<rghidra::analyzers::Finding>, String> {
        use rghidra::analyzers::{run, Input, ANALYZERS};
        if let Some(name) = only {
            if !ANALYZERS.iter().any(|a| a.name == name) {
                return Err(format!("no analyzer '{}'", name));
            }
        }
        let raw = std::fs::read(&self.path).map_err(|e| format!("cannot read {}: {}", self.path.display(), e))?;
        Ok(run(&Input { prog: &self.prog, an: &self.an, raw: &raw }, only))
    }

    fn analyze(&self, only: Option<&str>) -> Result<(), String> {
        let found = self.findings(only)?;
        for a in rghidra::analyzers::ANALYZERS {
            let mine: Vec<_> = found.iter().filter(|f| f.analyzer == a.name).collect();
            if mine.is_empty() {
                continue;
            }
            println!("== {} ({})", a.title, a.name);
            for f in mine {
                let at = f.addr.map(|x| self.prog.format_addr(x)).unwrap_or_default();
                println!("  {:<7}  {:<10} {}", f.severity.name(), at, f.text);
            }
        }
        println!("{} finding(s)", found.len());
        Ok(())
    }

    fn dynamic(&self, kind: trace::Kind, args: &[String]) -> Result<(), String> {
        let plan = trace::plan(kind, &self.path, &self.prog, &self.an, &args.join(" "))?;
        let report = trace::run(plan, std::time::Duration::from_secs(60), &Default::default())?;
        for c in &report.calls {
            println!("  {}  {}", self.prog.format_addr(c.site), c.text);
        }
        for (a, name, run, all) in report.functions.iter().filter(|f| f.2 > 0) {
            println!("  {}  {:>4}/{:<4} {}", self.prog.format_addr(*a), run, all, name);
        }
        println!("{}", report.summary());
        Ok(())
    }

    fn classes(&self, filter: Option<&str>) {
        let p = &self.prog;
        let shown: Vec<_> = p.classes.iter().filter(|c| filter.is_none_or(|f| c.name.contains(f))).collect();
        for c in &shown {
            let bases = if c.bases.is_empty() { String::new() } else { format!(" : {}", c.bases.join(", ")) };
            println!("class {}{}", c.name, bases);
            for t in &c.vtables {
                println!("  vftable {} (offset {:#x})", p.format_addr(t.addr), t.offset);
                for (i, &m) in t.methods.iter().enumerate() {
                    println!("    [{}] {}  {}", i, p.format_addr(m), self.name(m).unwrap_or_default());
                }
            }
        }
        println!("{} class(es)", shown.len());
    }

    /// Run a script file and keep what it changed.
    fn run_script(&mut self, file: &Path, args: &[String]) -> Result<(), String> {
        let source = std::fs::read_to_string(file).map_err(|e| format!("cannot read {}: {}", file.display(), e))?;
        let done = script::run(self, &source, args, 0);
        print!("{}", done.output);
        if done.changed {
            self.commit().map_err(|e| e.0)?;
        }
        done.error.map_or(Ok(()), Err)
    }

    fn open(path: &Path, opts: LoadOptions, proj_path: Option<PathBuf>, use_project: bool) -> rghidra::Result<Session> {
        let mut prog = loader::load_file(path, &opts)?;
        let project = if use_project {
            Project::load(&proj_path.unwrap_or_else(|| Project::sidecar(path)))?
        } else {
            Project::default()
        };
        let warnings = project.apply(&mut prog);
        for w in warnings {
            eprintln!("warning: project: {}", w);
        }
        let an = Analysis::run(&prog);
        Ok(Session { path: path.to_path_buf(), opts, prog, an, project, use_project, warnings: Vec::new() })
    }

    /// Reload and re-analyze after annotations changed.
    fn refresh(&mut self) -> rghidra::Result<()> {
        let mut prog = loader::load_file(&self.path, &self.opts)?;
        self.warnings = self.project.apply(&mut prog);
        self.an = Analysis::run(&prog);
        self.prog = prog;
        Ok(())
    }

    /// Save the project (when it is kept on disk) and re-apply it.
    fn commit(&mut self) -> rghidra::Result<()> {
        if self.use_project {
            self.project.save()?;
        }
        self.refresh()
    }

    fn resolve(&self, s: &str) -> Option<Addr> {
        let s = s.trim();
        if s == "entry" {
            if let Some(e) = self.prog.entry {
                return Some(e);
            }
        }
        if let Some(f) = self.an.functions.values().find(|f| f.name == s) {
            return Some(f.entry);
        }
        if let Some(a) = self.prog.symbols.lookup(s) {
            return Some(a);
        }
        if let Some(i) = self.prog.imports.iter().find(|i| i.name == s) {
            return Some(i.ext_addr);
        }
        for pre in ["FUN_", "LAB_", "DAT_", "PTR_", "thunk_FUN_"] {
            if let Some(h) = s.strip_prefix(pre) {
                if let Ok(a) = u64::from_str_radix(h, 16) {
                    return Some(a);
                }
            }
        }
        let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
        u64::from_str_radix(h, 16).ok()
    }

    /// Like `resolve`, but only for names (never parses a bare hex number).
    fn resolve_name(&self, s: &str) -> Option<Addr> {
        if s.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        if s.starts_with("0x") {
            return None;
        }
        self.resolve(s)
    }

    fn resolve_func(&self, s: &str) -> Result<Addr, String> {
        let a = self.resolve(s).ok_or_else(|| format!("unknown address or name: {}", s))?;
        if self.an.functions.contains_key(&a) {
            return Ok(a);
        }
        self.an
            .function_containing(a)
            .map(|f| f.entry)
            .ok_or_else(|| format!("no function at {}", self.prog.format_addr(a)))
    }

    fn name(&self, a: Addr) -> Option<String> {
        self.an.name_for(&self.prog, a)
    }

    fn fmt_insn(&self, a: Addr) -> Option<String> {
        let insn = self.an.insns.get(&a).cloned().or_else(|| {
            let bytes = self.prog.memory.bytes_from(a);
            rghidra::arch::x86::decode(bytes, a, self.prog.arch.is_64())
        })?;
        Some(insn.format(&|t| self.name(t)))
    }

    fn insn_line(&self, a: Addr) -> (String, u64) {
        let p = &self.prog;
        let insn = self.an.insns.get(&a).cloned().or_else(|| rghidra::arch::x86::decode(p.memory.bytes_from(a), a, p.arch.is_64()));
        match insn {
            Some(i) => {
                let bytes = p.memory.read_bytes(a, i.len as usize).unwrap_or_default();
                let hex: Vec<String> = bytes.iter().take(10).map(|b| format!("{:02x}", b)).collect();
                let mut hs = hex.join(" ");
                if bytes.len() > 10 {
                    hs.push_str("..");
                }
                let mut line = format!("  {}  {:<32} {}", p.format_addr(a), hs, i.format(&|t| self.name(t)));
                if let Some(c) = self.project.comments.get(&a) {
                    while line.len() < 90 {
                        line.push(' ');
                    }
                    line.push_str(&format!("; {}", c));
                }
                (line, i.len as u64)
            }
            None => {
                let b = p.memory.read_u8(a).unwrap_or(0);
                (format!("  {}  {:<32} ??         {:02X}h", p.format_addr(a), format!("{:02x}", b), b), 1)
            }
        }
    }

    fn xref_summary(&self, a: Addr, max: usize) -> String {
        let Some(xs) = self.an.xrefs_to.get(&a) else { return String::new() };
        let mut parts: Vec<String> = xs
            .iter()
            .take(max)
            .map(|x| {
                let who = self.an.function_containing(x.from).map(|f| format!("{}:", f.name)).unwrap_or_default();
                format!("{}{}({})", who, self.prog.format_addr(x.from), x.kind.tag())
            })
            .collect();
        if xs.len() > max {
            parts.push("[more]".into());
        }
        format!("XREF[{}]: {}", xs.len(), parts.join(", "))
    }

    // ------------------------------------------------------------------ commands

    fn info(&self) {
        let p = &self.prog;
        println!("Name:        {}", p.name);
        println!("Format:      {:?}", p.format);
        println!("Arch:        {}", p.arch.name());
        println!("Calling conv:{:?}", p.cc);
        println!("Image base:  {}", p.format_addr(p.image_base));
        if let Some(e) = p.entry {
            println!("Entry:       {}", p.format_addr(e));
        }
        for (k, v) in &p.info {
            println!("{:<13}{}", format!("{}:", k), v);
        }
        println!("Blocks:      {}", p.memory.blocks().len());
        println!("Symbols:     {}", p.symbols.len());
        println!("Imports:     {}", p.imports.len());
        println!("Exports:     {}", p.exports.len());
        println!("Functions:   {}", self.an.functions.len());
        println!("Instructions:{}", self.an.insns.len());
        println!("Strings:     {}", self.an.strings.len());
        let xr: usize = self.an.xrefs_to.values().map(|v| v.len()).sum();
        println!("Xrefs:       {}", xr);
    }

    fn sections(&self) {
        println!("{:<20} {:>16} {:>16} {:>10} {:<4} {}", "NAME", "START", "END", "SIZE", "PERM", "INIT");
        for b in self.prog.memory.blocks() {
            println!(
                "{:<20} {:>16} {:>16} {:>10x} {:<4} {}",
                b.name,
                self.prog.format_addr(b.start),
                self.prog.format_addr(b.end().saturating_sub(1)),
                b.size,
                b.perms(),
                b.initialized
            );
        }
    }

    fn symbols(&self, filter: Option<&str>) {
        for s in self.prog.symbols.iter() {
            if let Some(f) = filter {
                if !s.name.contains(f) {
                    continue;
                }
            }
            println!("{}  {:<9} {}{}", self.prog.format_addr(s.addr), format!("{:?}", s.kind), s.name, if s.user { "  (user)" } else { "" });
        }
    }

    fn imports(&self) {
        for i in &self.prog.imports {
            let slots: Vec<String> = i.slots.iter().map(|s| self.prog.format_addr(*s)).collect();
            println!("{}  {:<24} {:<40} slots: {}", self.prog.format_addr(i.ext_addr), i.library, i.name, slots.join(","));
        }
    }

    fn exports(&self) {
        for e in &self.prog.exports {
            let ord = e.ordinal.map(|o| format!("#{}", o)).unwrap_or_default();
            println!("{}  {:<6} {}", self.prog.format_addr(e.addr), ord, e.name);
        }
    }

    fn functions(&self, filter: Option<&str>) {
        println!("{:<16} {:>7} {:>6} {:>6}  {}", "ENTRY", "SIZE", "BLOCKS", "INSNS", "NAME");
        for f in self.an.functions.values() {
            if let Some(flt) = filter {
                if !f.name.contains(flt) {
                    continue;
                }
            }
            let mut flags = String::new();
            if f.thunk.is_some() {
                flags.push_str(" [thunk]");
            }
            if f.no_return {
                flags.push_str(" [noreturn]");
            }
            if !f.switches.is_empty() {
                flags.push_str(&format!(" [switch x{}]", f.switches.len()));
            }
            println!(
                "{:<16} {:>7} {:>6} {:>6}  {}{}",
                self.prog.format_addr(f.entry),
                f.size(),
                f.blocks.len(),
                f.insn_count(),
                f.name,
                flags
            );
        }
    }

    fn strings(&self, min: usize) {
        for s in self.an.strings.values() {
            if s.value.chars().count() < min {
                continue;
            }
            let refs = self.an.xrefs_to.get(&s.addr).map(|v| v.len()).unwrap_or(0);
            println!(
                "{}  {:<5} {:>3} refs  {}",
                self.prog.format_addr(s.addr),
                if s.wide { "utf16" } else { "ascii" },
                refs,
                s.quoted()
            );
        }
    }

    fn disasm(&self, a: Addr, count: usize) {
        let mut a = a;
        for _ in 0..count {
            if !self.prog.memory.is_mapped(a) {
                break;
            }
            if let Some(n) = self.prog.symbols.name_at(a).map(|s| s.to_string()).or_else(|| self.an.functions.get(&a).map(|f| f.name.clone())) {
                println!("                     {}:", n);
            }
            let (line, len) = self.insn_line(a);
            println!("{}", line);
            a += len;
        }
    }

    fn listing(&self, entry: Addr) {
        let f = &self.an.functions[&entry];
        let d = Decompiler::new(&self.prog, &self.an);
        let sig = d.sig_of(entry, 0);
        let p = &self.prog;
        println!("                     ;************************************************************");
        println!("                     ;  FUNCTION {}", f.name);
        if let Some(t) = f.thunk {
            println!("                     ;  thunk -> {}", self.an.func_name(p, t));
        }
        println!(
                "                     ;  {} params, returns {}{}",
            sig.nregs + sig.nstack,
            if sig.ret_size == 0 { "void".to_string() } else { format!("{} bytes", sig.ret_size) },
            if f.no_return { ", does not return" } else { "" }
        );
        println!("                     ;************************************************************");
        let xs = self.xref_summary(entry, 6);
        println!("                     {:<40} {}", format!("{}:", f.name), xs);
        for (i, b) in f.blocks.values().enumerate() {
            if i > 0 || b.start != entry {
                let lbl = self.name(b.start).unwrap_or_else(|| format!("LAB_{}", p.format_addr(b.start)));
                let xs = self.xref_summary(b.start, 4);
                if b.start != entry && (!xs.is_empty() || self.prog.symbols.name_at(b.start).is_some()) {
                    println!("                     {:<40} {}", format!("{}:", lbl), xs);
                }
            }
            for &a in &b.insns {
                let (line, _) = self.insn_line(a);
                println!("{}", line);
                if let Some(sw) = f.switches.get(&a) {
                    println!("                     ; switch table at {} ({} cases)", p.format_addr(sw.table), sw.targets.len());
                }
            }
            match b.kind {
                BlockEnd::Return | BlockEnd::TailCall(_) | BlockEnd::Halt | BlockEnd::Jump | BlockEnd::Switch | BlockEnd::IndirectJump => {
                    println!()
                }
                _ => {}
            }
        }
    }

    fn decompile(&self, entry: Addr) {
        let d = Decompiler::new(&self.prog, &self.an);
        let t = Instant::now();
        match d.decompile(entry) {
            Ok(s) => {
                println!("// {} @ {} ({:.1?})", self.an.functions[&entry].name, self.prog.format_addr(entry), t.elapsed());
                println!("{}", s);
            }
            Err(e) => println!("// decompilation failed: {}", e),
        }
    }

    fn decompile_all(&self) {
        let d = Decompiler::new(&self.prog, &self.an);
        for f in self.an.functions.values() {
            if f.thunk.is_some() {
                continue;
            }
            let trace = std::env::var_os("RG_TRACE").is_some();
            if trace {
                eprintln!("> {:x} {}", f.entry, f.name);
            }
            let t = Instant::now();
            let r = d.decompile(f.entry);
            if trace && t.elapsed().as_millis() > 200 {
                eprintln!("  slow: {:x} {} {:.1?}", f.entry, f.name, t.elapsed());
            }
            match r {
                Ok(s) => println!("{}", s),
                Err(e) => println!("// {}: decompilation failed: {}\n", f.name, e),
            }
        }
    }

    fn pcode(&self, entry: Addr) {
        let f = &self.an.functions[&entry];
        for b in f.blocks.values() {
            println!("{}:", self.name(b.start).unwrap_or_else(|| format!("LAB_{}", self.prog.format_addr(b.start))));
            for a in &b.insns {
                let insn = &self.an.insns[a];
                println!("  {}  {}", self.prog.format_addr(*a), insn.format(&|t| self.name(t)));
                for op in lift::lift(insn) {
                    println!("        {}", op);
                }
            }
        }
    }

    fn cfg(&self, entry: Addr) {
        let f = &self.an.functions[&entry];
        let p = &self.prog;
        println!("digraph \"{}\" {{", f.name);
        println!("  node [shape=box fontname=\"Consolas\" fontsize=10];");
        for b in f.blocks.values() {
            let mut label = String::new();
            for a in &b.insns {
                let txt = self.fmt_insn(*a).unwrap_or_default();
                label.push_str(&format!("{}  {}\\l", p.format_addr(*a), txt.replace('\\', "\\\\").replace('"', "\\\"")));
            }
            println!("  \"{:x}\" [label=\"{}\"];", b.start, label);
            for (i, s) in b.succs.iter().enumerate() {
                let color = match b.kind {
                    BlockEnd::CondJump if b.succs.len() == 2 => {
                        if i == 0 {
                            " [color=red]"
                        } else {
                            " [color=green]"
                        }
                    }
                    BlockEnd::Switch => " [color=blue]",
                    _ => "",
                };
                println!("  \"{:x}\" -> \"{:x}\"{};", b.start, s, color);
            }
        }
        println!("}}");
    }

    fn xrefs(&self, a: Addr) {
        let p = &self.prog;
        println!("References to {} ({}):", p.format_addr(a), self.name(a).unwrap_or_default());
        match self.an.xrefs_to.get(&a) {
            Some(xs) => {
                for x in xs {
                    let func = self.an.function_containing(x.from).map(|f| f.name.clone()).unwrap_or_else(|| "-".into());
                    let kind = match x.kind {
                        XrefKind::Call => "CALL",
                        XrefKind::Jump => "JUMP",
                        XrefKind::CondJump => "COND",
                        XrefKind::Read => "READ",
                        XrefKind::Write => "WRITE",
                        XrefKind::Data => "DATA",
                    };
                    println!("  {}  {:<5} {:<28} {}", p.format_addr(x.from), kind, func, self.fmt_insn(x.from).unwrap_or_default());
                }
            }
            None => println!("  (none)"),
        }
        if let Some(xs) = self.an.xrefs_from.get(&a) {
            println!("References from {}:", p.format_addr(a));
            for x in xs {
                println!("  -> {} {:?} {}", p.format_addr(x.to), x.kind, self.name(x.to).unwrap_or_default());
            }
        }
    }

    fn calls(&self, entry: Addr) {
        let f = &self.an.functions[&entry];
        println!("{} calls:", f.name);
        for c in &f.calls {
            println!("  {}  {}", self.prog.format_addr(*c), self.an.func_name(&self.prog, *c));
        }
        println!("{} is called by:", f.name);
        let mut callers: Vec<Addr> = self
            .an
            .xrefs_to
            .get(&entry)
            .map(|xs| xs.iter().filter(|x| x.kind == XrefKind::Call).filter_map(|x| self.an.function_containing(x.from)).map(|f| f.entry).collect())
            .unwrap_or_default();
        callers.sort();
        callers.dedup();
        for c in callers {
            println!("  {}  {}", self.prog.format_addr(c), self.an.functions[&c].name);
        }
    }

    fn hexdump(&self, a: Addr, len: usize) {
        let mut off = 0;
        while off < len {
            let n = (len - off).min(16);
            match self.prog.memory.read_bytes(a + off as u64, n) {
                Some(b) => println!("{}", hex_dump_line(a + off as u64, &b)),
                None => {
                    println!("{}  (unmapped)", self.prog.format_addr(a + off as u64));
                    break;
                }
            }
            off += 16;
        }
    }

    fn search(&self, pat: &str) {
        let pat = pat.trim();
        let bytes: Vec<Option<u8>> = if pat.starts_with('"') && pat.ends_with('"') && pat.len() >= 2 {
            pat[1..pat.len() - 1].bytes().map(Some).collect()
        } else {
            let mut v = Vec::new();
            for t in pat.split_whitespace() {
                if t == "??" || t == "?" {
                    v.push(None);
                } else if t.len() % 2 == 0 && t.len() > 2 {
                    for i in (0..t.len()).step_by(2) {
                        match u8::from_str_radix(&t[i..i + 2], 16) {
                            Ok(b) => v.push(Some(b)),
                            Err(_) => {
                                println!("bad byte '{}'", t);
                                return;
                            }
                        }
                    }
                } else {
                    match u8::from_str_radix(t, 16) {
                        Ok(b) => v.push(Some(b)),
                        Err(_) => {
                            println!("bad byte '{}'", t);
                            return;
                        }
                    }
                }
            }
            v
        };
        if bytes.is_empty() {
            println!("empty pattern");
            return;
        }
        let hits = self.prog.memory.search(&bytes);
        for h in hits.iter().take(200) {
            let blk = self.prog.memory.block_at(*h).map(|b| b.name.clone()).unwrap_or_default();
            let ctx = self.an.function_containing(*h).map(|f| f.name.clone()).unwrap_or_default();
            println!("  {}  {:<10} {}", self.prog.format_addr(*h), blk, ctx);
        }
        println!("{} hit(s)", hits.len());
    }

    fn rename(&mut self, a: Addr, name: &str) -> rghidra::Result<()> {
        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(rghidra::Error("name must be a single word".into()));
        }
        self.project.rename(a, name);
        if self.use_project {
            self.project.save()?;
        }
        self.refresh()?;
        println!("renamed {} -> {}", self.prog.format_addr(a), name);
        Ok(())
    }

    fn comment(&mut self, a: Addr, text: &str) -> rghidra::Result<()> {
        self.project.comment(a, text);
        if self.use_project {
            self.project.save()?;
        }
        Ok(())
    }

    /// Execute one command; returns false to quit.
    fn exec(&mut self, cmd: &str, args: &[String]) -> bool {
        let arg = |i: usize| args.get(i).map(|s| s.as_str());
        let need_addr = |s: &Session, i: usize| -> Result<Addr, String> {
            let a = arg(i).ok_or("missing address argument")?;
            s.resolve(a).ok_or_else(|| format!("unknown address or name: {}", a))
        };
        let need_func = |s: &Session, i: usize| -> Result<Addr, String> {
            let a = arg(i).ok_or("missing function argument")?;
            s.resolve_func(a)
        };
        let res: Result<(), String> = (|| {
            match cmd {
                "info" => self.info(),
                "sections" | "memory" | "segments" => self.sections(),
                "symbols" | "syms" => self.symbols(arg(0)),
                "imports" => self.imports(),
                "exports" => self.exports(),
                "functions" | "funcs" | "fns" => self.functions(arg(0)),
                "strings" => self.strings(arg(0).and_then(|s| s.parse().ok()).unwrap_or(1)),
                "disasm" | "dis" | "d" => {
                    let a = need_addr(self, 0)?;
                    let n = arg(1).and_then(|s| s.parse().ok()).unwrap_or(32);
                    self.disasm(a, n);
                }
                "listing" | "list" | "l" => {
                    let a = need_func(self, 0)?;
                    self.listing(a);
                }
                "decompile" | "decomp" | "dec" => {
                    if arg(0) == Some("all") {
                        self.decompile_all();
                    } else {
                        let a = need_func(self, 0)?;
                        self.decompile(a);
                    }
                }
                "types" => {
                    let names: Vec<String> = self.prog.types.user_types().map(|t| t.0.clone()).collect();
                    for n in names.iter().filter(|n| arg(0).map(|f| n.contains(f)).unwrap_or(true)) {
                        println!("{}", self.prog.types.to_c(n));
                    }
                }
                "pcode" => {
                    let a = need_func(self, 0)?;
                    self.pcode(a);
                }
                "cfg" | "graph" => {
                    let a = need_func(self, 0)?;
                    self.cfg(a);
                }
                "xrefs" | "x" => {
                    let a = need_addr(self, 0)?;
                    self.xrefs(a);
                }
                "calls" => {
                    let a = need_func(self, 0)?;
                    self.calls(a);
                }
                "hexdump" | "hex" | "hd" => {
                    let a = need_addr(self, 0)?;
                    let n = arg(1)
                        .and_then(|s| {
                            let h = s.strip_prefix("0x");
                            match h {
                                Some(h) => usize::from_str_radix(h, 16).ok(),
                                None => s.parse().ok(),
                            }
                        })
                        .unwrap_or(256);
                    self.hexdump(a, n);
                }
                "search" | "find" => {
                    if args.is_empty() {
                        return Err("missing pattern".into());
                    }
                    self.search(&args.join(" "));
                }
                "rename" | "rn" => {
                    let a = need_addr(self, 0)?;
                    let n = arg(1).ok_or("missing new name")?.to_string();
                    self.rename(a, &n).map_err(|e| e.0)?;
                }
                "comment" | "cm" => {
                    let a = need_addr(self, 0)?;
                    let text = args[1..].join(" ");
                    self.comment(a, &text).map_err(|e| e.0)?;
                }
                "classes" => self.classes(arg(0)),
                "analyze" => self.analyze(arg(0))?,
                "coverage" => self.dynamic(trace::Kind::Coverage, args)?,
                "trace" => self.dynamic(trace::Kind::Calls, args)?,
                "asm" => {
                    let a = need_addr(self, 0)?;
                    let n = self.patch_asm(a, &args[1..].join(" "))?;
                    println!("patched {} byte(s) at {}", n, self.prog.format_addr(a));
                }
                "patch" => {
                    let a = need_addr(self, 0)?;
                    let bytes = rghidra::arch::x86::asm::assemble(&format!("DB {}", args[1..].join(" ")), a, true, &|_| None)?;
                    self.patch_bytes(a, &bytes)?;
                    println!("patched {} byte(s) at {}", bytes.len(), self.prog.format_addr(a));
                }
                "csource" => {
                    let a = self.resolve(arg(0).ok_or("csource <FUNC>")?).ok_or("unknown address")?;
                    print!("{}", rghidra::recompile::source(&self.prog, &self.an, a)?);
                }
                "compile" => {
                    let usage = "compile <FUNC> <FILE.c> [replace|jump|bytes <OUT>]";
                    let (func, file) = arg(0).zip(arg(1)).ok_or(usage)?;
                    let a = self.resolve(func).ok_or("unknown address")?;
                    let source = std::fs::read_to_string(file).map_err(|e| format!("cannot read {}: {}", file, e))?;
                    let c = rghidra::recompile::compile(&self.prog, &self.an, a, &source)?;
                    let room = rghidra::recompile::room(&self.prog, &self.an, a);
                    println!("compiled: {} bytes; the function has {}", c.len(), room);
                    match arg(2) {
                        Some("replace") => {
                            self.place(&c, false)?;
                            println!("written over the function");
                        }
                        Some("jump") => {
                            let h = self.place(&c, true)?;
                            println!("placed at {}; the function jumps there", self.prog.format_addr(h.cave));
                        }
                        Some("bytes") => {
                            let out = arg(3).ok_or(usage)?;
                            let bytes = c.link(&self.prog, &self.an, a)?;
                            std::fs::OpenOptions::new().write(true).create_new(true).open(out).and_then(|mut f| f.write_all(&bytes)).map_err(|e| format!("cannot write {}: {}", out, e))?;
                            println!("wrote {} bytes, linked for {}, to {}", bytes.len(), self.prog.format_addr(a), out);
                        }
                        Some(_) => return Err(usage.to_string().into()),
                        None => println!("nothing changed; add replace, jump or bytes <OUT>"),
                    }
                }
                "hook" => {
                    let a = self.resolve(arg(0).ok_or("hook <ADDR> <CODE>")?).ok_or("unknown address")?;
                    let h = self.hook(a, &args[1..].join(" "))?;
                    println!("{} now jumps to your code at {} ({} original bytes moved)", self.prog.format_addr(a), self.prog.format_addr(h.cave), h.replaced);
                    for note in &h.notes {
                        println!("note: {}", note);
                    }
                }
                "redirect" => {
                    let name = arg(0).ok_or("redirect <IMPORT> <CODE>")?;
                    let h = self.redirect(name, &args[1..].join(" "))?;
                    println!("{} place(s) now call your code at {}", h.replaced, self.prog.format_addr(h.cave));
                    for note in &h.notes {
                        println!("note: {}", note);
                    }
                }
                "reimport" => {
                    let (name, dll) = arg(0).zip(arg(1)).ok_or("reimport <IMPORT> <DLL> [FUNCTION]")?;
                    self.reimport(name, dll, arg(2))?;
                    println!("{} now comes from {}", name, dll);
                }
                "unpatch" if arg(0).is_some_and(|n| rghidra::patch::find_import(&self.prog, n).is_some()) => {
                    self.restore_import(arg(0).unwrap_or_default())?;
                }
                "unpatch" => {
                    let a = need_addr(self, 0)?;
                    self.unpatch(a)?;
                }
                "patches" => {
                    for (a, bytes) in self.project.patch_runs() {
                        let hex: Vec<String> = bytes.iter().map(|b| format!("{:02x}", b)).collect();
                        println!("  {}  {}", self.prog.format_addr(a), hex.join(" "));
                    }
                    println!("{} byte(s) patched", self.project.patches.len());
                }
                "export" => {
                    let out = PathBuf::from(arg(0).ok_or("missing output file")?);
                    self.export_patched(&out)?;
                    println!("wrote {}", out.display());
                }
                "script" => {
                    let file = PathBuf::from(arg(0).ok_or("missing script file")?);
                    self.run_script(&file, &args[1..])?;
                }
                "help" | "?" => print!("{}", USAGE),
                "quit" | "exit" | "q" => return Err("\u{0}quit".into()),
                other => return Err(format!("unknown command '{}' (try 'help')", other)),
            }
            Ok(())
        })();
        match res {
            Err(e) if e == "\u{0}quit" => false,
            Err(e) => {
                eprintln!("error: {}", e);
                true
            }
            Ok(()) => true,
        }
    }

    fn repl(&mut self) {
        println!(
            "rghidra: {} ({:?} {}), {} functions. Type 'help' for commands, 'quit' to exit.",
            self.prog.name,
            self.prog.format,
            self.prog.arch.name(),
            self.an.functions.len()
        );
        let stdin = std::io::stdin();
        loop {
            print!("rghidra> ");
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            if stdin.lock().read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let words = split_words(&line);
            if words.is_empty() {
                continue;
            }
            if !self.exec(&words[0], &words[1..]) {
                break;
            }
        }
    }
}

/// Split a command line on whitespace, keeping "quoted strings" together (quotes kept).
fn split_words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in line.trim().chars() {
        match c {
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = LoadOptions::default();
    let mut proj: Option<PathBuf> = None;
    let mut use_project = true;

    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-h" | "--help" => {
                print!("{}", USAGE);
                return;
            }
            "--raw" => {
                i += 1;
                opts.raw_arch = match args.get(i).map(|s| s.as_str()) {
                    Some("x86") | Some("i386") => Some(Arch::X86),
                    Some("x64") | Some("x86_64") | Some("x86-64") | Some("amd64") => Some(Arch::X86_64),
                    other => {
                        eprintln!("error: --raw expects x86 or x64, got {:?}", other);
                        std::process::exit(2);
                    }
                };
            }
            "--base" => {
                i += 1;
                let v = args.get(i).map(|s| s.trim_start_matches("0x")).and_then(|s| u64::from_str_radix(s, 16).ok());
                match v {
                    Some(v) => opts.raw_base = Some(v),
                    None => {
                        eprintln!("error: --base expects a hex address");
                        std::process::exit(2);
                    }
                }
            }
            "--project" => {
                i += 1;
                proj = args.get(i).map(PathBuf::from);
            }
            "--no-project" => use_project = false,
            _ if rest.is_empty() && a.starts_with("--") => {
                eprintln!("error: unknown option {}", a);
                std::process::exit(2);
            }
            _ => rest.push(a.clone()),
        }
        i += 1;
    }
    if rest.is_empty() {
        print!("{}", USAGE);
        std::process::exit(2);
    }
    if rest.len() == 1 && rest[0] == "gui" && !Path::new("gui").exists() {
        match native::choose_file() {
            Some(p) => rest = vec![p.display().to_string(), "gui".to_string()],
            None => return,
        }
    }
    let path = PathBuf::from(&rest[0]);
    let t = Instant::now();
    let mut s = match Session::open(&path, opts, proj, use_project) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {}: {}", path.display(), e);
            std::process::exit(1);
        }
    };
    let loaded = t.elapsed();
    if rest.get(1).map(|c| c == "gui").unwrap_or(false) {
        eprintln!("loaded and analyzed in {:.1?}", loaded);
        if let Err(e) = native::run(s) {
            eprintln!("error: {}", e);
            std::process::exit(1);
        }
        return;
    }
    if rest.len() == 1 {
        eprintln!("loaded and analyzed in {:.1?}", loaded);
        s.repl();
    } else {
        s.exec(&rest[1], &rest[2..]);
    }
}
