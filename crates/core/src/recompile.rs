//! Turning edited decompiler output back into machine code of the program.
//!
//! The C is compiled by clang into an object file; this module declares what
//! the function refers to, links the object at its place in the program and
//! says which bytes to write.

use crate::analysis::Analysis;
use crate::decompiler::Decompiler;
use crate::memory::Addr;
use crate::patch::{self, Hook};
use crate::program::{Format, Program};
use crate::types::{Type, TypeDef};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Words of the source that are not strings or comments.
fn words(text: &str) -> Vec<&str> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    while i < b.len() {
        match b[i] {
            b'"' | b'\'' => {
                let q = b[i];
                i += 1;
                while i < b.len() && b[i] != q && b[i] != b'\n' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            c if word(c) => {
                let start = i;
                while i < b.len() && word(b[i]) {
                    i += 1;
                }
                // a member name is not something to declare
                let member = text[..start].trim_end().ends_with('.') || text[..start].trim_end().ends_with("->");
                if !member && !c.is_ascii_digit() {
                    out.push(&text[start..i]);
                }
            }
            _ => i += 1,
        }
    }
    out
}

/// Declarations of the types `names` mention, and of those they are made of.
fn type_declarations(prog: &Program, names: &BTreeSet<String>) -> String {
    let db = &prog.types;
    fn named(t: &Type, by_value: bool, out: &mut Vec<(String, bool)>) {
        match t {
            Type::Named(n) => out.push((n.clone(), by_value)),
            Type::Ptr(e) => named(e, false, out),
            Type::Array(e, _) => named(e, by_value, out),
            _ => {}
        }
    }
    // depth first, so that what is held by value is declared before its holder
    fn visit(prog: &Program, n: &str, seen: &mut BTreeSet<String>, forward: &mut String, body: &mut String) {
        let db = &prog.types;
        if db.is_builtin(n) || !seen.insert(n.to_string()) {
            return;
        }
        match db.get(n) {
            Some(TypeDef::Struct { fields, size, union }) => {
                let kind = if *union { "union" } else { "struct" };
                forward.push_str(&format!("typedef {} {} {};\n", kind, n, n));
                for f in fields {
                    let mut inner = Vec::new();
                    named(&f.ty, true, &mut inner);
                    for (m, by_value) in inner {
                        if by_value {
                            visit(prog, &m, seen, forward, body);
                        }
                    }
                }
                let mut s = format!("{} {} {{\n", kind, n);
                let mut end = 0;
                for f in fields {
                    if !*union && f.offset > end {
                        s.push_str(&format!("    char pad_{:x}[{}];\n", end, f.offset - end));
                    }
                    s.push_str(&format!("    {};\n", db.declare(&f.ty, &f.name)));
                    end = f.offset + db.size_of(&f.ty);
                }
                if !*union && *size > end {
                    s.push_str(&format!("    char pad_{:x}[{}];\n", end, size - end));
                }
                body.push_str(&s);
                body.push_str("};\n");
                for f in fields {
                    let mut inner = Vec::new();
                    named(&f.ty, false, &mut inner);
                    for (m, _) in inner {
                        visit(prog, &m, seen, forward, body);
                    }
                }
            }
            Some(TypeDef::Enum { .. }) => {
                forward.push_str(&db.to_c(n));
                forward.push_str(&format!("typedef enum {} {};\n", n, n));
            }
            Some(TypeDef::Alias(t)) => {
                let mut inner = Vec::new();
                named(t, true, &mut inner);
                for (m, _) in inner {
                    visit(prog, &m, seen, forward, body);
                }
                forward.push_str(&format!("typedef {};\n", db.declare(t, n)));
            }
            None => {}
        }
    }
    let (mut forward, mut body, mut seen) = (String::new(), String::new(), BTreeSet::new());
    for n in names {
        // an enum is used through the names of its values
        let owner = db.user_types().find(|(_, d)| matches!(d, TypeDef::Enum { values, .. } if values.iter().any(|v| &v.0 == n))).map(|(t, _)| t.as_str());
        visit(prog, owner.unwrap_or(n), &mut seen, &mut forward, &mut body);
    }
    if body.is_empty() {
        forward
    } else {
        format!("{}#pragma pack(push, 1)\n{}#pragma pack(pop)\n", forward, body)
    }
}

/// The decompiled function with the declarations it needs, ready to be edited.
pub fn source(prog: &Program, an: &Analysis, entry: Addr) -> Result<String, String> {
    let dec = Decompiler::new(prog, an);
    let d = dec.decompile_full(entry).map_err(|e| e.0)?;
    let own = an.functions.get(&entry).map(|f| f.name.clone()).unwrap_or_default();
    // the compiler makes its own stack protection, or none
    let code: String = d
        .code
        .lines()
        .filter(|l| !l.starts_with("// "))
        .map(|l| if l.contains("__security_cookie") || l.contains("__security_check_cookie") { "  // (stack cookie check left out)" } else { l })
        .collect::<Vec<_>>()
        .join("\n");
    let locals: BTreeSet<&str> = d.vars.iter().map(|v| v.0.as_str()).collect();
    let mut types: BTreeSet<String> = BTreeSet::new();
    let mut decls = String::new();
    let mut seen = BTreeSet::new();
    let wide = if prog.arch.is_64() { "longlong" } else { "int" };
    for w in words(&code) {
        if !seen.insert(w) {
            continue;
        }
        if prog.types.contains(w) || prog.types.user_types().any(|(_, t)| matches!(t, TypeDef::Enum { values, .. } if values.iter().any(|v| v.0 == w))) {
            types.insert(w.to_string());
            continue;
        }
        if w == own || locals.contains(w) {
            continue;
        }
        let proto_line = |p: &crate::types::Proto, types: &mut BTreeSet<String>| {
            let text = prog.types.proto_to_c(w, p).replace("stdcall ", "");
            types.extend(words(&text).into_iter().filter(|t| *t != w && prog.types.contains(t)).map(str::to_string));
            if p.stdcall {
                text.replacen(&format!("{}(", w), &format!("__stdcall {}(", w), 1)
            } else {
                text
            }
        };
        // a function of the program, else an import, else data
        if let Some(f) = an.functions.values().find(|f| f.name == w) {
            let line = match prog.proto_at(f.entry) {
                Some(p) => proto_line(p, &mut types),
                None => {
                    let head = dec.decompile_full(f.entry).ok().and_then(|c| c.code.lines().find(|l| !l.starts_with("//") && l.contains('(')).map(str::to_string));
                    let head = head.unwrap_or_else(|| format!("{} {}()", wide, w));
                    types.extend(words(&head).into_iter().filter(|t| prog.types.contains(t)).map(str::to_string));
                    head
                }
            };
            decls.push_str(&format!("{};\n", line));
        } else if let Some(i) = patch::find_import(prog, w) {
            let line = match prog.proto_at(i.ext_addr) {
                Some(p) => proto_line(p, &mut types),
                None => format!("{} {}()", wide, w),
            };
            decls.push_str(&format!("__declspec(dllimport) {};\n", line));
        } else if let Some(a) = patch::resolve_name(prog, an, w) {
            match prog.data_types.get(&a) {
                Some(t) => {
                    let text = prog.types.declare(t, w);
                    types.extend(words(&text).into_iter().filter(|t| *t != w && prog.types.contains(t)).map(str::to_string));
                    decls.push_str(&format!("extern {};\n", text));
                }
                None if w.starts_with("s_") => decls.push_str(&format!("extern char {}[];\n", w)),
                None => decls.push_str(&format!("extern {} {};\n", wide, w)),
            }
        }
    }
    let types = type_declarations(prog, &types);
    Ok(format!("{}{}\n{}\n", types, decls, code.trim_start_matches('\n')))
}

/// Names the decompiler's output takes for granted.
fn prelude(prog: &Program) -> String {
    let mut s = String::from(
        "typedef unsigned char byte, undefined, undefined1;\ntypedef unsigned short ushort, undefined2;\n\
         typedef unsigned int uint, undefined4;\ntypedef unsigned long long ulonglong, undefined8;\n\
         typedef long long longlong;\ntypedef _Bool bool;\ntypedef unsigned short wchar_t;\ntypedef void code();\n\
         #define true 1\n#define false 0\n#define NULL ((void *)0)\n",
    );
    for name in ["BYTE", "WORD", "DWORD", "QWORD", "UINT", "INT", "LONG", "ULONG", "BOOL", "size_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t", "uintptr_t", "intptr_t", "HANDLE", "HMODULE", "HINSTANCE", "HWND", "HKEY", "HDC", "PVOID", "LPVOID", "LPCVOID", "LPSTR", "LPCSTR", "LPWSTR", "LPCWSTR", "LPDWORD", "WPARAM", "LPARAM", "LRESULT", "HRESULT", "SOCKET", "FILE", "FARPROC", "WCHAR", "ULONG_PTR", "LONG_PTR", "DWORD_PTR", "HMENU", "HICON", "HCURSOR", "HBRUSH", "HGDIOBJ", "HLOCAL", "HGLOBAL", "PSTR", "PWSTR", "PDWORD", "LPBYTE", "PHKEY", "PHANDLE"] {
        if let Some(TypeDef::Alias(t)) = prog.types.get(name) {
            s.push_str(&format!("typedef {};\n", prog.types.declare(t, name)));
        }
    }
    s
}

fn clang() -> PathBuf {
    if let Some(p) = std::env::var_os("RG_CLANG") {
        return p.into();
    }
    let installed = PathBuf::from(r"C:\Program Files\LLVM\bin\clang.exe");
    let on_path = std::env::var_os("PATH").is_some_and(|v| std::env::split_paths(&v).any(|d| d.join("clang.exe").is_file() || d.join("clang").is_file()));
    if !on_path && installed.is_file() {
        installed
    } else {
        "clang".into()
    }
}

struct Reloc {
    at: usize,
    kind: u16,
    symbol: String,
    /// Offset in the blob when the object itself defines the symbol.
    local: Option<usize>,
}

/// Compiled code of one function, not yet placed anywhere.
pub struct Compiled {
    pub entry: Addr,
    blob: Vec<u8>,
    /// Where the function itself starts in the blob.
    start: usize,
    relocs: Vec<Reloc>,
}

impl Compiled {
    fn stub(&self) -> usize {
        if self.start == 0 {
            0
        } else {
            5
        }
    }

    /// Bytes the code takes.
    pub fn len(&self) -> usize {
        self.stub() + self.blob.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blob.is_empty()
    }

    /// The bytes as they must be at `base`.
    pub fn link(&self, prog: &Program, an: &Analysis, base: Addr) -> Result<Vec<u8>, String> {
        let is64 = prog.arch.is_64();
        let code_at = base + self.stub() as u64;
        let mut out = self.blob.clone();
        for r in &self.relocs {
            let (target, import) = match r.local {
                Some(off) => (code_at + off as u64, false),
                None => resolve(prog, an, &r.symbol)?,
            };
            let _ = import;
            let field: [u8; 4] = out.get(r.at..r.at + 4).and_then(|b| b.try_into().ok()).ok_or("the object file is damaged")?;
            let addend = i32::from_le_bytes(field) as i64;
            let here = code_at + r.at as u64;
            let value = match (is64, r.kind) {
                (true, 4..=9) => (target as i64 + addend) - (here as i64 + 4 + (r.kind - 4) as i64),
                (false, 0x14) => (target as i64 + addend) - (here as i64 + 4),
                (false, 6) => target as i64 + addend,
                (true, 3) | (false, 7) => target as i64 + addend - prog.image_base as i64,
                _ => return Err(format!("the code needs an address Windows would have to fill in ('{}')", r.symbol)),
            };
            let value = if !is64 { value as u32 } else { i32::try_from(value).map_err(|_| format!("'{}' is too far away", r.symbol))? as u32 };
            out[r.at..r.at + 4].copy_from_slice(&value.to_le_bytes());
        }
        if self.stub() != 0 {
            let mut jump = vec![0xe9];
            jump.extend((self.start as u32).to_le_bytes());
            jump.extend(out);
            out = jump;
        }
        Ok(out)
    }

    /// Whether the code holds absolute addresses.
    fn absolute(&self, is64: bool) -> bool {
        !is64 && self.relocs.iter().any(|r| r.kind == 6)
    }
}

/// The address a symbol of the object file stands for.
fn resolve(prog: &Program, an: &Analysis, symbol: &str) -> Result<(Addr, bool), String> {
    // 32-bit names carry a leading underscore, stdcall ones their argument size
    let plain = |s: &str| {
        let s = if prog.arch.is_64() { s } else { s.strip_prefix('_').unwrap_or(s) };
        s.split('@').next().unwrap_or(s).to_string()
    };
    if let Some(rest) = symbol.strip_prefix("__imp_") {
        let name = plain(rest);
        let slot = patch::find_import(prog, &name).and_then(|i| i.slots.first().copied());
        return slot.map(|a| (a, true)).ok_or_else(|| format!("the program does not import '{}'", name));
    }
    let name = plain(symbol);
    if let Some(f) = an.functions.values().find(|f| f.name == name) {
        return Ok((f.entry, false));
    }
    match patch::resolve_name(prog, an, &name).filter(|&a| patch::find_import(prog, &name).is_none_or(|i| i.ext_addr != a)) {
        Some(a) => Ok((a, false)),
        None => Err(format!("'{}' is not in the program", name)),
    }
}

/// Read the COFF object clang made: the code and constants in one piece.
fn read_object(prog: &Program, data: &[u8], func: &str, entry: Addr) -> Option<Result<Compiled, String>> {
    let u16_at = |at: usize| Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?));
    let nsec = u16_at(2)? as usize;
    let symptr = u32_at(8)? as usize;
    let nsyms = u32_at(12)? as usize;
    let strings = symptr + nsyms * 18;
    let name_of = |at: usize| -> Option<String> {
        let raw = if u32_at(at)? == 0 {
            let from = strings + u32_at(at + 4)? as usize;
            data.get(from..)?
        } else {
            data.get(at..at + 8)?
        };
        Some(String::from_utf8_lossy(&raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())]).into_owned())
    };
    let mut blob = Vec::new();
    // section number -> place in the blob, and its relocation table
    let mut placed: BTreeMap<usize, (usize, usize, usize)> = BTreeMap::new();
    for i in 0..nsec {
        let o = 20 + i * 40;
        let raw_name = data.get(o..o + 8)?;
        let size = u32_at(o + 16)? as usize;
        let ptr = u32_at(o + 20)? as usize;
        let chars = u32_at(o + 36)?;
        if size == 0 {
            continue;
        }
        let code = chars & 0x20 != 0;
        if !code && !raw_name.starts_with(b".rdata") {
            if raw_name.starts_with(b".data") || raw_name.starts_with(b".bss") {
                return Some(Err("the code has global or static variables of its own; use ones the program has".into()));
            }
            continue;
        }
        blob.resize(blob.len().div_ceil(16) * 16, 0xcc);
        placed.insert(i + 1, (blob.len(), u32_at(o + 24)? as usize, u16_at(o + 32)? as usize));
        blob.extend_from_slice(data.get(ptr..ptr + size)?);
    }
    let mut symbols: BTreeMap<usize, (String, Option<usize>)> = BTreeMap::new();
    let mut start = None;
    let mut i = 0;
    while i < nsyms {
        let o = symptr + i * 18;
        let name = name_of(o)?;
        let value = u32_at(o + 8)? as usize;
        let section = u16_at(o + 12)? as i16;
        let local = placed.get(&(section.max(0) as usize)).map(|p| p.0 + value);
        if local.is_some() && (name == func || name.strip_prefix('_').is_some_and(|n| n.split('@').next() == Some(func))) {
            start = local;
        }
        symbols.insert(i, (name, local));
        i += 1 + *data.get(o + 17)? as usize;
    }
    let mut relocs = Vec::new();
    for &(at, table, count) in placed.values() {
        for k in 0..count {
            let o = table + k * 10;
            let (symbol, local) = symbols.get(&(u32_at(o + 4)? as usize))?.clone();
            relocs.push(Reloc { at: at + u32_at(o)? as usize, kind: u16_at(o + 8)?, symbol, local });
        }
    }
    let _ = prog;
    Some(match start {
        Some(start) => Ok(Compiled { entry, blob, start, relocs }),
        None => Err(format!("the source does not define the function '{}'", func)),
    })
}

/// Compile the edited source of the function at `entry`.
pub fn compile(prog: &Program, an: &Analysis, entry: Addr, source: &str) -> Result<Compiled, String> {
    if prog.format != Format::Pe {
        return Err("code can be compiled back into PE files only".into());
    }
    let func = an.functions.get(&entry).ok_or("there is no function there")?.name.clone();
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("rghidra_cc_{}_{}", std::process::id(), COUNT.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let text = format!("{}#line 1 \"function.c\"\n{}\n", prelude(prog), source);
    let done = (|| {
        std::fs::write(dir.join("function.c"), text).map_err(|e| e.to_string())?;
        let target = if prog.arch.is_64() { "--target=x86_64-pc-windows-msvc" } else { "--target=i686-pc-windows-msvc" };
        let out = std::process::Command::new(clang())
            .current_dir(&dir)
            .args([target, "-c", "-O1", "-std=gnu17", "-w", "-Wno-int-conversion", "-Wno-incompatible-pointer-types", "-ffreestanding", "-fno-builtin", "-fno-jump-tables", "-fno-stack-protector", "-mstack-probe-size=1000000", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-o", "function.obj", "function.c"])
            .output()
            .map_err(|e| format!("cannot run clang ({}): install LLVM or set RG_CLANG", e))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        let data = std::fs::read(dir.join("function.obj")).map_err(|e| e.to_string())?;
        read_object(prog, &data, &func, entry).unwrap_or_else(|| Err("cannot read the object file".into()))
    })();
    std::fs::remove_dir_all(&dir).ok();
    let compiled = done?;
    // report names that are not in the program now, not when it is placed
    compiled.link(prog, an, entry)?;
    Ok(compiled)
}

/// Bytes available where the function is now: its code and the padding after it.
pub fn room(prog: &Program, an: &Analysis, entry: Addr) -> u64 {
    let Some(f) = an.functions.get(&entry) else { return 0 };
    let next = an.functions.range(entry + 1..).next().map_or(u64::MAX, |n| *n.0);
    let mut end = entry;
    for b in f.blocks.values().filter(|b| b.start >= entry) {
        let gap_is_padding = (end..b.start).all(|a| matches!(prog.memory.read_u8(a), Some(0xcc | 0x90)));
        if b.start > end && !gap_is_padding {
            break;
        }
        end = end.max(b.end);
    }
    while end < next && matches!(prog.memory.read_u8(end), Some(0xcc | 0x90)) {
        end += 1;
    }
    end.min(next) - entry
}

/// Write the new code over the old function.
pub fn replace_in_place(prog: &Program, an: &Analysis, c: &Compiled) -> Result<Hook, String> {
    let room = room(prog, an, c.entry);
    if c.len() as u64 > room {
        return Err(format!("the new code is {} bytes and the function has {}; put it in the new section instead", c.len(), room));
    }
    let mut code = c.link(prog, an, c.entry)?;
    code.resize(room as usize, 0xcc);
    let (mut keep, mut notes) = (Vec::new(), Vec::new());
    patch::keep_base(prog, c.entry, c.entry + room, c.absolute(prog.arch.is_64()), &mut keep, &mut notes)?;
    Ok(Hook { cave: c.entry, writes: vec![(c.entry, code)], keep, replaced: room as usize, notes })
}

/// Put the new code in free space and make the old function jump to it.
pub fn place_apart(prog: &Program, an: &Analysis, patches: &BTreeMap<Addr, u8>, c: &Compiled) -> Result<Hook, String> {
    if room(prog, an, c.entry) < 5 {
        return Err("the function is too short for a jump".into());
    }
    let cave = patch::find_cave(prog, an, patches, c.len() as u64).ok_or("there is no free space left for the code")?;
    let code = c.link(prog, an, cave)?;
    let (mut keep, mut notes) = (Vec::new(), Vec::new());
    patch::keep_base(prog, c.entry, c.entry + 5, c.absolute(prog.arch.is_64()), &mut keep, &mut notes)?;
    let jump = patch::jmp(c.entry, cave)?;
    Ok(Hook { cave, writes: vec![(cave, code), (c.entry, jump)], keep, replaced: 5, notes })
}
