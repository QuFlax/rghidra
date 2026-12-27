//! Static analyzers: each looks at a loaded and analyzed program and reports
//! what it found. They point at places worth a look; a finding is not a proof
//! of a bug or of malice.

use crate::analysis::{Analysis, XrefKind};
use crate::memory::Addr;
use crate::program::{Format, Program};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Severity {
    Info,
    Notice,
    Warning,
}

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Notice => "notice",
            Severity::Warning => "warning",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub analyzer: &'static str,
    pub severity: Severity,
    pub addr: Option<Addr>,
    pub text: String,
}

/// What the analyzers look at.
pub struct Input<'a> {
    pub prog: &'a Program,
    pub an: &'a Analysis,
    /// The bytes of the file.
    pub raw: &'a [u8],
}

pub struct Analyzer {
    pub name: &'static str,
    pub title: &'static str,
    run: fn(&Input, &mut Report),
}

pub const ANALYZERS: &[Analyzer] = &[
    Analyzer { name: "security", title: "Exploit mitigations", run: security },
    Analyzer { name: "entropy", title: "Entropy and packing", run: entropy },
    Analyzer { name: "crypto", title: "Cryptographic constants", run: crypto },
    Analyzer { name: "imports", title: "What the imports can do", run: capabilities },
    Analyzer { name: "danger", title: "Risky library calls", run: dangerous },
    Analyzer { name: "strings", title: "Interesting strings", run: strings },
    Analyzer { name: "antidebug", title: "Debugger and VM checks", run: anti_debug },
    Analyzer { name: "metrics", title: "Code structure", run: metrics },
];

struct Report {
    analyzer: &'static str,
    out: Vec<Finding>,
}

impl Report {
    fn add(&mut self, severity: Severity, addr: Option<Addr>, text: impl Into<String>) {
        self.out.push(Finding { analyzer: self.analyzer, severity, addr, text: text.into() });
    }
}

use Severity::{Info, Notice, Warning};

/// Run one analyzer, or all of them when `only` is `None`.
pub fn run(input: &Input, only: Option<&str>) -> Vec<Finding> {
    let mut report = Report { analyzer: "", out: Vec::new() };
    for a in ANALYZERS.iter().filter(|a| only.is_none_or(|n| n == a.name)) {
        report.analyzer = a.name;
        (a.run)(input, &mut report);
    }
    report.out
}

fn u16_at(d: &[u8], at: usize) -> u64 {
    d.get(at..at + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as u64)
}

fn u32_at(d: &[u8], at: usize) -> u64 {
    d.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
}

fn has_symbol(p: &Program, names: &[&str]) -> bool {
    p.imports.iter().any(|i| names.contains(&i.name.as_str())) || p.symbols.iter().any(|s| names.contains(&s.name.as_str()))
}

fn security(i: &Input, r: &mut Report) {
    match i.prog.format {
        Format::Pe => pe_security(i, r),
        Format::Elf => elf_security(i, r),
        Format::Raw => {}
    }
}

fn flag(r: &mut Report, on: bool, yes: &str, no: &str) {
    r.add(if on { Info } else { Warning }, None, if on { yes } else { no });
}

fn pe_security(i: &Input, r: &mut Report) {
    let d = i.raw;
    let pe = u32_at(d, 0x3c) as usize;
    let opt = pe + 24;
    let plus = u16_at(d, opt) == 0x20b;
    let chars = u16_at(d, opt + 70);
    flag(r, chars & 0x40 != 0, "ASLR: on", "ASLR: off, the image loads at a fixed address");
    if plus && chars & 0x40 != 0 {
        flag(r, chars & 0x20 != 0, "High-entropy ASLR: on", "High-entropy ASLR: off");
    }
    flag(r, chars & 0x100 != 0, "DEP (NX): on", "DEP (NX): off, data can be executed");
    flag(r, chars & 0x4000 != 0, "Control Flow Guard: on", "Control Flow Guard: off");
    // the symbol is not there in a stripped file: look for the cookie check of the CRT too
    let canary = has_symbol(i.prog, &["__security_check_cookie", "__security_cookie", "__stack_chk_fail"]) || has_cookie(i);
    if canary {
        r.add(Info, None, "Stack cookies: found");
    } else {
        r.add(Notice, None, "Stack cookies: not found");
    }
    let signature = u32_at(d, opt + if plus { 112 } else { 96 } + 4 * 8 + 4);
    r.add(if signature != 0 { Info } else { Notice }, None, if signature != 0 { "Signature: present (not verified)" } else { "Signature: none" });
}

/// The cookie is stored in the load configuration of the PE file.
fn has_cookie(i: &Input) -> bool {
    let d = i.raw;
    let pe = u32_at(d, 0x3c) as usize;
    let opt = pe + 24;
    let plus = u16_at(d, opt) == 0x20b;
    let rva = u32_at(d, opt + if plus { 112 } else { 96 } + 10 * 8);
    if rva == 0 {
        return false;
    }
    let at = i.prog.image_base + rva + if plus { 88 } else { 60 };
    i.prog.memory.read_uint(at, if plus { 8 } else { 4 }).is_some_and(|c| c != 0)
}

fn elf_security(i: &Input, r: &mut Report) {
    let d = i.raw;
    let wide = d.get(4) == Some(&2);
    let word = |at: usize| if wide { u32_at(d, at) | u32_at(d, at + 4) << 32 } else { u32_at(d, at) };
    let kind = u16_at(d, 16);
    if kind == 1 {
        r.add(Info, None, "Relocatable object: mitigations are decided when it is linked");
        return;
    }
    flag(r, kind == 3, "PIE: on", "PIE: off, the program loads at a fixed address");
    let (phoff, size, count) = if wide { (word(32), u16_at(d, 54), u16_at(d, 56)) } else { (word(28), u16_at(d, 42), u16_at(d, 44)) };
    let (mut stack, mut relro, mut now) = (None, false, false);
    for n in 0..count {
        let ph = (phoff + n * size) as usize;
        match u32_at(d, ph) {
            0x6474_e551 => stack = Some(u32_at(d, ph + if wide { 4 } else { 24 })),
            0x6474_e552 => relro = true,
            // PT_DYNAMIC: look for "bind now"
            2 => {
                let step = if wide { 16 } else { 8 };
                let (off, len) = if wide { (word(ph + 8), word(ph + 32)) } else { (word(ph + 4), word(ph + 16)) };
                for at in (off..off.saturating_add(len).min(d.len() as u64)).step_by(step) {
                    let (tag, value) = (word(at as usize), word(at as usize + step / 2));
                    now |= tag == 24 || (tag == 30 && value & 8 != 0) || (tag == 0x6fff_fffb && value & 1 != 0);
                }
            }
            _ => {}
        }
    }
    flag(r, stack.is_some_and(|f| f & 1 == 0), "NX stack: on", "NX stack: off, the stack can be executed");
    match (relro, now) {
        (true, true) => r.add(Info, None, "RELRO: full"),
        (true, false) => r.add(Notice, None, "RELRO: partial, the GOT stays writable"),
        _ => r.add(Warning, None, "RELRO: none"),
    }
    let canary = has_symbol(i.prog, &["__stack_chk_fail"]);
    r.add(if canary { Info } else { Notice }, None, if canary { "Stack canaries: found" } else { "Stack canaries: not found" });
}

/// Shannon entropy in bits per byte.
pub fn shannon(data: &[u8]) -> f64 {
    let mut count = [0usize; 256];
    for &b in data {
        count[b as usize] += 1;
    }
    count.iter().filter(|&&c| c > 0).map(|&c| c as f64 / data.len() as f64).map(|p| -p * p.log2()).sum()
}

fn entropy(i: &Input, r: &mut Report) {
    let mut packed = false;
    for b in i.prog.memory.blocks() {
        if b.data.len() < 256 || b.name == "Headers" {
            continue;
        }
        let e = shannon(&b.data);
        let high = e > 7.2;
        packed |= high && b.exec;
        let note = if high { ", looks compressed or encrypted" } else { "" };
        r.add(if high { Warning } else { Info }, Some(b.start), format!("{}: entropy {:.2} of 8, {} bytes{}", b.name, e, b.data.len(), note));
        if b.write && b.exec {
            r.add(Warning, Some(b.start), format!("{} is both writable and executable", b.name));
        }
        if ["UPX", ".aspack", ".themida", ".vmp", ".petite", ".MPRESS"].iter().any(|p| b.name.starts_with(p)) {
            r.add(Warning, Some(b.start), format!("{} is a section name of a packer or protector", b.name));
            packed = true;
        }
    }
    if i.prog.format == Format::Pe {
        let d = i.raw;
        let pe = u32_at(d, 0x3c) as usize;
        let table = pe + 24 + u16_at(d, pe + 20) as usize;
        let mut end = 0;
        for n in 0..u16_at(d, pe + 6) as usize {
            end = end.max(u32_at(d, table + n * 40 + 16) + u32_at(d, table + n * 40 + 20));
        }
        // a signature also sits behind the last section
        let opt = pe + 24;
        let security = opt + if u16_at(d, opt) == 0x20b { 112 } else { 96 } + 4 * 8;
        let signature = u32_at(d, security + 4);
        let extra = (d.len() as u64).saturating_sub(end + signature);
        if end > 0 && extra > 16 {
            r.add(Notice, None, format!("{} bytes follow the last section (overlay) at file offset {:#x}", extra, end));
        }
    }
    let few_imports = i.prog.format == Format::Pe && i.prog.imports.len() < 6;
    if few_imports {
        r.add(Notice, None, format!("only {} imports: packers resolve the rest at run time", i.prog.imports.len()));
    }
    if packed {
        r.add(Warning, i.prog.entry, "the code seems packed: static analysis sees the unpacker only");
    }
}

/// Byte patterns of well known algorithms.
const CONSTANTS: &[(&str, &[u8])] = &[
    ("AES S-box", &[0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76]),
    ("AES inverse S-box", &[0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb]),
    ("SHA-256 round constants", &[0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71, 0xcf, 0xfb, 0xc0, 0xb5, 0xa5, 0xdb, 0xb5, 0xe9]),
    ("SHA-512 round constants", &[0x22, 0xae, 0x28, 0xd7, 0x98, 0x2f, 0x8a, 0x42, 0xcd, 0x65, 0xef, 0x23, 0x91, 0x44, 0x37, 0x71]),
    ("MD5 sine table", &[0x78, 0xa4, 0x6a, 0xd7, 0x56, 0xb7, 0xc7, 0xe8, 0xdb, 0x70, 0x20, 0x24, 0xee, 0xce, 0xbd, 0xc1]),
    ("CRC-32 table", &[0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77, 0x2c, 0x61, 0x0e, 0xee, 0xba, 0x51, 0x09, 0x99]),
    ("Base64 alphabet", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
    ("ChaCha/Salsa20 constant", b"expand 32-byte k"),
];

/// Constants that sit in instructions.
const IMMEDIATES: &[(u32, &str)] = &[
    (0x6745_2301, "MD5 / SHA-1 initial state"),
    (0x6a09_e667, "SHA-256 initial state"),
    (0xc3d2_e1f0, "SHA-1 initial state"),
    (0x9e37_79b9, "TEA / golden ratio constant"),
    (0xedb8_8320, "CRC-32 polynomial"),
    (0x811c_9dc5, "FNV-1a offset basis"),
    (0x5bd1_e995, "MurmurHash2 constant"),
];

fn crypto(i: &Input, r: &mut Report) {
    for (name, bytes) in CONSTANTS {
        let pattern: Vec<Option<u8>> = bytes.iter().map(|&b| Some(b)).collect();
        for a in i.prog.memory.search(&pattern).into_iter().take(4) {
            r.add(Notice, Some(a), *name);
        }
    }
    let mut seen = BTreeSet::new();
    for (&a, insn) in &i.an.insns {
        for op in &insn.ops {
            let crate::arch::x86::Operand::Imm { val, .. } = op else { continue };
            if let Some((v, name)) = IMMEDIATES.iter().find(|c| c.0 == *val as u32) {
                let func = i.an.function_containing(a).map(|f| f.entry);
                if seen.insert((*v, func)) {
                    r.add(Notice, Some(a), format!("{} ({:#010x}) in the code", name, v));
                }
            }
        }
    }
}

/// Imports grouped by what they let a program do.
const CAPABILITIES: &[(&str, Severity, &[&str])] = &[
    ("writes into other processes", Warning, &["WriteProcessMemory", "VirtualAllocEx", "CreateRemoteThread", "NtMapViewOfSection", "QueueUserAPC", "SetThreadContext", "ptrace"]),
    ("loads code at run time", Notice, &["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress", "dlopen", "dlsym"]),
    ("changes memory protection", Notice, &["VirtualProtect", "VirtualProtectEx", "mprotect"]),
    ("starts programs", Notice, &["CreateProcessA", "CreateProcessW", "WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExW", "system", "popen", "execve", "execvp", "execl", "fork"]),
    ("uses the network", Notice, &["socket", "WSASocketW", "connect", "bind", "listen", "send", "recv", "InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW", "HttpSendRequestA", "HttpSendRequestW", "WinHttpOpen", "URLDownloadToFileA", "URLDownloadToFileW"]),
    ("writes the registry", Notice, &["RegSetValueA", "RegSetValueW", "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW"]),
    ("installs services or hooks", Warning, &["CreateServiceA", "CreateServiceW", "SetWindowsHookExA", "SetWindowsHookExW"]),
    ("watches the keyboard or screen", Warning, &["GetAsyncKeyState", "GetKeyboardState", "GetClipboardData", "BitBlt"]),
    ("uses the system's cryptography", Info, &["CryptEncrypt", "CryptDecrypt", "CryptAcquireContextW", "BCryptEncrypt", "BCryptDecrypt", "BCryptOpenAlgorithmProvider"]),
    ("handles files", Info, &["CreateFileA", "CreateFileW", "DeleteFileA", "DeleteFileW", "MoveFileExW", "FindFirstFileA", "FindFirstFileW", "fopen", "unlink"]),
];

fn capabilities(i: &Input, r: &mut Report) {
    for (what, severity, names) in CAPABILITIES {
        let found: Vec<&str> = i.prog.imports.iter().map(|x| x.name.as_str()).filter(|n| names.contains(n)).collect();
        if !found.is_empty() {
            let at = i.prog.imports.iter().find(|x| x.name == found[0]).map(|x| x.ext_addr);
            r.add(*severity, at, format!("{}: {}", what, found.join(", ")));
        }
    }
}

/// Where the function `name`, imported or linked in, is called from.
pub fn call_sites(prog: &Program, an: &Analysis, name: &str) -> Vec<Addr> {
    let mut targets = BTreeSet::new();
    for x in prog.imports.iter().filter(|x| x.name == name) {
        targets.insert(x.ext_addr);
        targets.extend(x.slots.iter().copied());
    }
    for f in an.functions.values() {
        let own = f.name == name || f.name.strip_prefix('_') == Some(name);
        if own || f.thunk.is_some_and(|t| targets.contains(&t)) {
            targets.insert(f.entry);
        }
    }
    let mut sites = BTreeSet::new();
    for t in &targets {
        for x in an.xrefs_to.get(t).into_iter().flatten() {
            // a thunk's own jump is not a caller
            let thunk = an.function_containing(x.from).is_some_and(|f| f.thunk.is_some() && targets.contains(&f.entry));
            let through = matches!(x.kind, XrefKind::Call | XrefKind::Jump | XrefKind::CondJump) || an.insns.get(&x.from).is_some_and(|n| n.mn == "CALL" || n.mn == "JMP");
            if through && !thunk {
                sites.insert(x.from);
            }
        }
    }
    sites.into_iter().collect()
}

const DANGEROUS: &[(&str, Severity, &str)] = &[
    ("gets", Warning, "reads a line of any length into a fixed buffer"),
    ("strcpy", Warning, "copies without a size limit"),
    ("strcat", Warning, "appends without a size limit"),
    ("sprintf", Warning, "formats without a size limit"),
    ("vsprintf", Warning, "formats without a size limit"),
    ("lstrcpyA", Warning, "copies without a size limit"),
    ("lstrcpyW", Warning, "copies without a size limit"),
    ("wcscpy", Warning, "copies without a size limit"),
    ("wcscat", Warning, "appends without a size limit"),
    ("scanf", Notice, "%s without a width overflows"),
    ("sscanf", Notice, "%s without a width overflows"),
    ("memcpy", Info, "check where the size comes from"),
    ("alloca", Notice, "stack allocation of a computed size"),
    ("system", Warning, "runs a shell command"),
    ("popen", Warning, "runs a shell command"),
    ("WinExec", Warning, "runs a command line"),
    ("tmpnam", Notice, "predictable temporary file name"),
    ("mktemp", Notice, "predictable temporary file name"),
    ("rand", Info, "not random enough for secrets"),
];

fn dangerous(i: &Input, r: &mut Report) {
    for (name, severity, why) in DANGEROUS {
        for site in call_sites(i.prog, i.an, name).into_iter().take(50) {
            let inside = i.an.function_containing(site).map(|f| f.name.as_str()).unwrap_or("?");
            r.add(*severity, Some(site), format!("{} called in {}: {}", name, inside, why));
        }
    }
}

/// What a string looks like, if it is worth listing.
fn classify(s: &str) -> Option<(&'static str, Severity)> {
    let low = s.to_ascii_lowercase();
    let is_ip = |w: &str| {
        let parts: Vec<&str> = w.split(':').next().unwrap_or("").split('.').collect();
        parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
    };
    if ["http://", "https://", "ftp://", "ws://", "wss://"].iter().any(|p| low.contains(p)) {
        Some(("URL", Notice))
    } else if s.split(|c: char| !(c.is_ascii_digit() || c == '.' || c == ':')).any(is_ip) {
        Some(("IP address", Notice))
    } else if low.contains("software\\") || low.starts_with("hkey_") || low.contains("currentversion\\run") {
        Some(("registry key", Notice))
    } else if ["password", "passwd", "secret", "api_key", "apikey", "private key", "token="].iter().any(|p| low.contains(p)) {
        Some(("credential word", Warning))
    } else if ["cmd.exe", "powershell", "/bin/sh", "/bin/bash", "rundll32"].iter().any(|p| low.contains(p)) {
        Some(("command interpreter", Notice))
    } else if low.split_once('@').is_some_and(|(a, b)| !a.is_empty() && !a.ends_with(' ') && b.contains('.') && !b.contains(' ') && !b.starts_with('.')) && !low.contains('?') {
        Some(("e-mail address", Info))
    } else if (s.len() > 3 && s.as_bytes()[1..].starts_with(b":\\")) || ["/etc/", "/tmp/", "/proc/", "%appdata%", "%temp%"].iter().any(|p| low.contains(p)) || low.ends_with(".pdb") {
        Some(("file path", Info))
    } else {
        None
    }
}

fn strings(i: &Input, r: &mut Report) {
    for s in i.an.strings.values() {
        if let Some((what, severity)) = classify(&s.value) {
            let shown: String = s.value.chars().take(160).collect();
            r.add(severity, Some(s.addr), format!("{}: {:?}", what, shown));
        }
    }
}

const ANTI_DEBUG: &[&str] = &["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugStringA", "OutputDebugStringW", "NtSetInformationThread", "ptrace"];

fn anti_debug(i: &Input, r: &mut Report) {
    for name in ANTI_DEBUG {
        for site in call_sites(i.prog, i.an, name).into_iter().take(20) {
            r.add(Notice, Some(site), format!("calls {}", name));
        }
    }
    for (&a, insn) in &i.an.insns {
        let text = insn.format(&|_| None).to_ascii_lowercase();
        let what = match insn.mn {
            "RDTSC" => "RDTSC: reads the time stamp counter (timing checks)",
            "CPUID" => "CPUID: identifies the processor (virtual machine checks)",
            "INT" if text.ends_with("0x2d") => "INT 0x2d: behaves differently under a debugger",
            _ if text.contains("gs:[0x60]") || text.contains("fs:[0x30]") => "reads the process environment block",
            _ => continue,
        };
        r.add(Info, Some(a), what);
    }
}

fn metrics(i: &Input, r: &mut Report) {
    let an = i.an;
    let code: u64 = an.functions.values().map(|f| f.size()).sum();
    r.add(Info, None, format!("{} functions, {} instructions, {} bytes of code", an.functions.len(), an.insns.len(), code));
    // cyclomatic complexity: edges - blocks + 2
    let mut complex: Vec<(usize, Addr)> = an
        .functions
        .values()
        .filter(|f| !f.blocks.is_empty())
        .map(|f| {
            let edges: usize = f.blocks.values().map(|b| b.succs.len()).sum();
            ((edges + 2).saturating_sub(f.blocks.len()), f.entry)
        })
        .collect();
    complex.sort_by(|a, b| b.cmp(a));
    for &(c, entry) in complex.iter().take(10).filter(|c| c.0 > 5) {
        let f = &an.functions[&entry];
        let severity = if c > 50 { Notice } else { Info };
        r.add(severity, Some(entry), format!("{}: complexity {}, {} blocks", f.name, c, f.blocks.len()));
    }
    let recursive: BTreeMap<Addr, &str> = an.functions.values().filter(|f| f.calls.contains(&f.entry)).map(|f| (f.entry, f.name.as_str())).collect();
    for (a, name) in recursive {
        r.add(Info, Some(a), format!("{} calls itself", name));
    }
    let unused = an.functions.values().filter(|f| {
        !an.xrefs_to.contains_key(&f.entry) && i.prog.entry != Some(f.entry) && !i.prog.exports.iter().any(|e| e.addr == f.entry)
    });
    let unused: Vec<_> = unused.collect();
    for f in unused.iter().take(8) {
        r.add(Info, Some(f.entry), format!("{} is never referenced directly", f.name));
    }
    if unused.len() > 8 {
        r.add(Info, None, format!("{} more functions are never referenced directly", unused.len() - 8));
    }
}
