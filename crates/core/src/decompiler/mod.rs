//! Decompiler: p-code → symbolic expressions per basic block → structured pseudo-C.
//!
//! The design follows Ghidra's in spirit, simplified:
//!  * every instruction is lifted to p-code;
//!  * register liveness decides which values must survive block boundaries;
//!  * blocks are symbolically executed, folding p-code into expression trees and
//!    rewriting x86 flag logic into comparisons;
//!  * the stack pointer is tracked as `entry_sp + k`, giving named locals/params;
//!  * calling conventions recover call arguments and return values;
//!  * the control-flow graph is structured into if/else, loops and switches.

mod dataflow;
pub mod expr;
mod names;
pub(crate) use names::globals as global_names;
pub mod render;
pub mod structure;
mod typing;

use crate::analysis::{Analysis, BasicBlock, BlockEnd, Function};
use crate::arch::x86::{lift, regs, Insn, Operand};
use crate::memory::Addr;
use crate::pcode::{OpCode, PcodeOp, Space, Varnode};
use crate::program::{CallConv, Program, VarInfo};
use crate::types::{Proto, Type};
use expr::{bin, c, load, subpiece, ternary, un, var, BinOp, Expr, UnOp};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

type Key = u64;

#[derive(Clone, Debug, Default)]
pub struct Sig {
    /// Number of register parameters.
    pub nregs: usize,
    /// Number of stack parameters (after register params).
    pub nstack: usize,
    /// Return size in bytes, 0 for void.
    pub ret_size: u8,
    /// For variadic functions, the number of fixed parameters (format string is the last).
    pub variadic: Option<usize>,
    /// stdcall-style callee cleanup.
    pub callee_pops: bool,
    pub known: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Stmt {
    Assign(Expr, Expr),
    Call(Option<Expr>, Expr, Vec<Expr>),
    Eval(Expr),
    Comment(String),
    Nop,
}

#[derive(Clone, Debug)]
pub enum Term {
    Goto(Addr),
    Cond(Expr, Addr, Addr),
    /// if (cond) return callee(args);  else continue at `fall`
    CondTail(Expr, Expr, Vec<Expr>, Option<u8>, Addr),
    Switch(Expr, Vec<(Vec<u64>, Addr)>),
    Return(Option<Expr>),
    Halt,
    IndirectJump(Expr),
}

/// A statement together with the instructions it was built from.
#[derive(Clone, Debug)]
pub struct Line {
    pub stmt: Stmt,
    pub addrs: Vec<Addr>,
}

#[derive(Clone, Debug)]
pub struct BlockOut {
    pub start: Addr,
    pub stmts: Vec<Line>,
    pub term: Term,
    /// Instructions behind the terminator.
    pub term_addrs: Vec<Addr>,
    rax_at_ret: Option<Expr>,
}

/// Everything known about one decompiled function before structuring.
pub struct FuncIR {
    pub entry: Addr,
    pub name: String,
    pub sig: Sig,
    pub params: Vec<(String, u8)>,
    pub blocks: BTreeMap<Addr, BlockOut>,
    pub order: Vec<Addr>,
    pub preds: HashMap<Addr, Vec<Addr>>,
    pub succs: HashMap<Addr, Vec<Addr>>,
    pub var_sizes: BTreeMap<String, u8>,
    pub float_vars: HashSet<String>,
    pub globals: HashSet<String>,
    /// Types known from debug information, prototypes and data definitions.
    pub var_types: BTreeMap<String, Type>,
    /// Names given to stack slots by debug information, by entry offset.
    pub stack_names: BTreeMap<i64, String>,
    /// Stack slots of the variables from debug information: name and entry offset.
    pub debug_slots: Vec<(String, i64)>,
    /// Where the code stores a parameter on the stack: (automatic name, offset).
    pub spills: Vec<(String, i64)>,
}

/// Where a variable lives while the function runs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Loc {
    /// Offset from the stack pointer at function entry.
    Stack(i64),
    Global(Addr),
    /// A register parameter: the value is only there on entry.
    ParamReg(usize),
}

/// A variable of the output whose value can be read from a running program.
#[derive(Clone, Debug)]
pub struct Place {
    pub name: String,
    pub loc: Loc,
    pub ty: Type,
    /// For a register parameter, its position: on the function's first
    /// instruction the value is in that register.
    pub reg: Option<usize>,
}

/// Decompiler output: the text and, for every line, the instructions behind it.
pub struct Decompiled {
    pub code: String,
    pub lines: Vec<Vec<Addr>>,
    /// Parameters and local variables with their C types.
    pub vars: Vec<(String, String)>,
    /// Displayed name -> automatic name, for variables the user renamed.
    pub autos: HashMap<String, String>,
    pub places: Vec<Place>,
}

/// A prototype mapped onto the calling convention.
struct ProtoSig {
    sig: Sig,
    /// One name and type per integer parameter slot.
    slots: Vec<(String, u8, Type)>,
    /// `None` when the return value is not passed in the accumulator.
    ret: Option<u8>,
}

pub struct Decompiler<'a> {
    pub prog: &'a Program,
    pub an: &'a Analysis,
    sigs: RefCell<HashMap<Addr, Sig>>,
    busy: RefCell<HashSet<Addr>>,
    names: RefCell<Option<HashMap<String, Addr>>>,
}

fn known_sig(name: &str) -> Option<Sig> {
    let mut n = name.strip_prefix("__imp_").unwrap_or(name);
    let mut stdcall_bytes = None;
    if let Some(i) = n.rfind('@') {
        if i > 0 && n[i + 1..].chars().all(|c| c.is_ascii_digit()) && i + 1 < n.len() {
            stdcall_bytes = n[i + 1..].parse::<usize>().ok();
            n = &n[..i];
        }
    }
    let n = n.trim_start_matches('_');
    let s = |nregs: usize, ret: u8| Some(Sig { nregs, nstack: 0, ret_size: ret, variadic: None, callee_pops: false, known: true });
    let v = |fixed: usize| Some(Sig { nregs: fixed, nstack: 0, ret_size: 4, variadic: Some(fixed), callee_pops: false, known: true });
    let r = match n {
        "printf" | "wprintf" | "scanf" | "wscanf" => v(1),
        "fprintf" | "sprintf" | "fscanf" | "sscanf" | "fwprintf" | "swprintf" | "dprintf" => v(2),
        "snprintf" | "sprintf_s" => v(3),
        "puts" | "putchar" | "atoi" | "atol" | "close" | "fclose" | "fflush" | "abs" | "isalpha" | "isdigit"
        | "isspace" | "toupper" | "tolower" | "srand" | "rand_r" | "usleep" | "sleep" | "Sleep" | "CloseHandle"
        | "ExitProcess" | "exit" | "_exit" | "GetStdHandle" | "LoadLibraryA" | "LoadLibraryW" | "GetModuleHandleA"
        | "GetModuleHandleW" | "FreeLibrary" | "SetLastError" | "QueryPerformanceCounter" | "pthread_join_dummy" => {
            s(1, if n.contains("exit") || n.contains("Exit") || n == "Sleep" || n == "srand" || n == "SetLastError" { 0 } else { 4 })
        }
        "malloc" | "strdup" | "getenv" | "_strdup" => s(1, 8),
        "free" | "perror" => s(1, 0),
        "strlen" | "wcslen" => s(1, 8),
        "abort" | "rand" | "getchar" | "GetLastError" | "GetTickCount" | "GetCurrentProcess" | "GetCurrentThread"
        | "GetCurrentProcessId" | "GetCurrentThreadId" | "GetProcessHeap" | "getpid" => s(0, if n == "abort" { 0 } else { 4 }),
        "GetCommandLineA" | "GetCommandLineW" => s(0, 8),
        "strcmp" | "strcat" | "strcpy" | "strchr" | "strrchr" | "strstr" | "fopen" | "fputs" | "calloc" | "realloc"
        | "signal" | "GetProcAddress" | "wcscmp" | "wcscpy" | "atexit_dummy" | "setlocale" | "strcoll" => {
            let ret = match n {
                "strcmp" | "fputs" | "wcscmp" | "strcoll" => 4,
                _ => 8,
            };
            s(2, ret)
        }
        "memcpy" | "memmove" | "memset" | "strncpy" | "strncmp" | "memcmp" | "fgets" | "read" | "write" | "open"
        | "strtol" | "strtoul" | "HeapAlloc" | "HeapFree" | "mbstowcs" | "wcstombs" => {
            let ret = match n {
                "strncmp" | "memcmp" | "open" | "HeapFree" => 4,
                _ => 8,
            };
            s(3, ret)
        }
        "fwrite" | "fread" | "VirtualAlloc" | "VirtualProtect" | "MessageBoxA" | "MessageBoxW" => s(4, 8),
        "WriteFile" | "ReadFile" | "WriteConsoleA" | "WriteConsoleW" => s(5, 4),
        "CreateFileA" | "CreateFileW" => s(7, 8),
        _ => None,
    };
    let mut r = r.or_else(|| stdcall_bytes.map(|b| Sig { nregs: b / 4, nstack: 0, ret_size: 4, variadic: None, callee_pops: true, known: true }));
    if let (Some(sig), Some(b)) = (&mut r, stdcall_bytes) {
        sig.nregs = b / 4;
        sig.callee_pops = true;
    }
    r
}

/// Count printf-style conversions in a format string.
fn count_format_args(fmt: &str) -> usize {
    let b = fmt.as_bytes();
    let mut n = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            i += 1;
            if i < b.len() && b[i] == b'%' {
                i += 1;
                continue;
            }
            while i < b.len() && !b[i].is_ascii_alphabetic() {
                if b[i] == b'*' {
                    n += 1;
                }
                i += 1;
            }
            while i < b.len() && matches!(b[i], b'l' | b'h' | b'z' | b'j' | b't' | b'L' | b'q' | b'I') {
                i += 1;
            }
            if i < b.len() {
                n += 1;
            }
        }
        i += 1;
    }
    n
}

fn key_of(vn: &Varnode) -> (Key, u64) {
    let off = vn.offset;
    if off < 0x80 {
        (off & !7, off & 7)
    } else if (0x1000..0x1400).contains(&off) {
        let base = 0x1000 + ((off - 0x1000) / 0x20) * 0x20;
        (base, off - base)
    } else {
        (off, 0)
    }
}

const RSP_KEY: Key = 0x20;
/// Expression size above which a register value is bound to a temporary.
const MAX_EXPR: usize = 48;
const RAX_KEY: Key = 0;
const IP_KEY: Key = 0x288;

impl<'a> Decompiler<'a> {
    pub fn new(prog: &'a Program, an: &'a Analysis) -> Self {
        Decompiler { prog, an, sigs: RefCell::new(HashMap::new()), busy: RefCell::new(HashSet::new()), names: Default::default(), }
    }

    fn psz(&self) -> u8 {
        self.prog.ptr_size()
    }

    pub fn param_regs(&self) -> &'static [Key] {
        match self.prog.cc {
            CallConv::SysV64 => &[0x38, 0x30, 0x10, 0x08, 0x40, 0x48],
            CallConv::Win64 => &[0x08, 0x10, 0x40, 0x48],
            CallConv::Stack32 => &[],
        }
    }

    fn volatile_regs(&self) -> &'static [Key] {
        match self.prog.cc {
            CallConv::SysV64 => &[0x00, 0x08, 0x10, 0x30, 0x38, 0x40, 0x48, 0x50, 0x58],
            CallConv::Win64 => &[0x00, 0x08, 0x10, 0x40, 0x48, 0x50, 0x58],
            CallConv::Stack32 => &[0x00, 0x08, 0x10],
        }
    }


    fn full_size(&self, k: Key) -> u8 {
        if k < 0x80 {
            self.psz()
        } else if (0x1000..0x1400).contains(&k) {
            16
        } else if (0x200..0x20c).contains(&k) {
            1
        } else {
            self.psz()
        }
    }

    /// Stack displacement for the first stack argument relative to SP at the call.
    fn shadow(&self) -> i64 {
        match self.prog.cc {
            CallConv::Win64 => 0x20,
            _ => 0,
        }
    }

    // ---------------------------------------------------------------- signatures

    /// Address of a function, import or symbol by its displayed name.
    fn addr_of(&self, name: &str) -> Option<Addr> {
        let mut names = self.names.borrow_mut();
        let map = names.get_or_insert_with(|| {
            let mut m = HashMap::new();
            for s in self.prog.symbols.iter() {
                m.insert(s.name.clone(), s.addr);
            }
            for f in self.an.functions.values() {
                m.insert(f.name.clone(), f.entry);
            }
            for i in &self.prog.imports {
                m.insert(i.name.clone(), i.ext_addr);
            }
            m
        });
        map.get(name).copied()
    }

    fn proto_sig(&self, p: &Proto) -> Option<ProtoSig> {
        let db = &self.prog.types;
        let psz = self.psz() as u64;
        let mut slots = Vec::new();
        for (name, ty) in &p.params {
            let rt = db.resolve(ty);
            let size = db.size_of(ty);
            let float = matches!(rt, Type::Float(_));
            match self.prog.cc {
                CallConv::SysV64 if float => continue,
                CallConv::Stack32 => {
                    if size == 0 || size > 64 {
                        return None;
                    }
                    for i in 0..size.div_ceil(4) {
                        let n = if i == 0 { name.clone() } else { format!("{}_{}", name, i) };
                        slots.push((n, size.min(4) as u8, ty.clone()));
                    }
                }
                _ => {
                    if size == 0 || size > psz {
                        return None;
                    }
                    slots.push((name.clone(), size as u8, ty.clone()));
                }
            }
        }
        let ret = match &p.ret {
            None => Some(0),
            Some(t) => {
                let size = db.size_of(t);
                match db.resolve(t) {
                    Type::Void => Some(0),
                    Type::Float(_) => None,
                    _ if size > psz => None,
                    _ => Some(size as u8),
                }
            }
        };
        let nregs = slots.len().min(self.param_regs().len());
        let sig = Sig {
            nregs,
            nstack: slots.len() - nregs,
            ret_size: ret.unwrap_or(0),
            variadic: if p.variadic { Some(slots.len()) } else { None },
            callee_pops: p.stdcall && !self.prog.arch.is_64(),
            known: true,
        };
        Some(ProtoSig { sig, slots, ret })
    }

    pub fn sig_of(&self, target: Addr, depth: usize) -> Sig {
        let from_proto = self.prog.proto_at(target).and_then(|p| self.proto_sig(p)).map(|p| p.sig);
        if let Some(imp) = self.prog.import_at(target) {
            if let Some(mut s) = from_proto {
                if !self.prog.arch.is_64() && s.variadic.is_none() && self.is_winapi_lib(&imp.library) {
                    s.callee_pops = true;
                }
                return s;
            }
            let mut s = known_sig(&imp.name).unwrap_or_default();
            if !s.known {
                s.ret_size = 4;
            }
            if !self.prog.arch.is_64() && !s.callee_pops && s.known && self.is_winapi_lib(&imp.library) {
                s.callee_pops = true;
            }
            return s;
        }
        if let Some(f) = self.an.functions.get(&target) {
            if let Some(t) = f.thunk {
                if t != target {
                    return self.sig_of(t, depth);
                }
            }
            if let Some(s) = from_proto {
                return s;
            }
            if let Some(s) = known_sig(&f.name) {
                if self.prog.symbols.name_at(target).is_some() && !self.an.functions[&target].blocks.is_empty() {
                    // a known library routine compiled in: trust the table only for variadics
                    if s.variadic.is_some() {
                        return s;
                    }
                }
            }
        }
        if let Some(s) = self.sigs.borrow().get(&target) {
            return s.clone();
        }
        if self.busy.borrow().contains(&target) || depth > 3 {
            return Sig { nregs: 0, nstack: 0, ret_size: 4, ..Default::default() };
        }
        let Some(f) = self.an.functions.get(&target) else {
            return Sig { ret_size: 4, ..Default::default() };
        };
        self.busy.borrow_mut().insert(target);
        let ir = self.build_ir(f, depth + 1);
        self.busy.borrow_mut().remove(&target);
        let sig = ir.map(|ir| ir.sig).unwrap_or_default();
        self.sigs.borrow_mut().insert(target, sig.clone());
        sig
    }

    fn is_winapi_lib(&self, lib: &str) -> bool {
        let l = lib.to_ascii_lowercase();
        !(l.starts_with("msvcr") || l.starts_with("ucrt") || l.starts_with("api-ms-win-crt") || l.starts_with("msvcp")
            || l.starts_with("vcruntime") || l == "<external>" || l.starts_with("libc") || l.starts_with("cygwin"))
    }

    /// Name and signature for a call target.
    fn callee_info(&self, t: Addr, depth: usize) -> (String, Sig) {
        if let Some(imp) = self.prog.import_at(t) {
            return (imp.name.clone(), self.sig_of(t, depth));
        }
        let name = self.an.func_name(self.prog, t);
        if self.an.functions.contains_key(&t) {
            (name, self.sig_of(t, depth))
        } else {
            (name, Sig { ret_size: 4, ..Default::default() })
        }
    }

    /// Registers used by a variadic call: fixed params plus conversions in a
    /// format string loaded by LEA earlier in the block (all registers if unknown).
    fn variadic_reg_count(&self, before: &[(Insn, Vec<PcodeOp>)], fixed: usize) -> usize {
        let pregs = self.param_regs();
        if fixed == 0 || fixed > pregs.len() {
            return pregs.len();
        }
        let fk = pregs[fixed - 1];
        for (insn, ops) in before.iter().rev() {
            let writes = ops.iter().any(|o| o.output.map(|v| v.space == Space::Register && key_of(&v).0 == fk).unwrap_or(false));
            if !writes {
                continue;
            }
            if insn.mn == "LEA" {
                if let Some(a) = insn.ops.get(1).and_then(|o| o.mem()).and_then(|m| insn.mem_abs(m)) {
                    if let Some(st) = self.prog.memory.read_cstring(a, 4096) {
                        return (fixed + count_format_args(&st)).min(pregs.len());
                    }
                }
            }
            return pregs.len();
        }
        pregs.len()
    }

    // ---------------------------------------------------------------- IR construction

    fn lifted(&self, b: &BasicBlock) -> Vec<(Insn, Vec<PcodeOp>)> {
        b.insns.iter().filter_map(|a| self.an.insns.get(a)).map(|i| (i.clone(), lift::lift(i))).collect()
    }

    fn reg_name(&self, k: Key, size: u8) -> String {
        regs::reg_name(k, size).to_lowercase()
    }

    pub fn build_ir(&self, f: &Function, depth: usize) -> Option<FuncIR> {
        let entry = f.entry;
        // Reverse post-order.
        let mut order = Vec::new();
        {
            let mut seen = HashSet::new();
            let mut stack: Vec<(Addr, usize)> = vec![(entry, 0)];
            seen.insert(entry);
            while let Some((b, i)) = stack.pop() {
                let succs = &f.blocks.get(&b)?.succs;
                if i < succs.len() {
                    stack.push((b, i + 1));
                    let s = succs[i];
                    if f.blocks.contains_key(&s) && seen.insert(s) {
                        stack.push((s, 0));
                    }
                } else {
                    order.push(b);
                }
            }
            order.reverse();
        }
        let lifted: HashMap<Addr, Vec<(Insn, Vec<PcodeOp>)>> =
            order.iter().map(|&b| (b, self.lifted(&f.blocks[&b]))).collect();
        let preds: HashMap<Addr, Vec<Addr>> = order
            .iter()
            .map(|&b| (b, f.blocks[&b].preds.iter().copied().filter(|p| lifted.contains_key(p)).collect()))
            .collect();
        let succs: HashMap<Addr, Vec<Addr>> = order.iter().map(|&b| (b, f.blocks[&b].succs.clone())).collect();

        // ---- liveness
        let mut uses: HashMap<Addr, BTreeSet<Key>> = HashMap::new();
        let mut defs: HashMap<Addr, BTreeSet<Key>> = HashMap::new();
        let mut size_votes: HashMap<Key, HashMap<u8, usize>> = HashMap::new();
        let mut rax_def: HashMap<Addr, bool> = HashMap::new();
        for &b in &order {
            let mut rdef = false;
            let mut u = BTreeSet::new();
            let mut d = BTreeSet::new();
            let blk = &f.blocks[&b];
            let use_k = |k: Key, d: &BTreeSet<Key>, u: &mut BTreeSet<Key>| {
                if k != RSP_KEY && k != IP_KEY && !d.contains(&k) {
                    u.insert(k);
                }
            };
            for (idx, (insn, ops)) in lifted[&b].iter().enumerate() {
                let is_last = idx + 1 == lifted[&b].len();
                for op in ops {
                    for vn in &op.inputs {
                        if vn.space == Space::Register {
                            let (k, sub) = key_of(vn);
                            // Upward-exposed reads (seeing the incoming value) decide the
                            // variable's size; other reads only count as a weak fallback.
                            if sub == 0 {
                                let w = if d.contains(&k) { 1 } else { 1000 };
                                *size_votes.entry(k).or_default().entry(vn.size).or_default() += w;
                            }
                        }
                    }
                    // writes vote too (a 32-bit write zero-extends into the full register)
                    if let Some(o) = &op.output {
                        if o.space == Space::Register {
                            let (k, sub) = key_of(o);
                            if sub == 0 && k != RSP_KEY {
                                let sz = if op.opcode == OpCode::IntZExt { op.inputs[0].size } else { o.size };
                                *size_votes.entry(k).or_default().entry(sz).or_default() += 1;
                            }
                        }
                    }
                }
                if insn.mn == "CALL" {
                    let target = match insn.ops.first() {
                        Some(Operand::Rel(t)) => Some(*t),
                        _ => self.an.indirect_target(self.prog, insn),
                    };
                    for op in ops {
                        if op.opcode == OpCode::Store || op.opcode == OpCode::Call {
                            continue;
                        }
                        for vn in &op.inputs {
                            if vn.space == Space::Register {
                                use_k(key_of(vn).0, &d, &mut u);
                            }
                        }
                    }
                    let n = match target {
                        Some(t) => {
                            let s = self.sig_of(t, depth);
                            if let Some(fixed) = s.variadic {
                                self.variadic_reg_count(&lifted[&b][..idx], fixed)
                            } else if s.known || self.an.functions.contains_key(&t) {
                                s.nregs.min(self.param_regs().len())
                            } else {
                                self.param_regs().len()
                            }
                        }
                        None => self.param_regs().len(),
                    };
                    for &k in &self.param_regs()[..n.min(self.param_regs().len())] {
                        use_k(k, &d, &mut u);
                    }
                    for &k in self.volatile_regs() {
                        d.insert(k);
                    }
                    for fl in [regs::CF, regs::ZF, regs::SF, regs::OF, regs::PF] {
                        d.insert(fl);
                    }
                    // a call's result only counts once something else defines RAX
                    rdef = false;
                    continue;
                }
                if insn.mn.starts_with("CMOV") {
                    if let Some(Operand::Reg(r)) = insn.ops.first() {
                        use_k(key_of(&Varnode::reg(r.offset(), r.size)).0, &d, &mut u);
                    }
                }
                for op in ops {
                    for vn in &op.inputs {
                        if vn.space == Space::Register {
                            use_k(key_of(vn).0, &d, &mut u);
                        }
                    }
                    if op.opcode == OpCode::Return {
                        use_k(RAX_KEY, &d, &mut u);
                    }
                    if let Some(o) = &op.output {
                        if o.space == Space::Register {
                            let (k, sub) = key_of(o);
                            if sub == 0 && o.size >= self.full_size(k).min(4) {
                                d.insert(k);
                            }
                            if k == RAX_KEY {
                                rdef = true;
                            }
                        }
                    }
                }
                if is_last {
                    if let BlockEnd::TailCall(t) = blk.kind {
                        let s = self.sig_of(t, depth);
                        let n = if s.known || self.an.functions.contains_key(&t) { s.nregs } else { self.param_regs().len() };
                        for &k in &self.param_regs()[..n.min(self.param_regs().len())] {
                            use_k(k, &d, &mut u);
                        }
                    }
                }
            }
            uses.insert(b, u);
            defs.insert(b, d);
            rax_def.insert(b, rdef);
        }
        let mut live_in: HashMap<Addr, BTreeSet<Key>> = order.iter().map(|&b| (b, BTreeSet::new())).collect();
        let mut changed = true;
        let mut iters = 0;
        while changed && iters < 200 {
            changed = false;
            iters += 1;
            for &b in order.iter().rev() {
                let mut out = BTreeSet::new();
                for s in &succs[&b] {
                    if let Some(li) = live_in.get(s) {
                        out.extend(li.iter().copied());
                    }
                }
                let mut inn = uses[&b].clone();
                for k in out {
                    if !defs[&b].contains(&k) {
                        inn.insert(k);
                    }
                }
                if inn != live_in[&b] {
                    live_in.insert(b, inn);
                    changed = true;
                }
            }
        }

        // ---- does a non-call definition of RAX reach each block's end?
        let mut rax_out: HashMap<Addr, bool> = order.iter().map(|&b| (b, rax_def[&b])).collect();
        let mut call_kills: HashMap<Addr, bool> = HashMap::new();
        for &b in &order {
            let kills = lifted[&b].iter().any(|(i, _)| i.mn == "CALL");
            call_kills.insert(b, kills);
        }
        loop {
            let mut ch = false;
            for &b in &order {
                if rax_out[&b] {
                    continue;
                }
                if call_kills[&b] {
                    continue;
                }
                if preds[&b].iter().any(|p| rax_out[p]) {
                    rax_out.insert(b, true);
                    ch = true;
                }
            }
            if !ch {
                break;
            }
        }

        // ---- parameters (register)
        let own = self.prog.proto_at(entry).and_then(|p| self.proto_sig(p));
        let entry_live = &live_in[&entry];
        let mut nregs = 0;
        for (i, k) in self.param_regs().iter().enumerate() {
            if entry_live.contains(k) {
                nregs = i + 1;
            }
        }
        if let Some(o) = &own {
            nregs = if o.sig.variadic.is_some() { nregs.max(o.sig.nregs) } else { o.sig.nregs };
        }
        let proto_sizes: Vec<u8> = own.as_ref().map(|o| o.slots.iter().map(|s| s.1).collect()).unwrap_or_default();
        let param_keys: HashMap<Key, usize> = self.param_regs()[..nregs].iter().enumerate().map(|(i, &k)| (k, i)).collect();
        let dom_size = |k: Key| -> u8 {
            let full = self.full_size(k);
            match size_votes.get(&k) {
                Some(v) => {
                    let best = v.iter().max_by_key(|(s, n)| (**n, **s)).map(|(s, _)| *s).unwrap_or(full);
                    if best == 1 && k < 0x80 && v.get(&4).is_some() {
                        4
                    } else {
                        best.min(full)
                    }
                }
                None => full.min(if k < 0x80 { 4 } else { full }),
            }
        };
        // Parameter registers that are reused for unrelated values after the
        // incoming value dies get a separate variable (a poor man's live-range split).
        let mut split: HashMap<Key, HashSet<Addr>> = HashMap::new();
        let mut alt: HashMap<Key, (String, u8)> = HashMap::new();
        for &k in param_keys.keys() {
            let mut reach: HashSet<Addr> = HashSet::new();
            reach.insert(entry);
            let mut work = vec![entry];
            while let Some(b) = work.pop() {
                if defs[&b].contains(&k) {
                    continue;
                }
                for s in &succs[&b] {
                    if live_in.contains_key(s) && reach.insert(*s) {
                        work.push(*s);
                    }
                }
            }
            let conflict = order.iter().any(|b| *b != entry && live_in[b].contains(&k) && reach.contains(b));
            if !conflict {
                let sz = dom_size(k);
                alt.insert(k, (self.reg_name(k, sz), sz));
                split.insert(k, reach);
            }
        }
        let regvars: HashMap<Key, (String, u8)> = HashMap::new();
        let regvar = |k: Key, regvars: &mut HashMap<Key, (String, u8)>| -> (String, u8) {
            if let Some(v) = regvars.get(&k) {
                return v.clone();
            }
            let size = match param_keys.get(&k).and_then(|&i| proto_sizes.get(i)) {
                Some(&s) => s.min(self.full_size(k)),
                None => dom_size(k),
            };
            let name = if let Some(i) = param_keys.get(&k) {
                format!("param_{}", i + 1)
            } else if k == 0x110 || k == 0x118 {
                format!("in_{}", regs::reg_name(k, 8))
            } else if (0x200..0x20c).contains(&k) {
                format!("{}", regs::reg_name(k, 1).to_lowercase())
            } else {
                self.reg_name(k, size)
            };
            regvars.insert(k, (name.clone(), size));
            (name, size)
        };

        // stack variables named by debug information
        let info = self.prog.funcs_info.get(&entry);
        let mut stack_vars: BTreeMap<i64, VarInfo> = info.map(|i| i.stack.clone()).unwrap_or_default();
        if let Some(i) = info.filter(|i| !i.frame_sp.is_empty()) {
            let sp = prologue_sp(lifted.get(&entry).map(|v| v.as_slice()).unwrap_or(&[]), self.psz());
            for (off, v) in &i.frame_sp {
                stack_vars.entry(sp + off).or_insert_with(|| v.clone());
            }
        }
        let mut ctx = Ctx {
            stack_vars,
            stack_names: BTreeMap::new(),
            spills: Vec::new(),
            var_types: BTreeMap::new(),
            d: self,
            f,
            depth,
            temps: 0,
            var_sizes: BTreeMap::new(),
            float_vars: HashSet::new(),
            globals: HashSet::new(),
            regvars,
            regvar_fn: &regvar,
            max_stack_param: 0,
            ret_size_votes: Vec::new(),
            stack_loads_pos: BTreeSet::new(),
            split,
            alt,
            cur_block: entry,
        };

        let mut outs: BTreeMap<Addr, BlockOut> = BTreeMap::new();
        let mut exit_states: HashMap<Addr, State> = HashMap::new();
        for &b in &order {
            let p = &preds[&b];
            let inherit = b != entry && p.len() == 1 && exit_states.contains_key(&p[0]);
            let mut st = if inherit {
                exit_states[&p[0]].clone()
            } else {
                let mut s = State::default();
                if b == entry {
                    s.regs.insert(RSP_KEY, Expr::StackAddr(0, self.psz()));
                } else if let Some(pp) = p.iter().find(|x| exit_states.contains_key(x)) {
                    let ps = &exit_states[pp];
                    for k in [RSP_KEY, regs::RBP as u64 * 8] {
                        if let Some(e @ Expr::StackAddr(..)) = ps.regs.get(&k) {
                            s.regs.insert(k, e.clone());
                        }
                    }
                }
                if !s.regs.contains_key(&RSP_KEY) {
                    s.regs.insert(RSP_KEY, var("rsp_unknown", self.psz()));
                }
                s
            };
            st.uniq.clear();
            ctx.cur_block = b;
            // successors that will not inherit our state need live registers flushed
            let flush_live: BTreeSet<Key> = succs[&b]
                .iter()
                .filter(|s| **s == entry || preds.get(*s).map(|p| p.len() != 1).unwrap_or(true))
                .flat_map(|s| live_in.get(s).cloned().unwrap_or_default())
                .collect();
            let out = ctx.run_block(&f.blocks[&b], &lifted[&b], &mut st, &flush_live);
            outs.insert(b, out);
            exit_states.insert(b, st);
        }

        // ---- return value
        let tail_value = |o: &BlockOut| -> bool {
            let is_tmp = |e: &Expr| matches!(e, Expr::Var(n, _) if is_temp(n));
            matches!(f.blocks[&o.start].kind, BlockEnd::TailCall(_))
                && o.rax_at_ret.as_ref().map(|e| is_tmp(e) || matches!(e, Expr::Un(UnOp::ZExt, x, _) if is_tmp(x))).unwrap_or(false)
        };
        let any_ret_value = outs.values().any(|o| {
            o.rax_at_ret.is_some() && (rax_out[&o.start] || tail_value(o))
        });
        let ret_size = if any_ret_value {
            let mut votes: HashMap<u8, usize> = HashMap::new();
            for o in outs.values() {
                if let Some(e) = &o.rax_at_ret {
                    let s = match e {
                        Expr::Un(UnOp::ZExt, x, _) => x.size(),
                        other => other.size(),
                    };
                    // constants are weak evidence (xor eax,eax / mov eax,imm are 32-bit anyway)
                    let w = match e.konst() {
                        Some(k) => {
                            let s = if crate::util::sext(k, e.size()) == crate::util::sext(k, 4) { 4 } else { s };
                            *votes.entry(s).or_default() += 1;
                            continue;
                        }
                        None => 100,
                    };
                    *votes.entry(s).or_default() += w;
                }
            }
            votes.into_iter().max_by_key(|(s, n)| (*n, *s)).map(|(s, _)| s).unwrap_or(4)
        } else {
            0
        };
        let ret_size = own.as_ref().and_then(|o| o.ret).unwrap_or(ret_size);
        for o in outs.values_mut() {
            if let Term::Return(r) = &mut o.term {
                *r = if ret_size > 0 {
                    o.rax_at_ret.take().map(|e| un(UnOp::Trunc, e, ret_size))
                } else {
                    None
                };
            }
        }

        let ret_imm = f.blocks.values().find_map(|b| {
            let last = self.an.insns.get(&b.last())?;
            if last.mn == "RET" {
                last.ops.first().and_then(|o| o.imm())
            } else {
                None
            }
        });
        let nstack = match ret_imm {
            Some(n) if n > 0 => n as usize / self.psz() as usize,
            _ => ctx.max_stack_param,
        };
        let nstack = match &own {
            Some(o) if o.sig.variadic.is_none() => o.sig.nstack,
            _ => nstack,
        };
        let sig = Sig {
            nregs,
            nstack,
            ret_size,
            variadic: own.as_ref().and_then(|o| o.sig.variadic),
            callee_pops: ret_imm.map(|n| n > 0).unwrap_or(false),
            known: true,
        };

        let mut params: Vec<(String, u8)> = Vec::new();
        for i in 0..nregs {
            let k = self.param_regs()[i];
            let (n, s) = (ctx.regvar_fn)(k, &mut ctx.regvars);
            params.push((n, s));
        }
        let first_stack = nregs.max(match self.prog.cc {
            CallConv::SysV64 => 6,
            CallConv::Win64 => 4,
            CallConv::Stack32 => 0,
        });
        for i in 0..nstack {
            let name = format!("param_{}", first_stack + i + 1);
            let size = ctx.var_sizes.get(&name).copied().unwrap_or(self.psz().min(4));
            params.push((name, size));
        }
        // Register-held variables get Ghidra-style names (iVar3, lVar5, ...).
        let mut rename: HashMap<String, String> = HashMap::new();
        let mut regnames: Vec<(String, u8, bool)> = ctx
            .regvars
            .iter()
            .filter(|(_, (n, _))| !n.starts_with("param_") && !n.starts_with("in_"))
            .map(|(k, (n, s))| (n.clone(), *s, (0x200..0x20c).contains(k)))
            .chain(ctx.alt.iter().map(|(_, (n, s))| (n.clone(), *s, false)))
            .collect();
        regnames.dedup();
        regnames.sort();
        let mut counter = ctx.temps;
        for (n, s, is_flag) in regnames {
            counter += 1;
            let size = ctx.var_sizes.get(&n).copied().unwrap_or(s);
            let pre = if is_flag {
                "bVar"
            } else if ctx.float_vars.contains(&n) {
                if size == 4 { "fVar" } else { "dVar" }
            } else {
                match size {
                    1 => "cVar",
                    2 => "sVar",
                    4 => "iVar",
                    8 => "lVar",
                    _ => "uVar",
                }
            };
            rename.insert(n, format!("{}{}", pre, counter));
        }
        // prototype names and types for the parameters
        if let Some(o) = &own {
            for (i, (name, _, ty)) in o.slots.iter().enumerate() {
                let auto = format!("param_{}", i + 1);
                if let Some(p) = params.iter_mut().find(|p| p.0 == auto) {
                    p.0 = name.clone();
                    ctx.var_types.insert(name.clone(), ty.clone());
                    if *name != auto {
                        rename.insert(auto, name.clone());
                    }
                }
            }
        }
        if !rename.is_empty() {
            for o in outs.values_mut() {
                map_block(o, &|e| rename_vars(e, &rename));
            }
            let vs: BTreeMap<String, u8> = ctx.var_sizes.iter().map(|(k, v)| (rename.get(k).cloned().unwrap_or(k.clone()), *v)).collect();
            ctx.var_sizes = vs;
            ctx.float_vars = ctx.float_vars.iter().map(|k| rename.get(k).cloned().unwrap_or(k.clone())).collect();
        }
        for (off, v) in ctx.stack_vars.iter().filter(|(o, _)| **o < 0) {
            ctx.stack_names.entry(*off).or_insert_with(|| v.name.clone());
            if let Some(t) = &v.ty {
                ctx.var_types.entry(v.name.clone()).or_insert_with(|| t.clone());
            }
        }
        let debug_slots = ctx.stack_vars.iter().map(|(o, v)| (v.name.clone(), *o)).collect();
        let mut ir = FuncIR {
            debug_slots,
            spills: ctx.spills,
            entry,
            name: f.name.clone(),
            sig,
            params,
            blocks: outs,
            order,
            preds,
            succs,
            var_sizes: ctx.var_sizes,
            float_vars: ctx.float_vars,
            globals: ctx.globals,
            var_types: ctx.var_types,
            stack_names: ctx.stack_names,
        };
        cleanup(&mut ir);
        dataflow::optimize(&mut ir);
        cleanup(&mut ir);
        Some(ir)
    }

    /// Decompile a function to C text.
    pub fn decompile(&self, entry: Addr) -> crate::Result<String> {
        Ok(self.decompile_full(entry)?.code)
    }

    /// Decompile, keeping the line to address mapping.
    pub fn decompile_full(&self, entry: Addr) -> crate::Result<Decompiled> {
        let f = self
            .an
            .functions
            .get(&entry)
            .ok_or_else(|| crate::Error(format!("no function at {:x}", entry)))?;
        self.busy.borrow_mut().insert(entry);
        let ir = self.build_ir(f, 0);
        self.busy.borrow_mut().remove(&entry);
        let ir = ir.ok_or_else(|| crate::Error("could not build IR".into()))?;
        self.sigs.borrow_mut().insert(entry, ir.sig.clone());
        let tree = structure::structure(&ir);
        Ok(render::render(self, &ir, &tree))
    }
}

// -------------------------------------------------------------------- block execution

#[derive(Clone, Default)]
struct State {
    regs: HashMap<Key, Expr>,
    uniq: HashMap<u64, Expr>,
}

struct Pending {
    off: i64,
    stmt: usize,
    val: Expr,
}

struct Ctx<'a, 'b> {
    stack_vars: BTreeMap<i64, VarInfo>,
    stack_names: BTreeMap<i64, String>,
    spills: Vec<(String, i64)>,
    var_types: BTreeMap<String, Type>,
    d: &'b Decompiler<'a>,
    f: &'b Function,
    depth: usize,
    temps: usize,
    var_sizes: BTreeMap<String, u8>,
    float_vars: HashSet<String>,
    globals: HashSet<String>,
    regvars: HashMap<Key, (String, u8)>,
    regvar_fn: &'b dyn Fn(Key, &mut HashMap<Key, (String, u8)>) -> (String, u8),
    max_stack_param: usize,
    #[allow(dead_code)]
    ret_size_votes: Vec<u8>,
    stack_loads_pos: BTreeSet<i64>,
    split: HashMap<Key, HashSet<Addr>>,
    alt: HashMap<Key, (String, u8)>,
    cur_block: Addr,
}

struct BlockRun {
    stmts: Vec<Stmt>,
    pending: Vec<Pending>,
    written: BTreeSet<Key>,
}

impl<'a, 'b> Ctx<'a, 'b> {
    fn prog(&self) -> &'a Program {
        self.d.prog
    }

    fn regvar(&mut self, k: Key) -> (String, u8) {
        (self.regvar_fn)(k, &mut self.regvars)
    }

    /// Variable that carries register `k` across block boundaries.
    fn flushvar(&mut self, k: Key) -> (String, u8) {
        if let Some(a) = self.alt.get(&k) {
            return a.clone();
        }
        self.regvar(k)
    }

    fn flushed_expr(&mut self, k: Key) -> Expr {
        let full = self.d.full_size(k);
        let (name, size) = self.flushvar(k);
        if size < full {
            un(UnOp::ZExt, var(&name, size), full)
        } else {
            var(&name, size)
        }
    }

    fn initial(&mut self, k: Key) -> Expr {
        if k == RSP_KEY {
            return var("rsp", self.d.psz());
        }
        if let Some(r) = self.split.get(&k) {
            if !r.contains(&self.cur_block) {
                return self.flushed_expr(k);
            }
        }
        let full = self.d.full_size(k);
        let (name, size) = self.regvar(k);
        if size < full {
            un(UnOp::ZExt, var(&name, size), full)
        } else {
            var(&name, size)
        }
    }

    fn new_temp(&mut self, size: u8, is_bool: bool) -> Expr {
        self.temps += 1;
        let p = if is_bool {
            "bVar"
        } else {
            match size {
                1 => "cVar",
                2 => "sVar",
                4 => "iVar",
                8 => "lVar",
                _ => "uVar",
            }
        };
        let name = format!("{}{}", p, self.temps);
        self.var_sizes.insert(name.clone(), size);
        var(&name, size)
    }

    fn note_var(&mut self, name: &str, size: u8) {
        let e = self.var_sizes.entry(name.to_string()).or_insert(size);
        if size > *e {
            *e = size;
        }
    }

    fn get_reg(&mut self, st: &State, vn: &Varnode) -> Expr {
        let (k, sub) = key_of(vn);
        if k == 0x110 || k == 0x118 {
            let n = format!("in_{}", regs::reg_name(k, 8));
            return var(&n, vn.size);
        }
        let full = match st.regs.get(&k) {
            Some(e) => e.clone(),
            None => self.initial(k),
        };
        if sub == 0 {
            let fs = full.size();
            if vn.size == fs {
                full
            } else if vn.size < fs {
                un(UnOp::Trunc, full, vn.size)
            } else {
                un(UnOp::ZExt, full, vn.size)
            }
        } else {
            subpiece(full, sub, vn.size)
        }
    }

    fn eval(&mut self, st: &State, vn: &Varnode) -> Expr {
        match vn.space {
            Space::Const => c(vn.offset, vn.size),
            Space::Register => self.get_reg(st, vn),
            Space::Unique => st.uniq.get(&vn.offset).cloned().unwrap_or_else(|| var("unique", vn.size)),
            Space::Ram => c(vn.offset, vn.size),
        }
    }

    fn set_out(&mut self, st: &mut State, run: &mut BlockRun, vn: &Varnode, e: Expr) {
        match vn.space {
            Space::Unique => {
                st.uniq.insert(vn.offset, e);
            }
            Space::Register => {
                let (k, sub) = key_of(vn);
                if k == IP_KEY {
                    return;
                }
                run.written.insert(k);
                if sub == 0 {
                    // keep expression trees bounded: big values go into a temporary
                    let e = if e.node_count(MAX_EXPR + 1) > MAX_EXPR {
                        let (inner, wrap) = match e {
                            Expr::Un(UnOp::ZExt, x, s) => (*x, Some(s)),
                            other => (other, None),
                        };
                        let t = self.new_temp(inner.size(), inner.is_bool());
                        run.stmts.push(Stmt::Assign(t.clone(), inner));
                        match wrap {
                            Some(s) => un(UnOp::ZExt, t, s),
                            None => t,
                        }
                    } else {
                        e
                    };
                    st.regs.insert(k, e);
                } else {
                    // partial high-byte write: value becomes opaque
                    let init = self.initial(k);
                    st.regs.insert(k, init);
                }
            }
            _ => {}
        }
    }

    /// Is `e` the unmodified entry value of a callee-saved register?
    fn is_saved_reg(&mut self, e: &Expr) -> bool {
        for k in (0..0x80).step_by(8) {
            if k != RSP_KEY && !self.d.param_regs()[..].contains(&k) {
                let init = self.initial(k);
                if *e == init || un(UnOp::Trunc, init.clone(), e.size()) == *e {
                    return true;
                }
            }
        }
        false
    }

    /// The debug-info variable (or member of it) at a stack offset.
    fn debug_stack_var(&mut self, off: i64, size: u8) -> Option<String> {
        if off >= 0 {
            return None;
        }
        let (&start, v) = self.stack_vars.range(..=off).next_back()?;
        let v = v.clone();
        let db = &self.d.prog.types;
        let Some(ty) = v.ty else {
            return (start == off).then(|| v.name.clone());
        };
        let total = db.size_of(&ty) as i64;
        let (name, ty) = if db.is_aggregate(&ty) {
            if off >= start + total {
                return None;
            }
            if off == start && size as i64 == total {
                (v.name.clone(), ty)
            } else {
                let (path, mt) = db.member_at(&ty, (off - start) as u64, size as u64)?;
                (format!("{}{}", v.name, path), mt)
            }
        } else if start == off {
            (v.name.clone(), ty)
        } else {
            return None;
        };
        self.stack_names.insert(off, name.clone());
        self.var_types.insert(name.clone(), ty);
        Some(name)
    }

    fn stack_name(&mut self, off: i64, size: u8) -> String {
        if let Some(n) = self.debug_stack_var(off, size) {
            self.note_var(&n, size);
            return n;
        }
        let psz = self.d.psz() as i64;
        let name = if off < 0 {
            format!("local_{:x}", -off)
        } else {
            let first = match self.prog().cc {
                CallConv::SysV64 => {
                    if off >= 8 {
                        Some((6 + (off - 8) / 8) as usize)
                    } else {
                        None
                    }
                }
                CallConv::Win64 => {
                    if off >= 8 {
                        Some(((off - 8) / 8) as usize)
                    } else {
                        None
                    }
                }
                CallConv::Stack32 => {
                    if off >= 4 {
                        Some(((off - 4) / 4) as usize)
                    } else {
                        None
                    }
                }
            };
            match first {
                Some(i) if (off - psz) % psz == 0 || self.prog().cc == CallConv::Stack32 && (off - 4) % 4 == 0 => {
                    let regparams = match self.prog().cc {
                        CallConv::SysV64 => 6,
                        _ => 0,
                    };
                    let stack_idx = i + 1 - regparams;
                    if self.prog().cc != CallConv::Win64 || i >= 4 {
                        self.max_stack_param = self.max_stack_param.max(stack_idx);
                    }
                    if self.prog().cc == CallConv::Win64 && i < 4 {
                        format!("param_{}", i + 1)
                    } else {
                        format!("param_{}", i + 1)
                    }
                }
                _ => format!("in_stack_{:08x}", off),
            }
        };
        self.note_var(&name, size);
        name
    }

    fn global_name(&mut self, a: Addr, size: u8) -> String {
        let prog = self.d.prog;
        if let Some((&start, ty)) = prog.data_types.range(..=a).next_back() {
            let total = prog.types.size_of(ty);
            if prog.types.is_aggregate(ty) && a < start + total && !(a == start && size as u64 == total) {
                if let Some((path, mt)) = prog.types.member_at(ty, a - start, size as u64) {
                    let n = format!("{}{}", self.d.an.name_for(prog, start).unwrap_or_else(|| format!("DAT_{}", prog.format_addr(start))), path);
                    self.globals.insert(n.clone());
                    self.var_types.insert(n.clone(), mt);
                    return n;
                }
            } else if a == start {
                let n = self.d.an.name_for(prog, a).unwrap_or_else(|| format!("DAT_{}", prog.format_addr(a)));
                self.var_types.insert(n, ty.clone());
            }
        }
        let n = self
            .d
            .an
            .name_for(self.prog(), a)
            .unwrap_or_else(|| format!("DAT_{}", self.prog().format_addr(a)));
        self.globals.insert(n.clone());
        n
    }

    fn do_load(&mut self, st: &mut State, addr: Expr, size: u8, cur_sp: Option<i64>) -> Expr {
        match addr {
            Expr::StackAddr(off, _) => {
                if off > 0 && cur_sp.map(|s| off >= s).unwrap_or(true) {
                    self.stack_loads_pos.insert(off);
                }
                let n = self.stack_name(off, size);
                var(&n, size)
            }
            Expr::Const(a, _) if self.prog().memory.is_mapped(a) => {
                let psz = self.d.psz();
                if size == psz {
                    if let Some(p) = self.prog().read_ptr(a) {
                        if let Some(imp) = self.prog().import_at(p) {
                            if !self.prog().memory.is_writable(a) || self.prog().imports.iter().any(|i| i.slots.contains(&a)) {
                                return var(&imp.name.clone(), psz);
                            }
                        }
                    }
                }
                let _ = st;
                let n = self.global_name(a, size);
                var(&n, size)
            }
            other => load(other, size),
        }
    }

    fn materialize(&mut self, st: &mut State, run: &mut BlockRun, k: Key) {
        let Some(e) = st.regs.get(&k).cloned() else { return };
        let (inner, wrap) = match &e {
            Expr::Un(UnOp::ZExt, x, s) => ((**x).clone(), Some(*s)),
            other => (other.clone(), None),
        };
        if matches!(inner, Expr::Const(..) | Expr::StackAddr(..)) {
            return;
        }
        let t = self.new_temp(inner.size(), inner.is_bool());
        run.stmts.push(Stmt::Assign(t.clone(), inner));
        st.regs.insert(k, match wrap {
            Some(s) => un(UnOp::ZExt, t, s),
            None => t,
        });
    }

    /// Before `name` is reassigned, snapshot any live expression that reads it.
    fn invalidate_var(&mut self, st: &mut State, run: &mut BlockRun, name: &str) {
        let keys: Vec<Key> = st.regs.iter().filter(|(_, e)| e.mentions_var(name)).map(|(k, _)| *k).collect();
        for k in keys {
            let init = self.initial(k);
            if st.regs.get(&k) == Some(&init) {
                continue;
            }
            self.materialize(st, run, k);
        }
        let uk: Vec<u64> = st.uniq.iter().filter(|(_, e)| e.mentions_var(name)).map(|(k, _)| *k).collect();
        for u in uk {
            let e = st.uniq[&u].clone();
            let t = self.new_temp(e.size(), e.is_bool());
            run.stmts.push(Stmt::Assign(t.clone(), e));
            st.uniq.insert(u, t);
        }
    }

    /// Before memory changes, snapshot expressions that read memory.
    fn invalidate_memory(&mut self, st: &mut State, run: &mut BlockRun) {
        let globals = self.globals.clone();
        let keys: Vec<Key> = st
            .regs
            .iter()
            .filter(|(_, e)| e.has_load() || e.any(&|x| matches!(x, Expr::Var(n, _) if globals.contains(n))))
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            self.materialize(st, run, k);
        }
    }

    fn assign_var(&mut self, st: &mut State, run: &mut BlockRun, name: &str, size: u8, val: Expr) -> Option<usize> {
        let lhs = var(name, size);
        if val == lhs {
            return None;
        }
        if matches!(&val, Expr::Bin(op, ..) if op.is_float()) || matches!(&val, Expr::Un(UnOp::I2F | UnOp::F2F | UnOp::FSqrt, ..)) {
            self.float_vars.insert(name.to_string());
        }
        self.invalidate_var(st, run, name);
        self.note_var(name, size);
        run.stmts.push(Stmt::Assign(lhs, val));
        Some(run.stmts.len() - 1)
    }

    fn do_store(&mut self, st: &mut State, run: &mut BlockRun, insn: &Insn, addr: Expr, val: Expr) {
        let size = val.size();
        match addr {
            Expr::StackAddr(off, _) => {
                if off == 0 {
                    return;
                }
                if self.is_saved_reg(&val) {
                    return;
                }
                if insn.mn == "PUSH" {
                    if let Expr::Var(n, _) = &val {
                        if n == "rbp" || n == "ebp" {
                            return;
                        }
                    }
                }
                let source = match &val {
                    Expr::Un(UnOp::Trunc, x, _) => x,
                    other => other,
                };
                if let Expr::Var(n, _) = source {
                    if n.starts_with("param_") {
                        self.spills.push((n.clone(), off));
                    }
                }
                let name = self.stack_name(off, size);
                if let Some(idx) = self.assign_var(st, run, &name, size, val.clone()) {
                    run.pending.retain(|p| p.off != off);
                    run.pending.push(Pending { off, stmt: idx, val });
                }
            }
            Expr::Const(a, _) if self.prog().memory.is_mapped(a) => {
                let n = self.global_name(a, size);
                self.invalidate_memory(st, run);
                self.assign_var(st, run, &n, size, val);
            }
            other => {
                self.invalidate_memory(st, run);
                run.stmts.push(Stmt::Assign(load(other, size), val));
            }
        }
    }

    fn cur_sp(&self, st: &State) -> Option<i64> {
        match st.regs.get(&RSP_KEY) {
            Some(Expr::StackAddr(o, _)) => Some(*o),
            _ => None,
        }
    }

    fn exec(&mut self, st: &mut State, run: &mut BlockRun, insn: &Insn, op: &PcodeOp) {
        use OpCode as O;
        let ins: Vec<Expr> = op.inputs.iter().map(|v| self.eval(st, v)).collect();
        let osz = op.output.map(|o| o.size).unwrap_or(1);
        let b = |o: BinOp, ins: &Vec<Expr>| bin(o, ins[0].clone(), ins[1].clone(), osz);
        let e = match op.opcode {
            O::Copy => ins[0].clone(),
            O::Load => {
                let sp = self.cur_sp(st);
                self.do_load(st, ins[0].clone(), osz, sp)
            }
            O::Store => {
                self.do_store(st, run, insn, ins[0].clone(), ins[1].clone());
                return;
            }
            O::IntAdd => b(BinOp::Add, &ins),
            O::IntSub => b(BinOp::Sub, &ins),
            O::IntMult => b(BinOp::Mul, &ins),
            O::IntDiv => b(BinOp::Div, &ins),
            O::IntSDiv => b(BinOp::SDiv, &ins),
            O::IntRem => b(BinOp::Rem, &ins),
            O::IntSRem => b(BinOp::SRem, &ins),
            O::IntAnd => b(BinOp::And, &ins),
            O::IntOr => b(BinOp::Or, &ins),
            O::IntXor => b(BinOp::Xor, &ins),
            O::IntLeft => b(BinOp::Shl, &ins),
            O::IntRight => b(BinOp::Shr, &ins),
            O::IntSRight => b(BinOp::Sar, &ins),
            O::IntEqual => b(BinOp::Eq, &ins),
            O::IntNotEqual => b(BinOp::Ne, &ins),
            O::IntLess => b(BinOp::Lt, &ins),
            O::IntLessEqual => b(BinOp::Le, &ins),
            O::IntSLess => b(BinOp::SLt, &ins),
            O::IntSLessEqual => b(BinOp::SLe, &ins),
            O::IntCarry => b(BinOp::Carry, &ins),
            O::IntSCarry => b(BinOp::SCarry, &ins),
            O::IntSBorrow => b(BinOp::SBorrow, &ins),
            O::BoolAnd => b(BinOp::BoolAnd, &ins),
            O::BoolOr => b(BinOp::BoolOr, &ins),
            O::BoolXor => b(BinOp::Ne, &ins),
            O::BoolNegate => un(UnOp::BoolNot, ins[0].clone(), 1),
            O::Int2Comp => un(UnOp::Neg, ins[0].clone(), osz),
            O::IntNegate => un(UnOp::Not, ins[0].clone(), osz),
            O::IntZExt => un(UnOp::ZExt, ins[0].clone(), osz),
            O::IntSExt => un(UnOp::SExt, ins[0].clone(), osz),
            O::SubPiece => subpiece(ins[0].clone(), ins[1].konst().unwrap_or(0), osz),
            O::Piece => bin(BinOp::Piece, ins[0].clone(), ins[1].clone(), osz),
            O::PopCount => un(UnOp::PopCount, ins[0].clone(), osz),
            O::FloatAdd => b(BinOp::FAdd, &ins),
            O::FloatSub => b(BinOp::FSub, &ins),
            O::FloatMult => b(BinOp::FMul, &ins),
            O::FloatDiv => b(BinOp::FDiv, &ins),
            O::FloatEqual => b(BinOp::FEq, &ins),
            O::FloatNotEqual => b(BinOp::FNe, &ins),
            O::FloatLess => b(BinOp::FLt, &ins),
            O::FloatLessEqual => b(BinOp::FLe, &ins),
            O::FloatNan => Expr::Call("NAN".into(), ins.clone(), 1),
            O::FloatNeg => un(UnOp::FNeg, ins[0].clone(), osz),
            O::FloatAbs => un(UnOp::FAbs, ins[0].clone(), osz),
            O::FloatSqrt => un(UnOp::FSqrt, ins[0].clone(), osz),
            O::Int2Float => un(UnOp::I2F, ins[0].clone(), osz),
            O::Float2Float => un(UnOp::F2F, ins[0].clone(), osz),
            O::Trunc => un(UnOp::F2I, ins[0].clone(), osz),
            O::CallOther => {
                let name = op.callother.unwrap_or("UNK").to_string();
                let call = Expr::Call(name, ins.clone(), osz);
                match &op.output {
                    Some(o) => {
                        // side-effecting / opaque: bind to a temp
                        let t = self.new_temp(o.size, false);
                        run.stmts.push(Stmt::Assign(t.clone(), call));
                        t
                    }
                    None => {
                        run.stmts.push(Stmt::Eval(call));
                        return;
                    }
                }
            }
            _ => return,
        };
        if let Some(o) = &op.output {
            self.set_out(st, run, o, e);
        }
    }

    fn gather_args(&mut self, st: &mut State, run: &mut BlockRun, sig: &Sig, name: &str) -> Vec<Expr> {
        let psz = self.d.psz();
        let pregs = self.d.param_regs();
        let unknown = !sig.known;
        let mut total = if unknown {
            let mut n = 0;
            for (i, k) in pregs.iter().enumerate() {
                if run.written.contains(k) {
                    n = i + 1;
                } else {
                    break;
                }
            }
            n
        } else {
            sig.nregs + sig.nstack
        };
        let reg_expr = |me: &mut Self, st: &State, k: Key| -> Expr {
            let e = match st.regs.get(&k) {
                Some(e) => e.clone(),
                None => me.initial(k),
            };
            match e {
                Expr::Un(UnOp::ZExt, x, _) => *x,
                other => other,
            }
        };
        let sp = self.cur_sp(st);
        let stack_arg = |me: &mut Self, run: &mut BlockRun, idx: usize, must: bool| -> Option<Expr> {
            let sp = sp?;
            let off = sp + me.d.shadow() + idx as i64 * psz as i64;
            if let Some(pos) = run.pending.iter().position(|p| p.off == off) {
                let p = run.pending.remove(pos);
                run.stmts[p.stmt] = Stmt::Nop;
                return Some(p.val);
            }
            if must {
                let n = me.stack_name(off, psz);
                Some(var(&n, psz))
            } else {
                None
            }
        };
        let mut args = Vec::new();
        // variadic: count from the format string
        if let Some(fixed) = sig.variadic {
            let fmt_idx = fixed - 1;
            let fmt = if fmt_idx < pregs.len() {
                Some(reg_expr(self, st, pregs[fmt_idx]))
            } else {
                // peek, don't consume
                sp.and_then(|s| {
                    let off = s + self.d.shadow() + (fmt_idx - pregs.len()) as i64 * psz as i64;
                    run.pending.iter().find(|p| p.off == off).map(|p| p.val.clone())
                })
            };
            let extra = fmt
                .and_then(|e| e.konst())
                .and_then(|a| self.prog().memory.read_cstring(a, 4096))
                .map(|s| count_format_args(&s))
                .unwrap_or(0);
            total = fixed + extra;
        }
        let _ = name;
        for i in 0..total {
            if i < pregs.len() {
                args.push(reg_expr(self, st, pregs[i]));
            } else {
                match stack_arg(self, run, i - pregs.len(), !unknown) {
                    Some(e) => args.push(e),
                    None => break,
                }
            }
        }
        if unknown && pregs.is_empty() {
            // 32-bit: contiguous pushed arguments
            let mut i = 0;
            while let Some(e) = stack_arg(self, run, i, false) {
                args.push(e);
                i += 1;
                if i > 16 {
                    break;
                }
            }
        }
        args
    }

    /// Emit a call statement; returns the result expression (if any).
    fn do_call(&mut self, st: &mut State, run: &mut BlockRun, callee: Expr, sig: Sig, name: &str) -> Option<Expr> {
        let args = self.gather_args(st, run, &sig, name);
        self.invalidate_memory(st, run);
        let ret_size = sig.ret_size;
        let dst = if ret_size > 0 { Some(self.new_temp(ret_size, false)) } else { None };
        run.stmts.push(Stmt::Call(dst.clone(), callee, args.clone()));
        run.pending.clear();
        run.written.clear();
        for &k in self.d.volatile_regs() {
            let init = self.initial(k);
            st.regs.insert(k, init);
        }
        for fl in [regs::CF, regs::ZF, regs::SF, regs::OF, regs::PF] {
            let init = self.initial(fl);
            st.regs.insert(fl, init);
        }
        if let Some(t) = &dst {
            let psz = self.d.psz();
            let v = if t.size() < psz { un(UnOp::ZExt, t.clone(), psz) } else { t.clone() };
            st.regs.insert(RAX_KEY, v);
        }
        if sig.callee_pops {
            if let Some(o) = self.cur_sp(st) {
                let n = (sig.nregs + sig.nstack) as i64 * self.d.psz() as i64;
                st.regs.insert(RSP_KEY, Expr::StackAddr(o + n, self.d.psz()));
            }
        }
        dst
    }

    /// Resolve the target of a CALL/JMP instruction after its operand ops ran.
    fn call_target(&mut self, st: &mut State, insn: &Insn, target_vn: Option<&Varnode>) -> (Expr, Sig, String, Option<Addr>) {
        let direct = match insn.ops.first() {
            Some(Operand::Rel(t)) => Some(*t),
            _ => self.d.an.indirect_target(self.prog(), insn),
        };
        if let Some(t) = direct {
            let (name, sig) = self.d.callee_info(t, self.depth);
            return (var(&name, self.d.psz()), sig, name, Some(t));
        }
        let e = match target_vn {
            Some(v) => self.eval(st, v),
            None => var("UNKNOWN", self.d.psz()),
        };
        if let Expr::Var(n, _) = &e {
            if let Some(imp) = self.prog().imports.iter().find(|i| &i.name == n) {
                let sig = self.d.sig_of(imp.ext_addr, self.depth);
                return (e.clone(), sig, n.clone(), Some(imp.ext_addr));
            }
        }
        if let Expr::Const(t, _) = e {
            let (name, sig) = self.d.callee_info(t, self.depth);
            return (var(&name, self.d.psz()), sig, name, Some(t));
        }
        (e, Sig { ret_size: 4, ..Default::default() }, String::new(), None)
    }

    fn flush(&mut self, st: &mut State, run: &mut BlockRun, live: &BTreeSet<Key>, cond: &mut Option<Expr>) {
        let mut pending: Vec<Key> = Vec::new();
        for &k in live {
            if k == RSP_KEY || k == IP_KEY {
                continue;
            }
            let init = self.initial(k);
            let cur = st.regs.get(&k).cloned().unwrap_or_else(|| init.clone());
            if cur == init {
                continue;
            }
            if let Expr::StackAddr(..) = cur {
                if k == regs::RBP as u64 * 8 {
                    continue;
                }
            }
            pending.push(k);
        }
        let mut guard = 0;
        while !pending.is_empty() && guard < 64 {
            guard += 1;
            // pick a register whose variable isn't read by other pending values
            let pick = (0..pending.len()).find(|&i| {
                let (n, _) = self.flushvar(pending[i]);
                !pending.iter().enumerate().any(|(j, &k2)| j != i && st.regs.get(&k2).map(|e| e.mentions_var(&n)).unwrap_or(false))
            });
            let i = match pick {
                Some(i) => i,
                None => {
                    // cycle: snapshot the first one into a temp
                    let k = pending[0];
                    let (n, s) = self.flushvar(k);
                    let t = self.new_temp(s, false);
                    run.stmts.push(Stmt::Assign(t.clone(), var(&n, s)));
                    for &k2 in &pending[1..] {
                        if let Some(e) = st.regs.get(&k2).cloned() {
                            st.regs.insert(k2, e.replace_var(&n, &t));
                        }
                    }
                    0
                }
            };
            let k = pending.remove(i);
            let (n, s) = self.flushvar(k);
            let val = un(UnOp::Trunc, st.regs[&k].clone(), s);
            if let Some(cnd) = cond.as_mut() {
                if cnd.mentions_var(&n) {
                    let t = self.new_temp(1, true);
                    run.stmts.push(Stmt::Assign(t.clone(), cnd.clone()));
                    *cnd = t;
                }
            }
            // other (non-pending) state entries that read the old value
            let others: Vec<Key> = st
                .regs
                .iter()
                .filter(|(k2, e)| **k2 != k && !pending.contains(k2) && e.mentions_var(&n))
                .map(|(k2, _)| *k2)
                .collect();
            for k2 in others {
                let init = self.initial(k2);
                if st.regs.get(&k2) != Some(&init) {
                    self.materialize(st, run, k2);
                }
            }
            self.note_var(&n, s);
            if matches!(&val, Expr::Bin(op, ..) if op.is_float()) {
                self.float_vars.insert(n.clone());
            }
            run.stmts.push(Stmt::Assign(var(&n, s), val));
            let fe = self.flushed_expr(k);
            st.regs.insert(k, fe);
        }
    }

    fn run_block(&mut self, blk: &BasicBlock, code: &[(Insn, Vec<PcodeOp>)], st: &mut State, flush_live: &BTreeSet<Key>) -> BlockOut {
        let mut run = BlockRun { stmts: Vec::new(), pending: Vec::new(), written: BTreeSet::new() };
        let mut term: Option<Term> = None;
        let mut rax_at_ret = None;
        let mut cond: Option<Expr> = None;
        let mut switch_idx: Option<Expr> = None;
        let mut ind_target: Option<Expr> = None;
        let n = code.len();
        // addresses per statement; `carry` holds instructions that produced none
        let mut tags: Vec<Vec<Addr>> = Vec::new();
        let mut carry: Vec<Addr> = Vec::new();
        let tag = |len: usize, at: Addr, tags: &mut Vec<Vec<Addr>>, carry: &mut Vec<Addr>| {
            if len == tags.len() {
                carry.push(at);
                return;
            }
            while tags.len() < len {
                let mut a = std::mem::take(carry);
                a.push(at);
                tags.push(a);
            }
        };
        for (i, (insn, ops)) in code.iter().enumerate() {
            if i > 0 {
                tag(run.stmts.len(), code[i - 1].0.addr, &mut tags, &mut carry);
            }
            st.uniq.clear();
            let last = i + 1 == n;
            if let Some(sw) = self.f.switches.values().find(|s| s.load_addr == insn.addr) {
                let vn = Varnode::reg(sw.index.offset(), sw.index.size);
                switch_idx = Some(self.get_reg(st, &vn));
            }
            if insn.mn == "CALL" {
                let mut tvn = None;
                for op in ops {
                    match op.opcode {
                        OpCode::Call => {}
                        OpCode::CallInd => tvn = Some(op.inputs[0]),
                        OpCode::Store => {}
                        OpCode::IntSub if op.output.map(|o| key_of(&o).0) == Some(RSP_KEY) => {}
                        _ => self.exec(st, &mut run, insn, op),
                    }
                }
                let (callee, sig, name, taddr) = self.call_target(st, insn, tvn.as_ref());
                // the MSVC cookie check keeps every register, it is not a real call
                if name.trim_start_matches(['_', '@']).starts_with("security_check_cookie") {
                    for fl in [regs::CF, regs::ZF, regs::SF, regs::OF, regs::PF] {
                        let init = self.initial(fl);
                        st.regs.insert(fl, init);
                    }
                    continue;
                }
                self.do_call(st, &mut run, callee, sig, &name);
                if let Some(t) = taddr {
                    if self.d.an.is_noreturn(self.prog(), t) && last {
                        term = Some(Term::Halt);
                    }
                }
                continue;
            }
            if insn.mn.starts_with("CMOV") {
                let dst_vn = match insn.ops.first() {
                    Some(Operand::Reg(r)) => Varnode::reg(r.offset(), r.size),
                    _ => continue,
                };
                let (k, _) = key_of(&dst_vn);
                let old = st.regs.get(&k).cloned().unwrap_or_else(|| self.initial(k));
                let mut c_expr = None;
                for op in ops {
                    if op.opcode == OpCode::CBranch {
                        let nc = self.eval(st, &op.inputs[1]);
                        c_expr = Some(un(UnOp::BoolNot, nc, 1));
                        continue;
                    }
                    self.exec(st, &mut run, insn, op);
                }
                let new = st.regs.get(&k).cloned().unwrap_or_else(|| self.initial(k));
                if let Some(cx) = c_expr {
                    st.regs.insert(k, ternary(cx, new, old));
                }
                continue;
            }
            if last {
                for op in ops {
                    match op.opcode {
                        OpCode::CBranch => cond = Some(self.eval(st, &op.inputs[1])),
                        OpCode::Branch => {}
                        OpCode::BranchInd => ind_target = Some(self.eval(st, &op.inputs[0])),
                        OpCode::Return => {
                            rax_at_ret = Some(st.regs.get(&RAX_KEY).cloned().unwrap_or_else(|| self.initial(RAX_KEY)));
                        }
                        _ => self.exec(st, &mut run, insn, op),
                    }
                }
            } else {
                for op in ops {
                    self.exec(st, &mut run, insn, op);
                }
            }
        }

        if let Some((insn, _)) = code.last() {
            tag(run.stmts.len(), insn.addr, &mut tags, &mut carry);
        }

        // Block terminator.
        let last_insn = code.last().map(|(i, _)| i.clone());
        let term = match term {
            Some(t) => t,
            None => match blk.kind {
                BlockEnd::Return => Term::Return(None),
                BlockEnd::Halt => Term::Halt,
                BlockEnd::Fall | BlockEnd::Jump => match blk.succs.first() {
                    Some(&s) => Term::Goto(s),
                    None => Term::Halt,
                },
                BlockEnd::CondJump if blk.succs.is_empty() => Term::Halt,
                BlockEnd::CondJump => {
                    let next = blk.succs[0];
                    match (blk.succs.get(1), &cond) {
                        (Some(&t), Some(_)) => Term::Cond(cond.clone().unwrap(), t, next),
                        (None, Some(cx)) => {
                            // conditional tail call to another function
                            let target = last_insn.as_ref().and_then(|i| match i.ops.first() {
                                Some(Operand::Rel(t)) => Some(*t),
                                _ => None,
                            });
                            match target {
                                Some(t) if self.d.an.functions.contains_key(&t) || self.prog().import_at(t).is_some() => {
                                    let (name, sig) = self.d.callee_info(t, self.depth);
                                    let args = {
                                        let saved = run.stmts.len();
                                        let a = self.gather_args(st, &mut run, &sig, &name);
                                        let _ = saved;
                                        a
                                    };
                                    Term::CondTail(cx.clone(), var(&name, self.d.psz()), args, if sig.ret_size > 0 { Some(sig.ret_size) } else { None }, next)
                                }
                                _ => Term::Goto(next),
                            }
                        }
                        _ => Term::Goto(next),
                    }
                }
                BlockEnd::Switch => {
                    let sw = self.f.switches.get(&blk.last());
                    match sw {
                        Some(sw) => {
                            let mut cases: Vec<(Vec<u64>, Addr)> = Vec::new();
                            for (i, &t) in sw.targets.iter().enumerate() {
                                if let Some(e) = cases.iter_mut().find(|(_, a)| *a == t) {
                                    e.0.push(i as u64);
                                } else {
                                    cases.push((vec![i as u64], t));
                                }
                            }
                            let idx = switch_idx.clone().unwrap_or_else(|| var("switchD", 4));
                            Term::Switch(idx, cases)
                        }
                        None => Term::IndirectJump(ind_target.clone().unwrap_or_else(|| var("UNKNOWN", 8))),
                    }
                }
                BlockEnd::TailCall(t) => {
                    let (name, sig) = self.d.callee_info(t, self.depth);
                    let r = self.do_call(st, &mut run, var(&name, self.d.psz()), sig, &name);
                    rax_at_ret = Some(r.map(|e| {
                        let psz = self.d.psz();
                        if e.size() < psz { un(UnOp::ZExt, e, psz) } else { e }
                    }).unwrap_or_else(|| self.initial(RAX_KEY)));
                    Term::Return(None)
                }
                BlockEnd::IndirectJump => Term::IndirectJump(ind_target.clone().unwrap_or_else(|| var("UNKNOWN", 8))),
            },
        };
        // flush registers live into non-inheriting successors
        let mut cond_slot = match &term {
            Term::Cond(cx, ..) => Some(cx.clone()),
            _ => None,
        };
        let mut sw_slot = match &term {
            Term::Switch(e, _) => Some(e.clone()),
            _ => None,
        };
        if !flush_live.is_empty() {
            self.flush(st, &mut run, flush_live, &mut cond_slot);
            if sw_slot.is_some() {
                let mut tmp = sw_slot.take();
                self.flush(st, &mut run, flush_live, &mut tmp);
                sw_slot = tmp;
            }
        }
        let term = match term {
            Term::Cond(_, t, f) => Term::Cond(cond_slot.unwrap(), t, f),
            Term::Switch(_, cs) => Term::Switch(sw_slot.unwrap(), cs),
            other => other,
        };
        // the instruction the terminator comes from, plus those that fed it
        let mut term_addrs = carry;
        if let Some(i) = &last_insn {
            tags.resize(run.stmts.len(), vec![i.addr]);
            if !term_addrs.contains(&i.addr) {
                term_addrs.push(i.addr);
            }
        }
        tags.resize(run.stmts.len(), Vec::new());
        // a terminator that reads nothing keeps no instructions: the statements that flushed their values take them
        if term_exprs(&term).is_empty() && !matches!(term, Term::Cond(..)) {
            if let Some(last) = tags.last_mut() {
                last.append(&mut term_addrs);
                term_addrs = last.clone();
            }
        }
        let stmts = run.stmts.into_iter().zip(tags).map(|(stmt, addrs)| Line { stmt, addrs }).collect();
        BlockOut { start: blk.start, stmts, term, term_addrs, rax_at_ret }
    }
}

// -------------------------------------------------------------------- cleanup passes

fn stmt_exprs(s: &Stmt) -> Vec<&Expr> {
    match s {
        Stmt::Assign(l, r) => {
            let mut v = vec![r];
            if let Expr::Load(..) = l {
                v.push(l);
            }
            v
        }
        Stmt::Call(_, f, a) => {
            let mut v: Vec<&Expr> = a.iter().collect();
            v.push(f);
            v
        }
        Stmt::Eval(e) => vec![e],
        _ => vec![],
    }
}

fn term_exprs(t: &Term) -> Vec<&Expr> {
    match t {
        Term::Cond(c, ..) => vec![c],
        Term::CondTail(c, f, a, ..) => {
            let mut v = vec![c, f];
            v.extend(a.iter());
            v
        }
        Term::Switch(e, _) => vec![e],
        Term::Return(Some(e)) => vec![e],
        Term::IndirectJump(e) => vec![e],
        _ => vec![],
    }
}

pub(crate) fn is_temp(n: &str) -> bool {
    if n.len() < 5 || !n.is_char_boundary(4) {
        return false;
    }
    let p = &n[..4];
    matches!(p, "bVar" | "cVar" | "sVar" | "iVar" | "lVar" | "uVar" | "fVar" | "dVar") && n[4..].chars().all(|c| c.is_ascii_digit())
}

pub(crate) fn rename_vars(e: &Expr, map: &HashMap<String, String>) -> Expr {
    let r = |x: &Expr| Box::new(rename_vars(x, map));
    match e {
        Expr::Var(n, s) => match map.get(n) {
            Some(new) => Expr::Var(new.clone(), *s),
            None => e.clone(),
        },
        Expr::Load(a, s) => Expr::Load(r(a), *s),
        Expr::Un(op, a, s) => Expr::Un(*op, r(a), *s),
        Expr::Bin(op, a, b, s) => Expr::Bin(*op, r(a), r(b), *s),
        Expr::Call(n, args, s) => Expr::Call(n.clone(), args.iter().map(|x| rename_vars(x, map)).collect(), *s),
        Expr::Ternary(c, a, b, s) => Expr::Ternary(r(c), r(a), r(b), *s),
        other => other.clone(),
    }
}

fn term_map(t: &Term, f: &dyn Fn(&Expr) -> Expr) -> Term {
    match t {
        Term::Cond(c, t, e) => Term::Cond(f(c), *t, *e),
        Term::CondTail(c, g, a, r, n) => Term::CondTail(f(c), f(g), a.iter().map(f).collect(), *r, *n),
        Term::Switch(e, cs) => Term::Switch(f(e), cs.clone()),
        Term::Return(Some(e)) => Term::Return(Some(f(e))),
        Term::IndirectJump(e) => Term::IndirectJump(f(e)),
        other => other.clone(),
    }
}

/// Remove `Nop`s, handing their addresses to the following statement.
fn drop_nops(b: &mut BlockOut) {
    let mut pending: Vec<Addr> = Vec::new();
    let mut out: Vec<Line> = Vec::with_capacity(b.stmts.len());
    for mut l in b.stmts.drain(..) {
        if matches!(l.stmt, Stmt::Nop) {
            pending.append(&mut l.addrs);
        } else {
            if !pending.is_empty() {
                let mut a = std::mem::take(&mut pending);
                a.append(&mut l.addrs);
                l.addrs = a;
            }
            out.push(l);
        }
    }
    if !pending.is_empty() {
        pending.append(&mut b.term_addrs);
        b.term_addrs = pending;
    }
    b.stmts = out;
}

/// Stack pointer (relative to entry) once the prologue has run.
fn prologue_sp(code: &[(Insn, Vec<PcodeOp>)], psz: u8) -> i64 {
    let mut sp = 0i64;
    for (insn, _) in code {
        match &*insn.mn {
            "PUSH" => sp -= psz as i64,
            "SUB" if matches!(insn.ops.first(), Some(Operand::Reg(r)) if r.offset() == regs::RSP as u64 * 8) => {
                if let Some(n) = insn.ops.get(1).and_then(|o| o.imm()) {
                    sp -= n as i64;
                }
                break;
            }
            "MOV" | "LEA" | "ENDBR64" => {}
            _ => break,
        }
    }
    sp
}

fn map_block(b: &mut BlockOut, f: &dyn Fn(&Expr) -> Expr) {
    for l in b.stmts.iter_mut() {
        let s = &mut l.stmt;
        *s = match &*s {
            Stmt::Assign(l, r) => Stmt::Assign(f(l), f(r)),
            Stmt::Call(d, c, a) => Stmt::Call(d.as_ref().map(f), f(c), a.iter().map(f).collect()),
            Stmt::Eval(e) => Stmt::Eval(f(e)),
            other => other.clone(),
        };
    }
    b.term = term_map(&b.term, f);
    if let Some(r) = &b.rax_at_ret {
        b.rax_at_ret = Some(f(r));
    }
}

fn cleanup(ir: &mut FuncIR) {
    for _ in 0..8 {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for b in ir.blocks.values() {
            for s in b.stmts.iter().map(|l| &l.stmt) {
                for e in stmt_exprs(s) {
                    let mut vs = Vec::new();
                    e.collect_vars(&mut vs);
                    for (v, _) in vs {
                        *counts.entry(v).or_default() += 1;
                    }
                }
            }
            for e in term_exprs(&b.term) {
                let mut vs = Vec::new();
                e.collect_vars(&mut vs);
                for (v, _) in vs {
                    *counts.entry(v).or_default() += 1;
                }
            }
        }
        let mut changed = false;
        // count definitions of temps
        let mut defs: HashMap<String, usize> = HashMap::new();
        for b in ir.blocks.values() {
            for s in b.stmts.iter().map(|l| &l.stmt) {
                if let Stmt::Assign(Expr::Var(n, _), _) | Stmt::Call(Some(Expr::Var(n, _)), ..) = s {
                    *defs.entry(n.clone()).or_default() += 1;
                }
            }
        }
        for b in ir.blocks.values_mut() {
            // `t = f(); x = t;` is `x = f();`
            let mut i = 0;
            while i + 1 < b.stmts.len() {
                let moved = match (&b.stmts[i].stmt, &b.stmts[i + 1].stmt) {
                    (Stmt::Call(Some(Expr::Var(t, ts)), f, a), Stmt::Assign(Expr::Var(x, xs), Expr::Var(v, _)))
                        if t == v && ts == xs && is_temp(t) && counts.get(t) == Some(&1) && defs.get(t) == Some(&1) =>
                    {
                        Some(Stmt::Call(Some(Expr::Var(x.clone(), *xs)), f.clone(), a.clone()))
                    }
                    _ => None,
                };
                if let Some(call) = moved {
                    let next = b.stmts.remove(i + 1);
                    b.stmts[i].stmt = call;
                    b.stmts[i].addrs.extend(next.addrs);
                    changed = true;
                }
                i += 1;
            }
            // dead temps
            for s in b.stmts.iter_mut().map(|l| &mut l.stmt) {
                match s {
                    Stmt::Assign(Expr::Var(n, _), r) if is_temp(n) && !counts.contains_key(n) => {
                        *s = if r.has_call() { Stmt::Eval(r.clone()) } else { Stmt::Nop };
                        changed = true;
                    }
                    Stmt::Call(Some(Expr::Var(n, _)), f, a) if is_temp(n) && !counts.contains_key(n) => {
                        *s = Stmt::Call(None, f.clone(), a.clone());
                        changed = true;
                    }
                    _ => {}
                }
            }
            drop_nops(b);
            // inline single-use temps into the immediately following statement / terminator
            let mut i = 0;
            while i < b.stmts.len() {
                let (name, val) = match &b.stmts[i].stmt {
                    Stmt::Assign(Expr::Var(n, _), r) if is_temp(n) && counts.get(n) == Some(&1) && defs.get(n) == Some(&1) => {
                        (n.clone(), r.clone())
                    }
                    _ => {
                        i += 1;
                        continue;
                    }
                };
                let next_uses = if i + 1 < b.stmts.len() {
                    stmt_exprs(&b.stmts[i + 1].stmt).iter().any(|e| e.mentions_var(&name))
                } else {
                    term_exprs(&b.term).iter().any(|e| e.mentions_var(&name))
                };
                if !next_uses {
                    i += 1;
                    continue;
                }
                let rep = |e: &Expr| e.replace_var(&name, &val);
                if i + 1 < b.stmts.len() {
                    let ns = match &b.stmts[i + 1].stmt {
                        Stmt::Assign(l, r) => Stmt::Assign(if let Expr::Load(..) = l { rep(l) } else { l.clone() }, rep(r)),
                        Stmt::Call(d, f, a) => Stmt::Call(d.clone(), rep(f), a.iter().map(rep).collect()),
                        Stmt::Eval(e) => Stmt::Eval(rep(e)),
                        other => other.clone(),
                    };
                    b.stmts[i + 1].stmt = ns;
                    let mut a = std::mem::take(&mut b.stmts[i].addrs);
                    a.append(&mut b.stmts[i + 1].addrs);
                    b.stmts[i + 1].addrs = a;
                } else {
                    let mut a = std::mem::take(&mut b.stmts[i].addrs);
                    a.append(&mut b.term_addrs);
                    b.term_addrs = a;
                    b.term = match &b.term {
                        Term::Cond(c, t, f) => Term::Cond(rep(c), *t, *f),
                        Term::CondTail(c, f, a, r, n) => Term::CondTail(rep(c), rep(f), a.iter().map(rep).collect(), *r, *n),
                        Term::Switch(e, cs) => Term::Switch(rep(e), cs.clone()),
                        Term::Return(Some(e)) => Term::Return(Some(rep(e))),
                        Term::IndirectJump(e) => Term::IndirectJump(rep(e)),
                        other => other.clone(),
                    };
                }
                b.stmts.remove(i);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // Self-assignments
    for b in ir.blocks.values_mut() {
        for l in b.stmts.iter_mut() {
            if matches!(&l.stmt, Stmt::Assign(a, b) if a == b) {
                l.stmt = Stmt::Nop;
            }
        }
        drop_nops(b);
    }
}
