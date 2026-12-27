//! Auto-analysis: function discovery by recursive descent, basic blocks, thunks,
//! non-returning functions, switch tables, cross-references and strings.

pub mod strings;
pub mod switch;

use crate::arch::x86::{self, Flow, Insn, Operand};
use crate::memory::Addr;
use crate::program::{Program, SymbolKind};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub use strings::StringItem;
pub use switch::SwitchTable;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockEnd {
    /// Falls into the next block.
    Fall,
    Jump,
    CondJump,
    Switch,
    Return,
    /// Jump to another function.
    TailCall(Addr),
    /// Indirect jump that could not be resolved.
    IndirectJump,
    /// HLT/UD2/INT3 or a call to a non-returning function.
    Halt,
}

#[derive(Clone, Debug)]
pub struct BasicBlock {
    pub start: Addr,
    pub end: Addr,
    pub insns: Vec<Addr>,
    pub succs: Vec<Addr>,
    pub preds: Vec<Addr>,
    pub kind: BlockEnd,
}

impl BasicBlock {
    pub fn last(&self) -> Addr {
        *self.insns.last().unwrap()
    }
}

#[derive(Clone, Debug)]
pub struct Function {
    pub entry: Addr,
    pub name: String,
    pub blocks: BTreeMap<Addr, BasicBlock>,
    /// Direct call targets (including resolved imports through slots).
    pub calls: BTreeSet<Addr>,
    /// If this function is a single jump to an import/function: its target.
    pub thunk: Option<Addr>,
    pub no_return: bool,
    pub switches: BTreeMap<Addr, SwitchTable>,
}

impl Function {
    pub fn size(&self) -> u64 {
        self.blocks.values().map(|b| b.end - b.start).sum()
    }
    pub fn insn_count(&self) -> usize {
        self.blocks.values().map(|b| b.insns.len()).sum()
    }
    pub fn end(&self) -> Addr {
        self.blocks.values().map(|b| b.end).max().unwrap_or(self.entry)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum XrefKind {
    Call,
    Jump,
    CondJump,
    Read,
    Write,
    /// Address taken (LEA / immediate pointer).
    Data,
}

impl XrefKind {
    pub fn tag(self) -> &'static str {
        match self {
            XrefKind::Call => "c",
            XrefKind::Jump => "j",
            XrefKind::CondJump => "j",
            XrefKind::Read => "R",
            XrefKind::Write => "W",
            XrefKind::Data => "*",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Xref {
    pub from: Addr,
    pub to: Addr,
    pub kind: XrefKind,
}

#[derive(Default)]
pub struct Analysis {
    pub insns: BTreeMap<Addr, Insn>,
    pub functions: BTreeMap<Addr, Function>,
    /// Instruction address -> owning function entry.
    pub owner: HashMap<Addr, Addr>,
    pub xrefs_to: BTreeMap<Addr, Vec<Xref>>,
    pub xrefs_from: BTreeMap<Addr, Vec<Xref>>,
    pub strings: BTreeMap<Addr, StringItem>,
    /// Names given to globals for what the code keeps in them.
    pub auto_names: BTreeMap<Addr, String>,
    noreturn: BTreeSet<Addr>,
}

const NORETURN: &[&str] = &[
    "exit", "_exit", "Exit", "abort", "__assert_fail", "__assert_rtn", "_assert", "__stack_chk_fail", "ExitProcess",
    "ExitThread", "FreeLibraryAndExitThread", "quick_exit", "longjmp", "siglongjmp", "__longjmp_chk", "err", "errx",
    "verr", "verrx", "__cxa_throw", "__cxa_rethrow", "_CxxThrowException", "__std_terminate", "terminate",
    "_ZSt9terminatev", "__fortify_fail", "__chk_fail", "__libc_start_main", "FatalExit", "FatalAppExitA",
    "FatalAppExitW", "__report_gsfailure", "_invalid_parameter_noinfo_noreturn", "__fastfail", "RtlExitUserProcess",
    "RtlExitUserThread", "NtTerminateProcess", "pthread_exit", "_ZSt20__throw_length_errorPKc",
    "_ZSt17__throw_bad_allocv", "__ubsan_handle_builtin_unreachable", "ud2",
];

pub fn is_noreturn_name(name: &str) -> bool {
    let mut n = name.strip_prefix("__imp_").unwrap_or(name);
    if let Some(i) = n.rfind('@') {
        if n[i + 1..].chars().all(|c| c.is_ascii_digit()) && i > 0 {
            n = &n[..i];
        }
    }
    let n = n.trim_start_matches('_');
    NORETURN.iter().any(|x| x.trim_start_matches('_') == n)
}

impl Analysis {
    pub fn function_at(&self, a: Addr) -> Option<&Function> {
        self.functions.get(&a)
    }

    /// Function containing an instruction address.
    pub fn function_containing(&self, a: Addr) -> Option<&Function> {
        if let Some(e) = self.owner.get(&a) {
            return self.functions.get(e);
        }
        // Address in the middle of an instruction or data inside a function range.
        let (_, f) = self.functions.range(..=a).next_back()?;
        if f.blocks.values().any(|b| a >= b.start && a < b.end) {
            Some(f)
        } else {
            None
        }
    }

    pub fn is_noreturn(&self, prog: &Program, target: Addr) -> bool {
        if self.noreturn.contains(&target) {
            return true;
        }
        if let Some(imp) = prog.import_at(target) {
            return is_noreturn_name(&imp.name);
        }
        prog.symbols.all_at(target).iter().any(|s| is_noreturn_name(&s.name))
    }

    /// Resolve the target of an indirect call/jump through a memory slot (IAT/GOT).
    pub fn indirect_target(&self, prog: &Program, ins: &Insn) -> Option<Addr> {
        let m = ins.ops.first()?.mem()?;
        let slot = if let Some(a) = ins.mem_abs(m) {
            a
        } else if !prog.arch.is_64() && m.index.is_none() {
            // i386 PIC: jmp [ebx + off] with EBX = GOT base
            let b = m.base?;
            if b.num != x86::regs::RBX {
                return None;
            }
            prog.got_base?.wrapping_add(m.disp as u64) & 0xffff_ffff
        } else {
            return None;
        };
        let p = prog.read_ptr(slot)?;
        if prog.import_at(p).is_some() || prog.memory.is_exec(p) {
            Some(p)
        } else {
            None
        }
    }

    /// Name for a function entry (symbol, thunk-import name or FUN_ default).
    pub fn func_name(&self, prog: &Program, a: Addr) -> String {
        if let Some(n) = prog.symbols.name_at(a) {
            return n.to_string();
        }
        if let Some(f) = self.functions.get(&a) {
            return f.name.clone();
        }
        format!("FUN_{}", prog.format_addr(a))
    }

    /// Best display name for any address (functions, imports, strings, data, labels).
    pub fn name_for(&self, prog: &Program, a: Addr) -> Option<String> {
        if let Some(n) = prog.symbols.name_at(a) {
            return Some(n.to_string());
        }
        if let Some(f) = self.functions.get(&a) {
            return Some(f.name.clone());
        }
        if let Some(s) = self.strings.get(&a) {
            return Some(s.label(prog));
        }
        if let Some(n) = self.auto_names.get(&a) {
            return Some(n.clone());
        }
        if self.xrefs_to.contains_key(&a) {
            if self.insns.contains_key(&a) {
                return Some(format!("LAB_{}", prog.format_addr(a)));
            }
            if prog.memory.is_mapped(a) {
                let p = prog.read_ptr(a);
                let pre = match p {
                    Some(p) if p != 0 && (prog.import_at(p).is_some() || self.functions.contains_key(&p)) => "PTR",
                    _ => "DAT",
                };
                if pre == "PTR" {
                    let tn = self.name_for_no_ptr(prog, p.unwrap()).unwrap_or_default();
                    return Some(format!("PTR_{}_{}", tn, prog.format_addr(a)));
                }
                return Some(format!("DAT_{}", prog.format_addr(a)));
            }
        }
        None
    }

    fn name_for_no_ptr(&self, prog: &Program, a: Addr) -> Option<String> {
        prog.symbols.name_at(a).map(|s| s.to_string()).or_else(|| self.functions.get(&a).map(|f| f.name.clone()))
    }

    fn decode_at(&mut self, prog: &Program, a: Addr) -> Option<Insn> {
        if let Some(i) = self.insns.get(&a) {
            return Some(i.clone());
        }
        if !prog.memory.is_exec(a) {
            return None;
        }
        let bytes = prog.memory.bytes_from(a);
        let i = x86::decode(bytes, a, prog.arch.is_64())?;
        // Don't run off the end of the block.
        if bytes.len() < i.len as usize {
            return None;
        }
        self.insns.insert(a, i.clone());
        Some(i)
    }

    /// Build one function by recursive descent. Returns it plus newly found call targets.
    fn build_function(&mut self, prog: &Program, entry: Addr, entries: &BTreeSet<Addr>) -> Option<(Function, Vec<Addr>)> {
        let mut visited: BTreeSet<Addr> = BTreeSet::new();
        let mut leaders: BTreeSet<Addr> = BTreeSet::new();
        let mut work = vec![entry];
        let mut new_calls = Vec::new();
        let mut calls = BTreeSet::new();
        let mut switches = BTreeMap::new();
        leaders.insert(entry);
        // Successors of terminating instructions: insn addr -> (kind, succs)
        let mut ends: HashMap<Addr, (BlockEnd, Vec<Addr>)> = HashMap::new();
        let mut budget = 200_000usize;

        while let Some(start) = work.pop() {
            let mut a = start;
            loop {
                if visited.contains(&a) {
                    break;
                }
                if a != entry && entries.contains(&a) {
                    break;
                }
                budget = budget.saturating_sub(1);
                if budget == 0 {
                    break;
                }
                let Some(ins) = self.decode_at(prog, a) else {
                    // undecodable: end the path here
                    break;
                };
                visited.insert(a);
                let next = ins.end();
                match ins.flow() {
                    Flow::Fall => {
                        if !visited.contains(&next) && next != entry && entries.contains(&next) {
                            ends.insert(a, (BlockEnd::TailCall(next), vec![]));
                            break;
                        }
                        a = next;
                    }
                    Flow::Call(t) => {
                        calls.insert(t);
                        if !entries.contains(&t) && prog.memory.is_exec(t) {
                            new_calls.push(t);
                        }
                        if self.is_noreturn(prog, t) {
                            ends.insert(a, (BlockEnd::Halt, vec![]));
                            break;
                        }
                        a = next;
                    }
                    Flow::IndirectCall => {
                        if let Some(t) = self.indirect_target(prog, &ins) {
                            calls.insert(t);
                            if self.is_noreturn(prog, t) {
                                ends.insert(a, (BlockEnd::Halt, vec![]));
                                break;
                            }
                        }
                        a = next;
                    }
                    Flow::Jump(t) => {
                        if t != entry && entries.contains(&t) {
                            ends.insert(a, (BlockEnd::TailCall(t), vec![]));
                        } else if !prog.memory.is_exec(t) {
                            ends.insert(a, (BlockEnd::Halt, vec![]));
                        } else {
                            leaders.insert(t);
                            ends.insert(a, (BlockEnd::Jump, vec![t]));
                            work.push(t);
                        }
                        break;
                    }
                    Flow::CondJump(t) => {
                        let mut succs = vec![];
                        if prog.memory.is_exec(t) && !(t != entry && entries.contains(&t)) {
                            leaders.insert(t);
                            work.push(t);
                            succs.push(t);
                        }
                        leaders.insert(next);
                        succs.insert(0, next);
                        ends.insert(a, (BlockEnd::CondJump, succs));
                        work.push(next);
                        break;
                    }
                    Flow::IndirectJump => {
                        // switch table?
                        let prev: Vec<Insn> = {
                            let mut v = Vec::new();
                            let mut cur = a;
                            for _ in 0..16 {
                                let Some((&pa, _)) = self.insns.range(..cur).next_back() else { break };
                                if !visited.contains(&pa) {
                                    break;
                                }
                                let pi = self.insns[&pa].clone();
                                if pi.end() != cur && pi.end() < cur {
                                    // gap (not contiguous) — still allow a jump-over boundary
                                }
                                v.push(pi);
                                cur = pa;
                            }
                            v.reverse();
                            v
                        };
                        let prev_refs: Vec<&Insn> = prev.iter().collect();
                        if let Some(sw) = switch::recover(prog, &ins, &prev_refs) {
                            let mut succs: Vec<Addr> = Vec::new();
                            for &t in &sw.targets {
                                if !succs.contains(&t) {
                                    succs.push(t);
                                }
                                leaders.insert(t);
                                work.push(t);
                            }
                            ends.insert(a, (BlockEnd::Switch, succs));
                            switches.insert(a, sw);
                        } else if let Some(t) = self.indirect_target(prog, &ins) {
                            ends.insert(a, (BlockEnd::TailCall(t), vec![]));
                        } else {
                            ends.insert(a, (BlockEnd::IndirectJump, vec![]));
                        }
                        break;
                    }
                    Flow::Return => {
                        ends.insert(a, (BlockEnd::Return, vec![]));
                        break;
                    }
                    Flow::Halt => {
                        ends.insert(a, (BlockEnd::Halt, vec![]));
                        break;
                    }
                }
            }
        }
        if visited.is_empty() {
            return None;
        }

        // Form basic blocks.
        let mut blocks: BTreeMap<Addr, BasicBlock> = BTreeMap::new();
        let mut cur: Option<BasicBlock> = None;
        let addrs: Vec<Addr> = visited.iter().copied().collect();
        for (idx, &a) in addrs.iter().enumerate() {
            let ins_end = self.insns[&a].end();
            let start_new = match &cur {
                None => true,
                Some(b) => leaders.contains(&a) || b.end != a,
            };
            if start_new {
                if let Some(mut b) = cur.take() {
                    // fell into a leader
                    b.kind = BlockEnd::Fall;
                    if b.end == a {
                        b.succs = vec![a];
                    } else {
                        b.kind = BlockEnd::Halt;
                    }
                    blocks.insert(b.start, b);
                }
                cur = Some(BasicBlock { start: a, end: a, insns: vec![], succs: vec![], preds: vec![], kind: BlockEnd::Fall });
            }
            let b = cur.as_mut().unwrap();
            b.insns.push(a);
            b.end = ins_end;
            if let Some((kind, succs)) = ends.get(&a) {
                b.kind = *kind;
                b.succs = succs.clone();
                blocks.insert(b.start, cur.take().unwrap());
            } else if idx + 1 == addrs.len() || addrs[idx + 1] != ins_end {
                // path ended (undecodable / budget / ran into other function)
                let mut b = cur.take().unwrap();
                if entries.contains(&ins_end) && ins_end != entry {
                    b.kind = BlockEnd::TailCall(ins_end);
                } else {
                    b.kind = BlockEnd::Halt;
                }
                blocks.insert(b.start, b);
            }
        }
        if let Some(b) = cur.take() {
            blocks.insert(b.start, b);
        }
        // Predecessors.
        let edges: Vec<(Addr, Addr)> =
            blocks.values().flat_map(|b| b.succs.iter().map(move |&s| (b.start, s))).collect();
        for (from, to) in edges {
            if let Some(t) = blocks.get_mut(&to) {
                if !t.preds.contains(&from) {
                    t.preds.push(from);
                }
            }
        }
        // Drop successor edges pointing outside the block map (shouldn't happen).
        let keys: BTreeSet<Addr> = blocks.keys().copied().collect();
        for b in blocks.values_mut() {
            b.succs.retain(|s| keys.contains(s));
        }

        // Thunk detection.
        let first = &self.insns[&entry];
        let mut thunk = None;
        if blocks.len() == 1 && blocks[&entry].insns.len() == 1 {
            match first.flow() {
                Flow::IndirectJump => thunk = self.indirect_target(prog, first),
                Flow::Jump(t) => thunk = Some(t),
                _ => {}
            }
        }
        let name = if let Some(n) = prog.symbols.name_at(entry) {
            n.to_string()
        } else if let Some(t) = thunk {
            match prog.import_at(t) {
                Some(imp) => imp.name.clone(),
                None => format!("thunk_FUN_{}", prog.format_addr(t)),
            }
        } else {
            format!("FUN_{}", prog.format_addr(entry))
        };
        let f = Function { entry, name, blocks, calls, thunk, no_return: false, switches };
        Some((f, new_calls))
    }

    /// Run full auto-analysis.
    pub fn run(prog: &Program) -> Analysis {
        let mut an = Analysis::default();
        let mut entries: BTreeSet<Addr> = BTreeSet::new();
        let exec = |a: Addr| prog.memory.is_exec(a);
        if let Some(e) = prog.entry {
            if exec(e) {
                entries.insert(e);
            }
        }
        for e in &prog.exports {
            if exec(e.addr) {
                entries.insert(e.addr);
            }
        }
        for s in prog.symbols.iter() {
            if s.kind == SymbolKind::Function && exec(s.addr) {
                entries.insert(s.addr);
            }
        }
        for &h in &prog.function_hints {
            if exec(h) {
                entries.insert(h);
            }
        }

        // Phase 1: discover call targets until fixpoint.
        let mut queue: Vec<Addr> = entries.iter().copied().collect();
        let mut done: BTreeSet<Addr> = BTreeSet::new();
        while let Some(e) = queue.pop() {
            if !done.insert(e) {
                continue;
            }
            if let Some((_, calls)) = an.build_function(prog, e, &entries) {
                for c in calls {
                    if entries.insert(c) {
                        queue.push(c);
                    }
                }
            }
        }

        // Phase 2: code pointers (LEA/PUSH/MOV of exec addresses) not inside known code.
        let covered: BTreeSet<Addr> = an.insns.keys().copied().collect();
        let mut extra = Vec::new();
        for ins in an.insns.values() {
            for (i, op) in ins.ops.iter().enumerate() {
                let t = match op {
                    Operand::Mem(m) if ins.mn == "LEA" => ins.mem_abs(m),
                    Operand::Imm { val, .. } if i > 0 || ins.mn == "PUSH" => Some(*val as u64),
                    _ => None,
                };
                if let Some(t) = t {
                    if exec(t) && !covered.contains(&t) && !entries.contains(&t) && prog.memory.block_at(t).map(|b| b.initialized).unwrap_or(false) {
                        extra.push(t);
                    }
                }
            }
        }
        for t in extra {
            // Only accept if it decodes to something plausible (not inside another instruction run).
            if an.decode_at(prog, t).is_some() && entries.insert(t) {
                queue.push(t);
            }
        }
        while let Some(e) = queue.pop() {
            if !done.insert(e) {
                continue;
            }
            if let Some((_, calls)) = an.build_function(prog, e, &entries) {
                for c in calls {
                    if entries.insert(c) {
                        queue.push(c);
                    }
                }
            }
        }

        // Phase 3: final bodies with non-returning function propagation.
        for _round in 0..4 {
            an.functions.clear();
            for &e in &entries {
                if let Some((f, _)) = an.build_function(prog, e, &entries) {
                    an.functions.insert(e, f);
                }
            }
            let mut changed = false;
            let snapshot: Vec<(Addr, bool)> = an
                .functions
                .values()
                .map(|f| {
                    let nr = if let Some(t) = f.thunk {
                        an.is_noreturn(prog, t)
                    } else {
                        !f.blocks.values().any(|b| match b.kind {
                            BlockEnd::Return | BlockEnd::IndirectJump => true,
                            BlockEnd::TailCall(t) => !an.is_noreturn(prog, t),
                            _ => false,
                        })
                    };
                    (f.entry, nr)
                })
                .collect();
            for (e, nr) in snapshot {
                if nr && an.noreturn.insert(e) {
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        for f in an.functions.values_mut() {
            f.no_return = an.noreturn.contains(&f.entry);
        }

        // Ownership map.
        for f in an.functions.values() {
            for b in f.blocks.values() {
                for &a in &b.insns {
                    an.owner.entry(a).or_insert(f.entry);
                }
            }
        }
        an.insns.retain(|a, _| an.owner.contains_key(a));

        an.compute_xrefs(prog);
        an.strings = strings::find_strings(prog, &an);
        an.auto_names = crate::decompiler::global_names(prog, &an);
        an
    }

    fn add_xref(&mut self, from: Addr, to: Addr, kind: XrefKind) {
        let x = Xref { from, to, kind };
        self.xrefs_to.entry(to).or_default().push(x);
        self.xrefs_from.entry(from).or_default().push(x);
    }

    fn compute_xrefs(&mut self, prog: &Program) {
        let mut refs = Vec::new();
        for ins in self.insns.values() {
            match ins.flow() {
                Flow::Call(t) => refs.push((ins.addr, t, XrefKind::Call)),
                Flow::Jump(t) => refs.push((ins.addr, t, XrefKind::Jump)),
                Flow::CondJump(t) => refs.push((ins.addr, t, XrefKind::CondJump)),
                Flow::IndirectCall | Flow::IndirectJump => {
                    if let Some(t) = self.indirect_target(prog, ins) {
                        refs.push((ins.addr, t, if ins.mn == "CALL" { XrefKind::Call } else { XrefKind::Jump }));
                    }
                }
                _ => {}
            }
            let writes_first = !matches!(
                ins.mn,
                "CMP" | "TEST" | "PUSH" | "CALL" | "JMP" | "BT" | "UCOMISS" | "UCOMISD" | "COMISS" | "COMISD"
            ) && !ins.mn.starts_with('J');
            for (i, op) in ins.ops.iter().enumerate() {
                match op {
                    Operand::Mem(m) => {
                        if let Some(a) = ins.mem_abs(m) {
                            if prog.memory.is_mapped(a) {
                                let kind = if ins.mn == "LEA" {
                                    XrefKind::Data
                                } else if i == 0 && writes_first {
                                    XrefKind::Write
                                } else {
                                    XrefKind::Read
                                };
                                refs.push((ins.addr, a, kind));
                            }
                        }
                    }
                    Operand::Imm { val, .. } => {
                        let a = *val as u64;
                        if a >= 0x1000 && prog.memory.is_mapped(a) && prog.memory.block_at(a).map(|b| b.name != "Headers").unwrap_or(false) {
                            refs.push((ins.addr, a, XrefKind::Data));
                        }
                    }
                    _ => {}
                }
            }
        }
        let tables: Vec<(Addr, Addr, Vec<Addr>)> = self
            .functions
            .values()
            .flat_map(|f| f.switches.values().map(|s| (s.jump, s.table, s.targets.clone())))
            .collect();
        for (j, table, targets) in tables {
            refs.push((j, table, XrefKind::Read));
            for t in targets {
                refs.push((j, t, XrefKind::Jump));
            }
        }
        for (from, to, kind) in refs {
            self.add_xref(from, to, kind);
        }
        for v in self.xrefs_to.values_mut() {
            v.sort_by_key(|x| x.from);
            v.dedup_by_key(|x| (x.from, x.kind));
        }
    }
}
