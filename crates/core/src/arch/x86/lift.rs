//! Lifts decoded x86 instructions into p-code (the role SLEIGH plays in Ghidra).

use super::insn::{Insn, Mem, Operand};
use super::regs::{self, Reg, RegClass};
use crate::pcode::{OpCode, PcodeOp, Varnode};

struct L<'a> {
    insn: &'a Insn,
    ops: Vec<PcodeOp>,
    uniq: u64,
    psz: u8,
}

fn reg_vn(r: Reg) -> Varnode {
    let size = match r.class {
        RegClass::St => 10,
        _ => r.size,
    };
    Varnode::reg(r.offset(), size)
}

fn flag(off: u64) -> Varnode {
    Varnode::reg(off, 1)
}

impl<'a> L<'a> {
    fn tmp(&mut self, size: u8) -> Varnode {
        self.uniq += 0x10;
        Varnode::unique(self.uniq, size)
    }
    fn emit(&mut self, opcode: OpCode, out: Option<Varnode>, inputs: Vec<Varnode>) {
        self.ops.push(PcodeOp { addr: self.insn.addr, opcode, output: out, inputs, callother: None });
    }
    fn other(&mut self, name: &'static str, out: Option<Varnode>, inputs: Vec<Varnode>) {
        self.ops.push(PcodeOp { addr: self.insn.addr, opcode: OpCode::CallOther, output: out, inputs, callother: Some(name) });
    }
    fn op1(&mut self, opc: OpCode, a: Varnode, size: u8) -> Varnode {
        let t = self.tmp(size);
        self.emit(opc, Some(t), vec![a]);
        t
    }
    fn op2(&mut self, opc: OpCode, a: Varnode, b: Varnode, size: u8) -> Varnode {
        let t = self.tmp(size);
        self.emit(opc, Some(t), vec![a, b]);
        t
    }
    fn copy(&mut self, dst: Varnode, src: Varnode) {
        self.emit(OpCode::Copy, Some(dst), vec![src]);
    }
    fn c(&self, v: u64, size: u8) -> Varnode {
        Varnode::constant(v, size)
    }
    fn sp(&self) -> Varnode {
        Varnode::reg(regs::RSP as u64 * 8, self.psz)
    }
    /// Resize a value (truncate or zero-extend).
    fn fit(&mut self, v: Varnode, size: u8) -> Varnode {
        if v.size == size {
            v
        } else if v.is_const() {
            Varnode::constant(v.offset, size)
        } else if v.size > size {
            let t = self.tmp(size);
            self.emit(OpCode::SubPiece, Some(t), vec![v, Varnode::constant(0, 4)]);
            t
        } else {
            self.op1(OpCode::IntZExt, v, size)
        }
    }
    fn sext(&mut self, v: Varnode, size: u8) -> Varnode {
        if v.size >= size {
            return self.fit(v, size);
        }
        if v.is_const() {
            return Varnode::constant(crate::util::sext(v.offset, v.size) as u64, size);
        }
        self.op1(OpCode::IntSExt, v, size)
    }
    fn subpiece(&mut self, v: Varnode, byte_off: u64, size: u8) -> Varnode {
        let t = self.tmp(size);
        self.emit(OpCode::SubPiece, Some(t), vec![v, Varnode::constant(byte_off, 4)]);
        t
    }

    fn ea(&mut self, m: &Mem) -> Varnode {
        let asz = m.addr_size.max(2);
        let mut acc: Option<Varnode> = None;
        if let Some(a) = self.insn.mem_abs(m) {
            acc = Some(self.c(a, asz));
        } else {
            if let Some(b) = m.base {
                acc = Some(reg_vn(b));
            }
            if let Some(i) = m.index {
                let mut iv = reg_vn(i);
                if m.scale > 1 {
                    iv = self.op2(OpCode::IntMult, iv, Varnode::constant(m.scale as u64, asz), asz);
                }
                acc = Some(match acc {
                    Some(a) => self.op2(OpCode::IntAdd, a, iv, asz),
                    None => iv,
                });
            }
            if m.disp != 0 || acc.is_none() {
                let d = Varnode::constant(m.disp as u64, asz);
                acc = Some(match acc {
                    Some(a) => self.op2(OpCode::IntAdd, a, d, asz),
                    None => d,
                });
            }
        }
        let mut a = acc.unwrap();
        if let Some(seg) = m.seg {
            if seg.class == RegClass::Seg && (seg.num == 4 || seg.num == 5) {
                let base = Varnode::reg(if seg.num == 4 { regs::FS_OFFSET } else { regs::GS_OFFSET }, asz);
                a = self.op2(OpCode::IntAdd, base, a, asz);
            }
        }
        if a.size != self.psz {
            a = self.fit(a, self.psz);
        }
        a
    }

    fn read(&mut self, o: &Operand) -> Varnode {
        match o {
            Operand::Reg(r) => reg_vn(*r),
            Operand::Imm { val, size, .. } => Varnode::constant(*val as u64, *size),
            Operand::Mem(m) => {
                let a = self.ea(m);
                let size = (m.size.clamp(1, 32)) as u8;
                let t = self.tmp(size);
                self.emit(OpCode::Load, Some(t), vec![a]);
                t
            }
            Operand::Rel(t) => Varnode::constant(*t, self.psz),
            Operand::Far { off, .. } => Varnode::constant(*off as u64, 4),
        }
    }

    /// Read an operand and resize it to `size`.
    fn read_sz(&mut self, o: &Operand, size: u8) -> Varnode {
        let v = self.read(o);
        if let Operand::Imm { sext: true, .. } = o {
            return self.sext(v, size);
        }
        self.fit(v, size)
    }

    fn write(&mut self, o: &Operand, v: Varnode) {
        match o {
            Operand::Reg(r) => {
                if r.class == RegClass::Gpr && r.size == 4 && self.insn.mode64 {
                    let v4 = self.fit(v, 4);
                    let full = Varnode::reg(r.offset(), 8);
                    self.emit(OpCode::IntZExt, Some(full), vec![v4]);
                } else {
                    let dst = reg_vn(*r);
                    let v = self.fit(v, dst.size);
                    self.copy(dst, v);
                }
            }
            Operand::Mem(m) => {
                let a = self.ea(m);
                let size = (m.size.clamp(1, 32)) as u8;
                let v = self.fit(v, size);
                self.emit(OpCode::Store, None, vec![a, v]);
            }
            _ => {}
        }
    }

    fn set_zs(&mut self, res: Varnode) {
        let z = self.c(0, res.size);
        self.emit(OpCode::IntEqual, Some(flag(regs::ZF)), vec![res, z]);
        self.emit(OpCode::IntSLess, Some(flag(regs::SF)), vec![res, z]);
    }
    fn set_logic_flags(&mut self, res: Varnode) {
        self.copy(flag(regs::CF), Varnode::constant(0, 1));
        self.copy(flag(regs::OF), Varnode::constant(0, 1));
        self.set_zs(res);
    }

    fn cond(&mut self, cc: u8) -> Varnode {
        let f = |o| flag(o);
        let not = |l: &mut Self, v| l.op1(OpCode::BoolNegate, v, 1);
        match cc {
            0 => f(regs::OF),
            1 => not(self, f(regs::OF)),
            2 => f(regs::CF),
            3 => not(self, f(regs::CF)),
            4 => f(regs::ZF),
            5 => not(self, f(regs::ZF)),
            6 => self.op2(OpCode::BoolOr, f(regs::CF), f(regs::ZF), 1),
            7 => {
                let a = not(self, f(regs::CF));
                let b = not(self, f(regs::ZF));
                self.op2(OpCode::BoolAnd, a, b, 1)
            }
            8 => f(regs::SF),
            9 => not(self, f(regs::SF)),
            10 => f(regs::PF),
            11 => not(self, f(regs::PF)),
            12 => self.op2(OpCode::IntNotEqual, f(regs::SF), f(regs::OF), 1),
            13 => self.op2(OpCode::IntEqual, f(regs::SF), f(regs::OF), 1),
            14 => {
                let l = self.op2(OpCode::IntNotEqual, f(regs::SF), f(regs::OF), 1);
                self.op2(OpCode::BoolOr, f(regs::ZF), l, 1)
            }
            _ => {
                let nz = not(self, f(regs::ZF));
                let ge = self.op2(OpCode::IntEqual, f(regs::SF), f(regs::OF), 1);
                self.op2(OpCode::BoolAnd, nz, ge, 1)
            }
        }
    }

    fn push(&mut self, v: Varnode) {
        let sp = self.sp();
        let n = v.size as u64;
        self.emit(OpCode::IntSub, Some(sp), vec![sp, Varnode::constant(n, self.psz)]);
        self.emit(OpCode::Store, None, vec![sp, v]);
    }
    fn pop(&mut self, size: u8) -> Varnode {
        let sp = self.sp();
        let t = self.tmp(size);
        self.emit(OpCode::Load, Some(t), vec![sp]);
        self.emit(OpCode::IntAdd, Some(sp), vec![sp, Varnode::constant(size as u64, self.psz)]);
        t
    }

    fn gpr(&self, num: u8, size: u8) -> Varnode {
        Varnode::reg(num as u64 * 8, size)
    }

    /// Generic fallback: dst = CALLOTHER "MNEMONIC"(sources).
    fn opaque(&mut self) {
        let ins = self.insn;
        let name = ins.mn;
        if ins.ops.is_empty() {
            self.other(name, None, vec![]);
            return;
        }
        let first_is_dst = matches!(ins.ops[0], Operand::Reg(_) | Operand::Mem(_))
            && !matches!(name, "CMPPS" | "PTEST" | "UCOMISS" | "COMISS")
            && !name.starts_with("FST") && !name.starts_with("FIST") && !name.starts_with("FCOM")
            && !name.starts_with("FUCOM");
        let srcs: Vec<Varnode> = ins.ops.iter().map(|o| self.read(o)).collect();
        if first_is_dst && !name.starts_with('F') {
            let size = ins.ops[0].size().clamp(1, 32);
            let t = self.tmp(size);
            self.other(name, Some(t), srcs);
            let dst = ins.ops[0].clone();
            self.write(&dst, t);
        } else {
            self.other(name, None, srcs);
        }
    }

    fn lift(&mut self) {
        let ins = self.insn;
        let ops = &ins.ops;
        let psz = self.psz;
        let next = ins.end();
        let o = |i: usize| ops[i].clone();
        match ins.mn {
            "NOP" | "ENDBR64" | "ENDBR32" | "PAUSE" | "FWAIT" | "LFENCE" | "MFENCE" | "SFENCE" | "PREFETCHNTA"
            | "PREFETCHT0" | "PREFETCHT1" | "PREFETCHT2" | "PREFETCHW" | "EMMS" | "VZEROUPPER" | "VZEROALL" => {}
            "MOV" | "MOVNTI" => {
                let d = o(0);
                let v = self.read_sz(&o(1), d.size());
                self.write(&d, v);
            }
            "MOVZX" => {
                let d = o(0);
                let v = self.read(&o(1));
                let v = self.fit(v, d.size());
                self.write(&d, v);
            }
            "MOVSX" | "MOVSXD" => {
                let d = o(0);
                let v = self.read(&o(1));
                let v = self.sext(v, d.size());
                self.write(&d, v);
            }
            "LEA" => {
                let d = o(0);
                if let Operand::Mem(m) = &ops[1] {
                    let a = self.ea(m);
                    let a = self.fit(a, d.size());
                    self.write(&d, a);
                }
            }
            "ADD" | "ADC" | "SUB" | "SBB" | "CMP" => {
                let d = o(0);
                let size = d.size();
                let same = ops[0] == ops[1] && matches!(ops[0], Operand::Reg(_));
                if ins.mn == "SUB" && same {
                    let z = self.c(0, size);
                    self.copy(flag(regs::CF), Varnode::constant(0, 1));
                    self.copy(flag(regs::OF), Varnode::constant(0, 1));
                    self.copy(flag(regs::ZF), Varnode::constant(1, 1));
                    self.copy(flag(regs::SF), Varnode::constant(0, 1));
                    self.write(&d, z);
                    return;
                }
                let a = self.read(&d);
                let mut b = self.read_sz(&o(1), size);
                let is_add = ins.mn.starts_with("AD");
                if ins.mn == "ADC" || ins.mn == "SBB" {
                    let cf = self.fit(flag(regs::CF), size);
                    b = self.op2(OpCode::IntAdd, b, cf, size);
                }
                let res;
                if is_add {
                    self.emit(OpCode::IntCarry, Some(flag(regs::CF)), vec![a, b]);
                    self.emit(OpCode::IntSCarry, Some(flag(regs::OF)), vec![a, b]);
                    res = self.op2(OpCode::IntAdd, a, b, size);
                } else {
                    self.emit(OpCode::IntLess, Some(flag(regs::CF)), vec![a, b]);
                    self.emit(OpCode::IntSBorrow, Some(flag(regs::OF)), vec![a, b]);
                    res = self.op2(OpCode::IntSub, a, b, size);
                }
                self.set_zs(res);
                if ins.mn != "CMP" {
                    self.write(&d, res);
                }
            }
            "AND" | "OR" | "XOR" | "TEST" => {
                let d = o(0);
                let size = d.size();
                if ins.mn == "XOR" && ops[0] == ops[1] && matches!(ops[0], Operand::Reg(_)) {
                    let z = self.c(0, size);
                    self.set_logic_flags(z);
                    self.write(&d, z);
                    return;
                }
                let a = self.read(&d);
                let b = self.read_sz(&o(1), size);
                let opc = match ins.mn {
                    "OR" => OpCode::IntOr,
                    "XOR" => OpCode::IntXor,
                    _ => OpCode::IntAnd,
                };
                let res = self.op2(opc, a, b, size);
                self.set_logic_flags(res);
                if ins.mn != "TEST" {
                    self.write(&d, res);
                }
            }
            "INC" | "DEC" => {
                let d = o(0);
                let size = d.size();
                let a = self.read(&d);
                let one = self.c(1, size);
                let res = if ins.mn == "INC" {
                    self.emit(OpCode::IntSCarry, Some(flag(regs::OF)), vec![a, one]);
                    self.op2(OpCode::IntAdd, a, one, size)
                } else {
                    self.emit(OpCode::IntSBorrow, Some(flag(regs::OF)), vec![a, one]);
                    self.op2(OpCode::IntSub, a, one, size)
                };
                self.set_zs(res);
                self.write(&d, res);
            }
            "NEG" => {
                let d = o(0);
                let size = d.size();
                let a = self.read(&d);
                let z = self.c(0, size);
                self.emit(OpCode::IntNotEqual, Some(flag(regs::CF)), vec![a, z]);
                self.emit(OpCode::IntSBorrow, Some(flag(regs::OF)), vec![z, a]);
                let res = self.op1(OpCode::Int2Comp, a, size);
                self.set_zs(res);
                self.write(&d, res);
            }
            "NOT" => {
                let d = o(0);
                let a = self.read(&d);
                let res = self.op1(OpCode::IntNegate, a, d.size());
                self.write(&d, res);
            }
            "IMUL" | "MUL" if ops.len() == 1 => {
                let s = o(0);
                let size = s.size();
                let signed = ins.mn == "IMUL";
                let a = self.gpr(0, size);
                let b = self.read(&s);
                let (ax, bx) = if signed {
                    (self.sext(a, size * 2), self.sext(b, size * 2))
                } else {
                    (self.fit(a, size * 2), self.fit(b, size * 2))
                };
                let full = self.op2(OpCode::IntMult, ax, bx, size * 2);
                let lo = self.subpiece(full, 0, size);
                let hi = self.subpiece(full, size as u64, size);
                let z = self.c(0, size);
                self.emit(OpCode::IntNotEqual, Some(flag(regs::CF)), vec![hi, z]);
                self.copy(flag(regs::OF), flag(regs::CF));
                if size == 1 {
                    let ax16 = Varnode::reg(0, 2);
                    self.copy(ax16, full);
                } else {
                    self.write(&Operand::Reg(Reg::gpr(0, size)), lo);
                    self.write(&Operand::Reg(Reg::gpr(2, size)), hi);
                }
            }
            "IMUL" => {
                let d = o(0);
                let size = d.size();
                let (a, b) = if ops.len() == 3 {
                    (self.read(&o(1)), self.read_sz(&o(2), size))
                } else {
                    (self.read(&d), self.read_sz(&o(1), size))
                };
                let res = self.op2(OpCode::IntMult, a, b, size);
                self.copy(flag(regs::CF), Varnode::constant(0, 1));
                self.copy(flag(regs::OF), Varnode::constant(0, 1));
                self.write(&d, res);
            }
            "DIV" | "IDIV" => {
                let s = o(0);
                let size = s.size();
                let signed = ins.mn == "IDIV";
                let divisor = self.read(&s);
                let dividend = if size == 1 {
                    Varnode::reg(0, 2)
                } else {
                    let hi = self.gpr(2, size);
                    let lo = self.gpr(0, size);
                    self.op2(OpCode::Piece, hi, lo, size * 2)
                };
                let dv = if signed { self.sext(divisor, size * 2) } else { self.fit(divisor, size * 2) };
                let (qo, ro) = if signed { (OpCode::IntSDiv, OpCode::IntSRem) } else { (OpCode::IntDiv, OpCode::IntRem) };
                let q = self.op2(qo, dividend, dv, size * 2);
                let r = self.op2(ro, dividend, dv, size * 2);
                let q = self.fit(q, size);
                let r = self.fit(r, size);
                if size == 1 {
                    self.copy(Varnode::reg(0, 1), q);
                    self.copy(Varnode::reg(1, 1), r);
                } else {
                    self.write(&Operand::Reg(Reg::gpr(0, size)), q);
                    self.write(&Operand::Reg(Reg::gpr(2, size)), r);
                }
            }
            "SHL" | "SAL" | "SHR" | "SAR" | "ROL" | "ROR" => {
                let d = o(0);
                let size = d.size();
                let a = self.read(&d);
                let cnt = self.read(&o(1));
                let cmask = if size == 8 { 0x3f } else { 0x1f };
                let cnt = if cnt.is_const() {
                    Varnode::constant(cnt.offset & cmask, size)
                } else {
                    let c1 = self.op2(OpCode::IntAnd, cnt, Varnode::constant(cmask, cnt.size), cnt.size);
                    self.fit(c1, size)
                };
                let res = match ins.mn {
                    "SHL" | "SAL" => self.op2(OpCode::IntLeft, a, cnt, size),
                    "SHR" => self.op2(OpCode::IntRight, a, cnt, size),
                    "SAR" => self.op2(OpCode::IntSRight, a, cnt, size),
                    _ => {
                        let bits = Varnode::constant(size as u64 * 8, size);
                        let inv = self.op2(OpCode::IntSub, bits, cnt, size);
                        let (x, y) = if ins.mn == "ROL" {
                            (self.op2(OpCode::IntLeft, a, cnt, size), self.op2(OpCode::IntRight, a, inv, size))
                        } else {
                            (self.op2(OpCode::IntRight, a, cnt, size), self.op2(OpCode::IntLeft, a, inv, size))
                        };
                        self.op2(OpCode::IntOr, x, y, size)
                    }
                };
                if !ins.mn.starts_with("RO") {
                    self.set_zs(res);
                }
                self.write(&d, res);
            }
            "PUSH" => {
                let s = o(0);
                let size = match &s {
                    Operand::Imm { size, .. } => *size,
                    Operand::Reg(r) if r.class == RegClass::Seg => psz,
                    other => other.size(),
                };
                let v = self.read_sz(&s, size);
                self.push(v);
            }
            "POP" => {
                let d = o(0);
                let size = if matches!(&d, Operand::Reg(r) if r.class == RegClass::Seg) { psz } else { d.size() };
                let v = self.pop(size);
                self.write(&d, v);
            }
            "PUSHFD" | "PUSHFQ" => {
                let t = self.tmp(psz);
                self.other("flags", Some(t), vec![]);
                self.push(t);
            }
            "POPFD" | "POPFQ" => {
                let v = self.pop(psz);
                self.other("set_flags", None, vec![v]);
            }
            "LEAVE" => {
                let sp = self.sp();
                let bp = self.gpr(regs::RBP, psz);
                self.copy(sp, bp);
                let v = self.pop(psz);
                self.copy(bp, v);
            }
            "ENTER" => {
                let bp = self.gpr(regs::RBP, psz);
                self.push(bp);
                let sp = self.sp();
                self.copy(bp, sp);
                let n = ops[0].imm().unwrap_or(0) as u64;
                self.emit(OpCode::IntSub, Some(sp), vec![sp, Varnode::constant(n, psz)]);
            }
            "CALL" => {
                let target = self.read_sz(&o(0), psz);
                self.push(Varnode::constant(next, psz));
                if target.is_const() {
                    self.emit(OpCode::Call, None, vec![Varnode::ram(target.offset, 1)]);
                } else {
                    self.emit(OpCode::CallInd, None, vec![target]);
                }
            }
            "RET" | "RETF" => {
                let t = self.pop(psz);
                if let Some(n) = ops.first().and_then(|x| x.imm()) {
                    let sp = self.sp();
                    self.emit(OpCode::IntAdd, Some(sp), vec![sp, Varnode::constant(n as u64, psz)]);
                }
                self.emit(OpCode::Return, None, vec![t]);
            }
            "JMP" => match &ops[0] {
                Operand::Rel(t) => self.emit(OpCode::Branch, None, vec![Varnode::ram(*t, 1)]),
                other => {
                    let t = self.read_sz(&other.clone(), psz);
                    self.emit(OpCode::BranchInd, None, vec![t]);
                }
            },
            "LOOP" | "LOOPE" | "LOOPNE" => {
                let cx = self.gpr(regs::RCX, ins.addrsize);
                self.emit(OpCode::IntSub, Some(cx), vec![cx, Varnode::constant(1, cx.size)]);
                let mut c = self.op2(OpCode::IntNotEqual, cx, Varnode::constant(0, cx.size), 1);
                if ins.mn == "LOOPE" {
                    c = self.op2(OpCode::BoolAnd, c, flag(regs::ZF), 1);
                } else if ins.mn == "LOOPNE" {
                    let nz = self.op1(OpCode::BoolNegate, flag(regs::ZF), 1);
                    c = self.op2(OpCode::BoolAnd, c, nz, 1);
                }
                if let Operand::Rel(t) = ops[0] {
                    self.emit(OpCode::CBranch, None, vec![Varnode::ram(t, 1), c]);
                }
            }
            "JRCXZ" | "JECXZ" => {
                let cx = self.gpr(regs::RCX, ins.addrsize);
                let c = self.op2(OpCode::IntEqual, cx, Varnode::constant(0, cx.size), 1);
                if let Operand::Rel(t) = ops[0] {
                    self.emit(OpCode::CBranch, None, vec![Varnode::ram(t, 1), c]);
                }
            }
            m if m.starts_with('J') && ins.cc.is_some() => {
                let c = self.cond(ins.cc.unwrap());
                if let Operand::Rel(t) = ops[0] {
                    self.emit(OpCode::CBranch, None, vec![Varnode::ram(t, 1), c]);
                }
            }
            m if m.starts_with("SET") && ins.cc.is_some() => {
                let c = self.cond(ins.cc.unwrap());
                self.write(&o(0), c);
            }
            m if m.starts_with("CMOV") && ins.cc.is_some() => {
                let c = self.cond(ins.cc.unwrap());
                let nc = self.op1(OpCode::BoolNegate, c, 1);
                self.emit(OpCode::CBranch, None, vec![Varnode::ram(next, 1), nc]);
                let v = self.read(&o(1));
                self.write(&o(0), v);
            }
            "XCHG" => {
                let a = o(0);
                let b = o(1);
                let va = self.read(&a);
                let t = self.tmp(va.size);
                self.copy(t, va);
                let vb = self.read(&b);
                self.write(&a, vb);
                self.write(&b, t);
            }
            "XADD" => {
                let a = o(0);
                let b = o(1);
                let va = self.read(&a);
                let vb = self.read(&b);
                let sum = self.op2(OpCode::IntAdd, va, vb, va.size);
                self.set_zs(sum);
                self.write(&b, va);
                self.write(&a, sum);
            }
            "CMPXCHG" => {
                let d = o(0);
                let size = d.size();
                let acc = self.gpr(0, size);
                let dv = self.read(&d);
                self.emit(OpCode::IntEqual, Some(flag(regs::ZF)), vec![acc, dv]);
                let s = self.read(&o(1));
                let t = self.tmp(size);
                self.other("cmpxchg", Some(t), vec![dv, acc, s]);
                self.write(&d, t);
            }
            "CBW" | "CWDE" | "CDQE" => {
                let s = ins.opsize;
                let src = self.gpr(0, s / 2);
                let v = self.sext(src, s);
                self.write(&Operand::Reg(Reg::gpr(0, s)), v);
            }
            "CWD" | "CDQ" | "CQO" => {
                let s = ins.opsize;
                let a = self.gpr(0, s);
                let v = self.op2(OpCode::IntSRight, a, Varnode::constant(s as u64 * 8 - 1, s), s);
                self.write(&Operand::Reg(Reg::gpr(2, s)), v);
            }
            "BSWAP" | "POPCNT" | "LZCNT" | "TZCNT" | "BSF" | "BSR" => {
                let d = o(0);
                let src = if ops.len() > 1 { self.read(&o(1)) } else { self.read(&d) };
                let t = self.tmp(d.size());
                if ins.mn == "POPCNT" {
                    self.emit(OpCode::PopCount, Some(t), vec![src]);
                } else {
                    let name = match ins.mn {
                        "BSWAP" => "bswap",
                        "LZCNT" => "lzcount",
                        "TZCNT" => "tzcount",
                        "BSF" => "bsf",
                        _ => "bsr",
                    };
                    self.other(name, Some(t), vec![src]);
                }
                let z = self.c(0, src.size);
                self.emit(OpCode::IntEqual, Some(flag(regs::ZF)), vec![src, z]);
                self.write(&d, t);
            }
            "BT" | "BTS" | "BTR" | "BTC" => {
                let d = o(0);
                let size = d.size();
                let a = self.read(&d);
                let b = self.read_sz(&o(1), size);
                let bm = self.op2(OpCode::IntAnd, b, Varnode::constant(size as u64 * 8 - 1, size), size);
                let sh = self.op2(OpCode::IntRight, a, bm, size);
                let bit = self.op2(OpCode::IntAnd, sh, Varnode::constant(1, size), size);
                let cf = self.fit(bit, 1);
                self.copy(flag(regs::CF), cf);
                if ins.mn != "BT" {
                    let one = self.c(1, size);
                    let m = self.op2(OpCode::IntLeft, one, bm, size);
                    let res = match ins.mn {
                        "BTS" => self.op2(OpCode::IntOr, a, m, size),
                        "BTC" => self.op2(OpCode::IntXor, a, m, size),
                        _ => {
                            let nm = self.op1(OpCode::IntNegate, m, size);
                            self.op2(OpCode::IntAnd, a, nm, size)
                        }
                    };
                    self.write(&d, res);
                }
            }
            "CLC" => self.copy(flag(regs::CF), Varnode::constant(0, 1)),
            "STC" => self.copy(flag(regs::CF), Varnode::constant(1, 1)),
            "CMC" => {
                let n = self.op1(OpCode::BoolNegate, flag(regs::CF), 1);
                self.copy(flag(regs::CF), n);
            }
            "CLD" => self.copy(flag(regs::DF), Varnode::constant(0, 1)),
            "STD" => self.copy(flag(regs::DF), Varnode::constant(1, 1)),
            "HLT" => self.other("halt", None, vec![]),
            "UD2" | "UD0" | "UD1" => self.other("invalidInstructionException", None, vec![]),
            "INT3" => self.other("int3", None, vec![]),
            "INT" => {
                let n = self.read(&o(0));
                self.other("swi", None, vec![n]);
            }
            "SYSCALL" => self.other("syscall", None, vec![]),
            "CPUID" | "RDTSC" | "RDTSCP" | "XGETBV" | "RDRAND" | "RDSEED" => self.opaque(),
            m if (m.starts_with("MOVS") || m.starts_with("STOS") || m.starts_with("LODS") || m.starts_with("CMPS")
                || m.starts_with("SCAS"))
                && ops.is_empty() =>
            {
                self.string_op();
            }
            _ => {
                if !self.sse() {
                    self.opaque();
                }
            }
        }
    }

    fn string_op(&mut self) {
        let ins = self.insn;
        let m = ins.mn;
        let size = match m.as_bytes()[4] {
            b'B' => 1,
            b'W' => 2,
            b'D' => 4,
            _ => 8,
        };
        let asz = ins.addrsize;
        let di = self.gpr(regs::RDI, asz);
        let si = self.gpr(regs::RSI, asz);
        let cx = self.gpr(regs::RCX, asz);
        let acc = self.gpr(0, size);
        if ins.rep || ins.repne {
            let name: &'static str = match (&m[..4], size) {
                ("STOS", 1) => "rep_stosb",
                ("STOS", 2) => "rep_stosw",
                ("STOS", 4) => "rep_stosd",
                ("STOS", _) => "rep_stosq",
                ("MOVS", 1) => "rep_movsb",
                ("MOVS", 2) => "rep_movsw",
                ("MOVS", 4) => "rep_movsd",
                ("MOVS", _) => "rep_movsq",
                ("CMPS", _) => "repe_cmps",
                ("SCAS", _) => {
                    if ins.repne {
                        "repne_scas"
                    } else {
                        "repe_scas"
                    }
                }
                _ => "rep_lods",
            };
            let ins_v = match &m[..4] {
                "STOS" => vec![di, acc, cx],
                "MOVS" | "CMPS" => vec![di, si, cx],
                _ => vec![di, acc, cx],
            };
            self.other(name, None, ins_v);
            self.copy(cx, Varnode::constant(0, asz));
            return;
        }
        let step = Varnode::constant(size as u64, asz);
        match &m[..4] {
            "STOS" => {
                self.emit(OpCode::Store, None, vec![di, acc]);
                self.emit(OpCode::IntAdd, Some(di), vec![di, step]);
            }
            "LODS" => {
                let t = self.tmp(size);
                self.emit(OpCode::Load, Some(t), vec![si]);
                self.write(&Operand::Reg(Reg::gpr(0, size)), t);
                self.emit(OpCode::IntAdd, Some(si), vec![si, step]);
            }
            "MOVS" => {
                let t = self.tmp(size);
                self.emit(OpCode::Load, Some(t), vec![si]);
                self.emit(OpCode::Store, None, vec![di, t]);
                self.emit(OpCode::IntAdd, Some(si), vec![si, step]);
                self.emit(OpCode::IntAdd, Some(di), vec![di, step]);
            }
            _ => {
                let t = self.tmp(size);
                self.emit(OpCode::Load, Some(t), vec![di]);
                let res = self.op2(OpCode::IntSub, acc, t, size);
                self.set_zs(res);
                self.emit(OpCode::IntAdd, Some(di), vec![di, step]);
            }
        }
    }

    /// Scalar SSE subset. Returns false if not handled.
    fn sse(&mut self) -> bool {
        let ins = self.insn;
        if ins.vex {
            return false;
        }
        let ops = &ins.ops;
        let o = |i: usize| ops[i].clone();
        let xmm_low = |op: &Operand, size: u8| -> Option<Varnode> {
            match op {
                Operand::Reg(r) if r.class == RegClass::Xmm => Some(Varnode::reg(r.offset(), size)),
                _ => None,
            }
        };
        let fsz = |mn: &str| if mn.ends_with("SS") { 4u8 } else { 8u8 };
        match ins.mn {
            "MOVSS" | "MOVSD" | "MOVQ" | "MOVD" => {
                if ops.len() != 2 {
                    return false;
                }
                let size = match ins.mn {
                    "MOVSS" | "MOVD" => 4,
                    _ => 8,
                };
                let (d, s) = (o(0), o(1));
                let v = match xmm_low(&s, size) {
                    Some(v) => v,
                    None => {
                        let v = self.read(&s);
                        self.fit(v, size)
                    }
                };
                match &d {
                    Operand::Reg(r) if r.class == RegClass::Xmm => {
                        let full = Varnode::reg(r.offset(), 16);
                        if matches!(s, Operand::Reg(sr) if sr.class == RegClass::Xmm) && ins.mn.starts_with("MOVS") {
                            self.copy(Varnode::reg(r.offset(), size), v);
                        } else {
                            self.emit(OpCode::IntZExt, Some(full), vec![v]);
                        }
                    }
                    Operand::Reg(r) if r.class == RegClass::Mmx => return false,
                    _ => self.write(&d, v),
                }
                true
            }
            "MOVAPS" | "MOVUPS" | "MOVAPD" | "MOVUPD" | "MOVDQA" | "MOVDQU" | "LDDQU" | "MOVNTDQ" | "MOVNTPS" => {
                let v = self.read(&o(1));
                let v = self.fit(v, 16);
                self.write(&o(0), v);
                true
            }
            "PXOR" | "XORPS" | "XORPD" if ops[0] == ops[1] => {
                if let Operand::Reg(r) = &ops[0] {
                    if r.class == RegClass::Mmx {
                        return false;
                    }
                }
                self.write(&o(0), Varnode::constant(0, 16));
                true
            }
            "PXOR" | "XORPS" | "XORPD" | "PAND" | "ANDPS" | "ANDPD" | "POR" | "ORPS" | "ORPD" => {
                if matches!(&ops[0], Operand::Reg(r) if r.class == RegClass::Mmx) {
                    return false;
                }
                let a = self.read(&o(0));
                let b = self.read(&o(1));
                let b = self.fit(b, 16);
                let opc = if ins.mn.contains("XOR") {
                    OpCode::IntXor
                } else if ins.mn.contains("AND") {
                    OpCode::IntAnd
                } else {
                    OpCode::IntOr
                };
                let r = self.op2(opc, a, b, 16);
                self.write(&o(0), r);
                true
            }
            "ADDSS" | "ADDSD" | "SUBSS" | "SUBSD" | "MULSS" | "MULSD" | "DIVSS" | "DIVSD" | "SQRTSS" | "SQRTSD" => {
                let sz = fsz(ins.mn);
                let Some(d) = xmm_low(&ops[0], sz) else { return false };
                let b = match xmm_low(&ops[1], sz) {
                    Some(v) => v,
                    None => self.read(&o(1)),
                };
                let opc = match &ins.mn[..3] {
                    "ADD" => OpCode::FloatAdd,
                    "SUB" => OpCode::FloatSub,
                    "MUL" => OpCode::FloatMult,
                    "DIV" => OpCode::FloatDiv,
                    _ => OpCode::FloatSqrt,
                };
                if opc == OpCode::FloatSqrt {
                    self.emit(opc, Some(d), vec![b]);
                } else {
                    self.emit(opc, Some(d), vec![d, b]);
                }
                true
            }
            "CVTSI2SD" | "CVTSI2SS" => {
                let sz = fsz(ins.mn);
                let Some(d) = xmm_low(&ops[0], sz) else { return false };
                let s = self.read(&o(1));
                self.emit(OpCode::Int2Float, Some(d), vec![s]);
                true
            }
            "CVTTSD2SI" | "CVTTSS2SI" | "CVTSD2SI" | "CVTSS2SI" => {
                let sz = if ins.mn.contains("SS2") { 4 } else { 8 };
                let s = match xmm_low(&ops[1], sz) {
                    Some(v) => v,
                    None => self.read(&o(1)),
                };
                let t = self.tmp(ops[0].size());
                self.emit(OpCode::Trunc, Some(t), vec![s]);
                self.write(&o(0), t);
                true
            }
            "CVTSS2SD" | "CVTSD2SS" => {
                let (dsz, ssz) = if ins.mn == "CVTSS2SD" { (8, 4) } else { (4, 8) };
                let Some(d) = xmm_low(&ops[0], dsz) else { return false };
                let s = match xmm_low(&ops[1], ssz) {
                    Some(v) => v,
                    None => self.read(&o(1)),
                };
                self.emit(OpCode::Float2Float, Some(d), vec![s]);
                true
            }
            "UCOMISS" | "UCOMISD" | "COMISS" | "COMISD" => {
                let sz = fsz(ins.mn);
                let Some(a) = xmm_low(&ops[0], sz) else { return false };
                let b = match xmm_low(&ops[1], sz) {
                    Some(v) => v,
                    None => self.read(&o(1)),
                };
                self.emit(OpCode::FloatLess, Some(flag(regs::CF)), vec![a, b]);
                self.emit(OpCode::FloatEqual, Some(flag(regs::ZF)), vec![a, b]);
                self.emit(OpCode::FloatNan, Some(flag(regs::PF)), vec![a]);
                self.copy(flag(regs::OF), Varnode::constant(0, 1));
                self.copy(flag(regs::SF), Varnode::constant(0, 1));
                true
            }
            _ => false,
        }
    }
}

/// Lift one instruction to p-code.
pub fn lift(insn: &Insn) -> Vec<PcodeOp> {
    let mut l = L { insn, ops: Vec::new(), uniq: (insn.addr & 0xffff) << 12, psz: if insn.mode64 { 8 } else { 4 } };
    l.lift();
    l.ops
}
