//! x86 / x86-64 instruction decoder (legacy prefixes, REX, VEX, ModRM/SIB, x87, SSE).

use super::insn::{Insn, Mem, Operand};
use super::regs::{Reg, RegClass};

const ALU: [&str; 8] = ["ADD", "OR", "ADC", "SBB", "AND", "SUB", "XOR", "CMP"];
const SHIFT: [&str; 8] = ["ROL", "ROR", "RCL", "RCR", "SHL", "SHR", "SAL", "SAR"];
const JCC: [&str; 16] =
    ["JO", "JNO", "JC", "JNC", "JZ", "JNZ", "JBE", "JA", "JS", "JNS", "JP", "JNP", "JL", "JGE", "JLE", "JG"];
const SETCC: [&str; 16] = [
    "SETO", "SETNO", "SETC", "SETNC", "SETZ", "SETNZ", "SETBE", "SETA", "SETS", "SETNS", "SETP", "SETNP", "SETL",
    "SETGE", "SETLE", "SETG",
];
const CMOVCC: [&str; 16] = [
    "CMOVO", "CMOVNO", "CMOVC", "CMOVNC", "CMOVZ", "CMOVNZ", "CMOVBE", "CMOVA", "CMOVS", "CMOVNS", "CMOVP", "CMOVNP",
    "CMOVL", "CMOVGE", "CMOVLE", "CMOVG",
];
const X87_ARITH: [&str; 8] = ["FADD", "FMUL", "FCOM", "FCOMP", "FSUB", "FSUBR", "FDIV", "FDIVR"];
const X87_IARITH: [&str; 8] = ["FIADD", "FIMUL", "FICOM", "FICOMP", "FISUB", "FISUBR", "FIDIV", "FIDIVR"];
const SSE_D0: [&str; 48] = [
    "ADDSUBPD", "PSRLW", "PSRLD", "PSRLQ", "PADDQ", "PMULLW", "MOVQ2DQ", "PMOVMSKB", "PSUBUSB", "PSUBUSW", "PMINUB",
    "PAND", "PADDUSB", "PADDUSW", "PMAXUB", "PANDN", "PAVGB", "PSRAW", "PSRAD", "PAVGW", "PMULHUW", "PMULHW",
    "CVTTPD2DQ", "MOVNTQ", "PSUBSB", "PSUBSW", "PMINSW", "POR", "PADDSB", "PADDSW", "PMAXSW", "PXOR", "LDDQU",
    "PSLLW", "PSLLD", "PSLLQ", "PMULUDQ", "PMADDWD", "PSADBW", "MASKMOVQ", "PSUBB", "PSUBW", "PSUBD", "PSUBQ",
    "PADDB", "PADDW", "PADDD", "UD0",
];
const SSE_60: [&str; 14] = [
    "PUNPCKLBW", "PUNPCKLWD", "PUNPCKLDQ", "PACKSSWB", "PCMPGTB", "PCMPGTW", "PCMPGTD", "PACKUSWB", "PUNPCKHBW",
    "PUNPCKHWD", "PUNPCKHDQ", "PACKSSDW", "PUNPCKLQDQ", "PUNPCKHQDQ",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pfx {
    None,
    P66,
    F3,
    F2,
}

#[derive(Clone, Copy)]
struct ModRM {
    md: u8,
    reg: u8,
    rm: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RK {
    Gpr,
    Xmm,
    Ymm,
    Mmx,
    Seg,
    Cr,
    Dr,
}

struct D<'a> {
    b: &'a [u8],
    pos: usize,
    addr: u64,
    mode64: bool,
    rex: u8,
    rex_present: bool,
    opsz: bool,
    adsz: bool,
    rep: bool,
    repne: bool,
    lock: bool,
    seg: Option<Reg>,
    vex: bool,
    vex_v: u8,
}

type R = Option<(&'static str, Vec<Operand>, Option<u8>)>;

fn ret(mn: &'static str, ops: Vec<Operand>) -> R {
    Some((mn, ops, None))
}

impl<'a> D<'a> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }
    fn i8(&mut self) -> Option<i64> {
        Some(self.u8()? as i8 as i64)
    }
    fn u16(&mut self) -> Option<u64> {
        let lo = self.u8()? as u64;
        let hi = self.u8()? as u64;
        Some(lo | hi << 8)
    }
    fn u32(&mut self) -> Option<u64> {
        let lo = self.u16()?;
        let hi = self.u16()?;
        Some(lo | hi << 16)
    }
    fn i32(&mut self) -> Option<i64> {
        Some(self.u32()? as u32 as i32 as i64)
    }
    fn u64(&mut self) -> Option<u64> {
        let lo = self.u32()?;
        let hi = self.u32()?;
        Some(lo | hi << 32)
    }

    fn rex_w(&self) -> bool {
        self.rex & 8 != 0
    }
    fn rex_r(&self) -> u8 {
        ((self.rex >> 2) & 1) << 3
    }
    fn rex_x(&self) -> u8 {
        ((self.rex >> 1) & 1) << 3
    }
    fn rex_b(&self) -> u8 {
        (self.rex & 1) << 3
    }
    fn osz(&self) -> u8 {
        if self.rex_w() {
            8
        } else if self.opsz {
            2
        } else {
            4
        }
    }
    /// Operand size for instructions that default to 64-bit in long mode.
    fn osz64(&self) -> u8 {
        match (self.mode64, self.opsz) {
            (_, true) => 2,
            (true, false) => 8,
            (false, false) => 4,
        }
    }
    fn asz(&self) -> u8 {
        match (self.mode64, self.adsz) {
            (true, false) => 8,
            (true, true) => 4,
            (false, false) => 4,
            (false, true) => 2,
        }
    }
    fn pfx(&self) -> Pfx {
        if self.repne {
            Pfx::F2
        } else if self.rep {
            Pfx::F3
        } else if self.opsz {
            Pfx::P66
        } else {
            Pfx::None
        }
    }
    /// GPR size for SSE instructions using Ey (ignores the 66 prefix).
    fn ysz(&self) -> u8 {
        if self.rex_w() {
            8
        } else {
            4
        }
    }

    fn gpr(&self, num: u8, size: u8) -> Reg {
        if size == 1 && !self.rex_present && (4..8).contains(&num) {
            Reg { class: RegClass::High8, num: num - 4, size: 1 }
        } else {
            Reg::gpr(num, size)
        }
    }

    fn mk(&self, kind: RK, num: u8, size: u8) -> Reg {
        let wide = if self.mode64 { 8 } else { 4 };
        match kind {
            RK::Gpr => self.gpr(num, size),
            RK::Xmm => Reg { class: RegClass::Xmm, num, size: 16 },
            RK::Ymm => Reg { class: RegClass::Ymm, num, size: 32 },
            RK::Mmx => Reg { class: RegClass::Mmx, num: num & 7, size: 8 },
            RK::Seg => Reg { class: RegClass::Seg, num: num & 7, size: 2 },
            RK::Cr => Reg { class: RegClass::Cr, num, size: wide },
            RK::Dr => Reg { class: RegClass::Dr, num, size: wide },
        }
    }

    fn modrm(&mut self) -> Option<ModRM> {
        let b = self.u8()?;
        Some(ModRM { md: b >> 6, reg: (b >> 3) & 7, rm: b & 7 })
    }

    fn mem(&mut self, m: ModRM, size: u16) -> Option<Mem> {
        let asz = self.asz();
        let mut base = None;
        let mut index = None;
        let mut scale = 1u8;
        let mut disp: i64 = 0;
        if asz == 2 {
            let r = |n| Reg::gpr(n, 2);
            if m.md == 0 && m.rm == 6 {
                disp = self.u16()? as i16 as i64;
            } else {
                let (b, i) = match m.rm {
                    0 => (3, Some(6)),
                    1 => (3, Some(7)),
                    2 => (5, Some(6)),
                    3 => (5, Some(7)),
                    4 => (6, None),
                    5 => (7, None),
                    6 => (5, None),
                    _ => (3, None),
                };
                base = Some(r(b));
                index = i.map(r);
                match m.md {
                    1 => disp = self.i8()?,
                    2 => disp = self.u16()? as i16 as i64,
                    _ => {}
                }
            }
        } else {
            if m.rm == 4 {
                let sib = self.u8()?;
                let ss = sib >> 6;
                let idx = ((sib >> 3) & 7) | self.rex_x();
                let b = sib & 7;
                if idx != 4 {
                    index = Some(Reg::gpr(idx, asz));
                    scale = 1 << ss;
                }
                if b == 5 && m.md == 0 {
                    disp = self.i32()?;
                } else {
                    base = Some(Reg::gpr(b | self.rex_b(), asz));
                }
            } else if m.rm == 5 && m.md == 0 {
                disp = self.i32()?;
                if self.mode64 {
                    base = Some(Reg { class: RegClass::Ip, num: 0, size: asz });
                }
            } else {
                base = Some(Reg::gpr(m.rm | self.rex_b(), asz));
            }
            match m.md {
                1 => disp = self.i8()?,
                2 => disp = self.i32()?,
                _ => {}
            }
        }
        Some(Mem { size, seg: self.seg, base, index, scale, disp, addr_size: asz })
    }

    /// r/m operand: register of `kind` when mod==3, else memory of `msize` bytes.
    fn rm(&mut self, m: ModRM, kind: RK, rsize: u8, msize: u16) -> Option<Operand> {
        if m.md == 3 {
            Some(Operand::Reg(self.mk(kind, m.rm | self.rex_b(), rsize)))
        } else {
            Some(Operand::Mem(self.mem(m, msize)?))
        }
    }
    fn e(&mut self, m: ModRM, size: u8) -> Option<Operand> {
        self.rm(m, RK::Gpr, size, size as u16)
    }
    fn g(&self, m: ModRM, size: u8) -> Operand {
        Operand::Reg(self.gpr(m.reg | self.rex_r(), size))
    }
    fn regk(&self, m: ModRM, kind: RK) -> Operand {
        Operand::Reg(self.mk(kind, m.reg | self.rex_r(), 0))
    }
    fn mem_only(&mut self, m: ModRM, size: u16) -> Option<Operand> {
        if m.md == 3 {
            return None;
        }
        Some(Operand::Mem(self.mem(m, size)?))
    }

    fn ib(&mut self) -> Option<Operand> {
        Some(Operand::Imm { val: self.u8()? as i64, size: 1, sext: false })
    }
    /// imm8 sign-extended to `size`.
    fn ibs(&mut self, size: u8) -> Option<Operand> {
        Some(Operand::Imm { val: self.i8()?, size, sext: true })
    }
    /// imm8/16/32 (imm32 sign-extended for 64-bit operands).
    fn iz(&mut self, size: u8) -> Option<Operand> {
        Some(match size {
            1 => Operand::Imm { val: self.u8()? as i64, size: 1, sext: false },
            2 => Operand::Imm { val: self.u16()? as i64, size: 2, sext: false },
            4 => Operand::Imm { val: self.u32()? as i64, size: 4, sext: false },
            _ => Operand::Imm { val: self.i32()?, size: 8, sext: true },
        })
    }
    fn rel8(&mut self) -> Option<Operand> {
        let r = self.i8()?;
        Some(Operand::Rel(self.target(r)))
    }
    fn rel32(&mut self) -> Option<Operand> {
        let r = if self.opsz && !self.mode64 { self.u16()? as i16 as i64 } else { self.i32()? };
        Some(Operand::Rel(self.target(r)))
    }
    fn target(&self, rel: i64) -> u64 {
        let t = self.addr.wrapping_add(self.pos as u64).wrapping_add(rel as u64);
        if self.mode64 {
            t
        } else {
            t & 0xffff_ffff
        }
    }
    fn reg_op(&self, num: u8, size: u8) -> Operand {
        Operand::Reg(self.gpr(num, size))
    }
    fn sfx(size: u8, b: &'static str, w: &'static str, d: &'static str, q: &'static str) -> &'static str {
        match size {
            1 => b,
            2 => w,
            4 => d,
            _ => q,
        }
    }
    fn seg_reg(&self, n: u8) -> Operand {
        Operand::Reg(self.mk(RK::Seg, n, 2))
    }

    fn decode(&mut self) -> Option<Insn> {
        loop {
            let b = *self.b.get(self.pos)?;
            match b {
                0xf0 => self.lock = true,
                0xf2 => {
                    self.repne = true;
                    self.rep = false
                }
                0xf3 => {
                    self.rep = true;
                    self.repne = false
                }
                0x26 | 0x2e | 0x36 | 0x3e => {
                    if !self.mode64 {
                        let n = match b {
                            0x26 => 0,
                            0x2e => 1,
                            0x36 => 2,
                            _ => 3,
                        };
                        self.seg = Some(Reg { class: RegClass::Seg, num: n, size: 2 });
                    }
                }
                0x64 => self.seg = Some(Reg { class: RegClass::Seg, num: 4, size: 2 }),
                0x65 => self.seg = Some(Reg { class: RegClass::Seg, num: 5, size: 2 }),
                0x66 => self.opsz = true,
                0x67 => self.adsz = true,
                _ => break,
            }
            self.pos += 1;
            if self.pos >= 14 {
                return None;
            }
        }
        if self.mode64 {
            while let Some(&b) = self.b.get(self.pos) {
                if (0x40..=0x4f).contains(&b) {
                    self.rex = b & 0xf;
                    self.rex_present = true;
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        let op = self.u8()?;
        let is_vex = (op == 0xc4 || op == 0xc5)
            && (self.mode64 || self.b.get(self.pos).map(|x| x >> 6 == 3).unwrap_or(false));
        let res = if is_vex { self.vex(op) } else { self.one(op) };
        let (mn, ops, cc) = res?;
        if self.pos > 15 {
            return None;
        }
        let string = string_like(mn) && ops.is_empty();
        Some(Insn {
            addr: self.addr,
            len: self.pos as u8,
            mn,
            ops,
            cc,
            rep: string && self.rep,
            repne: string && self.repne,
            lock: self.lock,
            vex: self.vex,
            opsize: self.osz(),
            addrsize: self.asz(),
            mode64: self.mode64,
        })
    }

    fn one(&mut self, op: u8) -> R {
        let v = self.osz();
        let m64 = self.mode64;
        match op {
            0x00..=0x3f if op & 7 < 6 => {
                let mn = ALU[(op >> 3) as usize];
                match op & 7 {
                    0 | 1 => {
                        let sz = if op & 1 == 0 { 1 } else { v };
                        let m = self.modrm()?;
                        let e = self.e(m, sz)?;
                        ret(mn, vec![e, self.g(m, sz)])
                    }
                    2 | 3 => {
                        let sz = if op & 1 == 0 { 1 } else { v };
                        let m = self.modrm()?;
                        let e = self.e(m, sz)?;
                        ret(mn, vec![self.g(m, sz), e])
                    }
                    4 => ret(mn, vec![self.reg_op(0, 1), self.iz(1)?]),
                    _ => ret(mn, vec![self.reg_op(0, v), self.iz(v)?]),
                }
            }
            0x06 | 0x0e | 0x16 | 0x1e if !m64 => ret("PUSH", vec![self.seg_reg(op >> 3)]),
            0x07 | 0x17 | 0x1f if !m64 => ret("POP", vec![self.seg_reg(op >> 3)]),
            0x27 if !m64 => ret("DAA", vec![]),
            0x2f if !m64 => ret("DAS", vec![]),
            0x37 if !m64 => ret("AAA", vec![]),
            0x3f if !m64 => ret("AAS", vec![]),
            0x40..=0x47 if !m64 => ret("INC", vec![self.reg_op(op & 7, v)]),
            0x48..=0x4f if !m64 => ret("DEC", vec![self.reg_op(op & 7, v)]),
            0x50..=0x57 => ret("PUSH", vec![self.reg_op((op & 7) | self.rex_b(), self.osz64())]),
            0x58..=0x5f => ret("POP", vec![self.reg_op((op & 7) | self.rex_b(), self.osz64())]),
            0x60 if !m64 => ret(if self.opsz { "PUSHA" } else { "PUSHAD" }, vec![]),
            0x61 if !m64 => ret(if self.opsz { "POPA" } else { "POPAD" }, vec![]),
            0x62 if !m64 => {
                let m = self.modrm()?;
                let e = self.mem_only(m, v as u16 * 2)?;
                ret("BOUND", vec![self.g(m, v), e])
            }
            0x63 => {
                let m = self.modrm()?;
                if m64 {
                    let e = self.e(m, 4)?;
                    ret("MOVSXD", vec![self.g(m, v), e])
                } else {
                    let e = self.e(m, 2)?;
                    ret("ARPL", vec![e, self.g(m, 2)])
                }
            }
            0x68 => {
                let s = self.osz64();
                ret("PUSH", vec![self.iz(s)?])
            }
            0x69 | 0x6b => {
                let m = self.modrm()?;
                let e = self.e(m, v)?;
                let imm = if op == 0x69 { self.iz(v)? } else { self.ibs(v)? };
                ret("IMUL", vec![self.g(m, v), e, imm])
            }
            0x6a => {
                let s = self.osz64();
                ret("PUSH", vec![self.ibs(s)?])
            }
            0x6c => ret("INSB", vec![]),
            0x6d => ret("INSD", vec![]),
            0x6e => ret("OUTSB", vec![]),
            0x6f => ret("OUTSD", vec![]),
            0x70..=0x7f => Some((JCC[(op & 15) as usize], vec![self.rel8()?], Some(op & 15))),
            0x80..=0x83 => {
                if op == 0x82 && m64 {
                    return None;
                }
                let m = self.modrm()?;
                let sz = if op == 0x81 || op == 0x83 { v } else { 1 };
                let e = self.e(m, sz)?;
                let imm = if op == 0x83 { self.ibs(sz)? } else { self.iz(sz)? };
                ret(ALU[m.reg as usize], vec![e, imm])
            }
            0x84..=0x89 => {
                let sz = if op & 1 == 0 { 1 } else { v };
                let m = self.modrm()?;
                let e = self.e(m, sz)?;
                let mn = match op {
                    0x84 | 0x85 => "TEST",
                    0x86 | 0x87 => "XCHG",
                    _ => "MOV",
                };
                ret(mn, vec![e, self.g(m, sz)])
            }
            0x8a | 0x8b => {
                let sz = if op == 0x8a { 1 } else { v };
                let m = self.modrm()?;
                let e = self.e(m, sz)?;
                ret("MOV", vec![self.g(m, sz), e])
            }
            0x8c => {
                let m = self.modrm()?;
                let e = if m.md == 3 { self.e(m, v)? } else { self.e(m, 2)? };
                ret("MOV", vec![e, self.regk(m, RK::Seg)])
            }
            0x8d => {
                let m = self.modrm()?;
                let e = self.mem_only(m, 0)?;
                ret("LEA", vec![self.g(m, v), e])
            }
            0x8e => {
                let m = self.modrm()?;
                let e = self.e(m, 2)?;
                ret("MOV", vec![self.regk(m, RK::Seg), e])
            }
            0x8f => {
                let m = self.modrm()?;
                if m.reg != 0 {
                    return None; // XOP prefix / invalid
                }
                let s = self.osz64();
                ret("POP", vec![self.e(m, s)?])
            }
            0x90 => {
                if self.rex_b() != 0 {
                    ret("XCHG", vec![self.reg_op(8, v), self.reg_op(0, v)])
                } else if self.rep {
                    ret("PAUSE", vec![])
                } else {
                    ret("NOP", vec![])
                }
            }
            0x91..=0x97 => ret("XCHG", vec![self.reg_op((op & 7) | self.rex_b(), v), self.reg_op(0, v)]),
            0x98 => ret(Self::sfx(v, "CBW", "CBW", "CWDE", "CDQE"), vec![]),
            0x99 => ret(Self::sfx(v, "CWD", "CWD", "CDQ", "CQO"), vec![]),
            0x9a | 0xea if !m64 => {
                let off = self.u32()? as u32;
                let seg = self.u16()? as u16;
                ret(if op == 0x9a { "CALLF" } else { "JMPF" }, vec![Operand::Far { seg, off }])
            }
            0x9b => ret("FWAIT", vec![]),
            0x9c => ret(if m64 { "PUSHFQ" } else { "PUSHFD" }, vec![]),
            0x9d => ret(if m64 { "POPFQ" } else { "POPFD" }, vec![]),
            0x9e => ret("SAHF", vec![]),
            0x9f => ret("LAHF", vec![]),
            0xa0..=0xa3 => {
                let sz = if op & 1 == 0 { 1 } else { v };
                let a = match self.asz() {
                    8 => self.u64()? as i64,
                    4 => self.u32()? as i64,
                    _ => self.u16()? as i64,
                };
                let mem = Operand::Mem(Mem {
                    size: sz as u16,
                    seg: self.seg,
                    base: None,
                    index: None,
                    scale: 1,
                    disp: a,
                    addr_size: self.asz(),
                });
                let r = self.reg_op(0, sz);
                if op < 0xa2 {
                    ret("MOV", vec![r, mem])
                } else {
                    ret("MOV", vec![mem, r])
                }
            }
            0xa4 => ret("MOVSB", vec![]),
            0xa5 => ret(Self::sfx(v, "MOVSB", "MOVSW", "MOVSD", "MOVSQ"), vec![]),
            0xa6 => ret("CMPSB", vec![]),
            0xa7 => ret(Self::sfx(v, "CMPSB", "CMPSW", "CMPSD", "CMPSQ"), vec![]),
            0xa8 => ret("TEST", vec![self.reg_op(0, 1), self.iz(1)?]),
            0xa9 => ret("TEST", vec![self.reg_op(0, v), self.iz(v)?]),
            0xaa => ret("STOSB", vec![]),
            0xab => ret(Self::sfx(v, "STOSB", "STOSW", "STOSD", "STOSQ"), vec![]),
            0xac => ret("LODSB", vec![]),
            0xad => ret(Self::sfx(v, "LODSB", "LODSW", "LODSD", "LODSQ"), vec![]),
            0xae => ret("SCASB", vec![]),
            0xaf => ret(Self::sfx(v, "SCASB", "SCASW", "SCASD", "SCASQ"), vec![]),
            0xb0..=0xb7 => ret("MOV", vec![self.reg_op((op & 7) | self.rex_b(), 1), self.iz(1)?]),
            0xb8..=0xbf => {
                let r = self.reg_op((op & 7) | self.rex_b(), v);
                let imm = if v == 8 {
                    Operand::Imm { val: self.u64()? as i64, size: 8, sext: false }
                } else {
                    self.iz(v)?
                };
                ret("MOV", vec![r, imm])
            }
            0xc0 | 0xc1 | 0xd0..=0xd3 => {
                let sz = if op & 1 == 0 { 1 } else { v };
                let m = self.modrm()?;
                let e = self.e(m, sz)?;
                let cnt = match op {
                    0xc0 | 0xc1 => self.ib()?,
                    0xd0 | 0xd1 => Operand::Imm { val: 1, size: 1, sext: false },
                    _ => self.reg_op(1, 1),
                };
                ret(SHIFT[m.reg as usize], vec![e, cnt])
            }
            0xc2 | 0xca => {
                let n = self.u16()? as i64;
                ret(if op == 0xc2 { "RET" } else { "RETF" }, vec![Operand::Imm { val: n, size: 2, sext: false }])
            }
            0xc3 => ret("RET", vec![]),
            0xcb => ret("RETF", vec![]),
            0xc4 | 0xc5 => {
                let m = self.modrm()?;
                let e = self.mem_only(m, 6)?;
                ret(if op == 0xc4 { "LES" } else { "LDS" }, vec![self.g(m, v), e])
            }
            0xc6 | 0xc7 => {
                let sz = if op == 0xc6 { 1 } else { v };
                let m = self.modrm()?;
                if m.reg == 7 && m.md == 3 && m.rm == 0 {
                    if op == 0xc6 {
                        return ret("XABORT", vec![self.ib()?]);
                    }
                    return ret("XBEGIN", vec![self.rel32()?]);
                }
                if m.reg != 0 {
                    return None;
                }
                let e = self.e(m, sz)?;
                ret("MOV", vec![e, self.iz(sz)?])
            }
            0xc8 => {
                let a = self.u16()? as i64;
                let b = self.u8()? as i64;
                ret(
                    "ENTER",
                    vec![Operand::Imm { val: a, size: 2, sext: false }, Operand::Imm { val: b, size: 1, sext: false }],
                )
            }
            0xc9 => ret("LEAVE", vec![]),
            0xcc => ret("INT3", vec![]),
            0xcd => ret("INT", vec![self.ib()?]),
            0xce if !m64 => ret("INTO", vec![]),
            0xcf => ret(Self::sfx(v, "IRET", "IRET", "IRETD", "IRETQ"), vec![]),
            0xd4 if !m64 => ret("AAM", vec![self.ib()?]),
            0xd5 if !m64 => ret("AAD", vec![self.ib()?]),
            0xd6 if !m64 => ret("SALC", vec![]),
            0xd7 => ret("XLAT", vec![]),
            0xd8..=0xdf => self.x87(op),
            0xe0 => ret("LOOPNE", vec![self.rel8()?]),
            0xe1 => ret("LOOPE", vec![self.rel8()?]),
            0xe2 => ret("LOOP", vec![self.rel8()?]),
            0xe3 => ret(if self.asz() == 8 { "JRCXZ" } else { "JECXZ" }, vec![self.rel8()?]),
            0xe4 => ret("IN", vec![self.reg_op(0, 1), self.ib()?]),
            0xe5 => ret("IN", vec![self.reg_op(0, 4), self.ib()?]),
            0xe6 => ret("OUT", vec![self.ib()?, self.reg_op(0, 1)]),
            0xe7 => ret("OUT", vec![self.ib()?, self.reg_op(0, 4)]),
            0xe8 => ret("CALL", vec![self.rel32()?]),
            0xe9 => ret("JMP", vec![self.rel32()?]),
            0xeb => ret("JMP", vec![self.rel8()?]),
            0xec => ret("IN", vec![self.reg_op(0, 1), self.reg_op(2, 2)]),
            0xed => ret("IN", vec![self.reg_op(0, 4), self.reg_op(2, 2)]),
            0xee => ret("OUT", vec![self.reg_op(2, 2), self.reg_op(0, 1)]),
            0xef => ret("OUT", vec![self.reg_op(2, 2), self.reg_op(0, 4)]),
            0xf1 => ret("INT1", vec![]),
            0xf4 => ret("HLT", vec![]),
            0xf5 => ret("CMC", vec![]),
            0xf6 | 0xf7 => {
                let sz = if op == 0xf6 { 1 } else { v };
                let m = self.modrm()?;
                let e = self.e(m, sz)?;
                match m.reg {
                    0 | 1 => ret("TEST", vec![e, self.iz(sz)?]),
                    2 => ret("NOT", vec![e]),
                    3 => ret("NEG", vec![e]),
                    4 => ret("MUL", vec![e]),
                    5 => ret("IMUL", vec![e]),
                    6 => ret("DIV", vec![e]),
                    _ => ret("IDIV", vec![e]),
                }
            }
            0xf8 => ret("CLC", vec![]),
            0xf9 => ret("STC", vec![]),
            0xfa => ret("CLI", vec![]),
            0xfb => ret("STI", vec![]),
            0xfc => ret("CLD", vec![]),
            0xfd => ret("STD", vec![]),
            0xfe => {
                let m = self.modrm()?;
                let e = self.e(m, 1)?;
                match m.reg {
                    0 => ret("INC", vec![e]),
                    1 => ret("DEC", vec![e]),
                    _ => None,
                }
            }
            0xff => {
                let m = self.modrm()?;
                let near = if m64 { 8 } else { self.osz64() };
                match m.reg {
                    0 => ret("INC", vec![self.e(m, v)?]),
                    1 => ret("DEC", vec![self.e(m, v)?]),
                    2 => ret("CALL", vec![self.e(m, near)?]),
                    3 => ret("CALLF", vec![self.mem_only(m, v as u16 + 2)?]),
                    4 => ret("JMP", vec![self.e(m, near)?]),
                    5 => ret("JMPF", vec![self.mem_only(m, v as u16 + 2)?]),
                    6 => {
                        let s = self.osz64();
                        ret("PUSH", vec![self.e(m, s)?])
                    }
                    _ => None,
                }
            }
            0x0f => self.two(),
            _ => None,
        }
    }

    fn x87(&mut self, op: u8) -> R {
        let m = self.modrm()?;
        let r = m.reg as usize;
        let st = |n: u8| Operand::Reg(Reg { class: RegClass::St, num: n, size: 10 });
        if m.md != 3 {
            let (mn, sz): (&'static str, u16) = match op {
                0xd8 => (X87_ARITH[r], 4),
                0xd9 => match r {
                    0 => ("FLD", 4),
                    2 => ("FST", 4),
                    3 => ("FSTP", 4),
                    4 => ("FLDENV", 28),
                    5 => ("FLDCW", 2),
                    6 => ("FNSTENV", 28),
                    7 => ("FNSTCW", 2),
                    _ => return None,
                },
                0xda => (X87_IARITH[r], 4),
                0xdb => match r {
                    0 => ("FILD", 4),
                    1 => ("FISTTP", 4),
                    2 => ("FIST", 4),
                    3 => ("FISTP", 4),
                    5 => ("FLD", 10),
                    7 => ("FSTP", 10),
                    _ => return None,
                },
                0xdc => (X87_ARITH[r], 8),
                0xdd => match r {
                    0 => ("FLD", 8),
                    1 => ("FISTTP", 8),
                    2 => ("FST", 8),
                    3 => ("FSTP", 8),
                    4 => ("FRSTOR", 108),
                    6 => ("FNSAVE", 108),
                    7 => ("FNSTSW", 2),
                    _ => return None,
                },
                0xde => (X87_IARITH[r], 2),
                _ => match r {
                    0 => ("FILD", 2),
                    1 => ("FISTTP", 2),
                    2 => ("FIST", 2),
                    3 => ("FISTP", 2),
                    4 => ("FBLD", 10),
                    5 => ("FILD", 8),
                    6 => ("FBSTP", 10),
                    _ => ("FISTP", 8),
                },
            };
            let e = self.mem_only(m, sz)?;
            return ret(mn, vec![e]);
        }
        let i = m.rm;
        let full = 0xc0 | (m.reg << 3) | m.rm;
        match op {
            0xd8 => ret(X87_ARITH[r], vec![st(0), st(i)]),
            0xd9 => match r {
                0 => ret("FLD", vec![st(i)]),
                1 => ret("FXCH", vec![st(i)]),
                _ => {
                    let mn = match full {
                        0xd0 => "FNOP",
                        0xe0 => "FCHS",
                        0xe1 => "FABS",
                        0xe4 => "FTST",
                        0xe5 => "FXAM",
                        0xe8 => "FLD1",
                        0xe9 => "FLDL2T",
                        0xea => "FLDL2E",
                        0xeb => "FLDPI",
                        0xec => "FLDLG2",
                        0xed => "FLDLN2",
                        0xee => "FLDZ",
                        0xf0 => "F2XM1",
                        0xf1 => "FYL2X",
                        0xf2 => "FPTAN",
                        0xf3 => "FPATAN",
                        0xf4 => "FXTRACT",
                        0xf5 => "FPREM1",
                        0xf6 => "FDECSTP",
                        0xf7 => "FINCSTP",
                        0xf8 => "FPREM",
                        0xf9 => "FYL2XP1",
                        0xfa => "FSQRT",
                        0xfb => "FSINCOS",
                        0xfc => "FRNDINT",
                        0xfd => "FSCALE",
                        0xfe => "FSIN",
                        0xff => "FCOS",
                        _ => return None,
                    };
                    ret(mn, vec![])
                }
            },
            0xda => match r {
                0..=3 => ret(["FCMOVB", "FCMOVE", "FCMOVBE", "FCMOVU"][r], vec![st(0), st(i)]),
                _ if full == 0xe9 => ret("FUCOMPP", vec![]),
                _ => None,
            },
            0xdb => match r {
                0..=3 => ret(["FCMOVNB", "FCMOVNE", "FCMOVNBE", "FCMOVNU"][r], vec![st(0), st(i)]),
                4 if full == 0xe2 => ret("FNCLEX", vec![]),
                4 if full == 0xe3 => ret("FNINIT", vec![]),
                5 => ret("FUCOMI", vec![st(0), st(i)]),
                6 => ret("FCOMI", vec![st(0), st(i)]),
                _ => None,
            },
            0xdc => ret(["FADD", "FMUL", "FCOM", "FCOMP", "FSUBR", "FSUB", "FDIVR", "FDIV"][r], vec![st(i), st(0)]),
            0xdd => match r {
                0 => ret("FFREE", vec![st(i)]),
                2 => ret("FST", vec![st(i)]),
                3 => ret("FSTP", vec![st(i)]),
                4 => ret("FUCOM", vec![st(i)]),
                5 => ret("FUCOMP", vec![st(i)]),
                _ => None,
            },
            0xde => {
                if full == 0xd9 {
                    ret("FCOMPP", vec![])
                } else {
                    ret(
                        ["FADDP", "FMULP", "FCOMP", "FCOMPP", "FSUBRP", "FSUBP", "FDIVRP", "FDIVP"][r],
                        vec![st(i), st(0)],
                    )
                }
            }
            _ => match r {
                4 if full == 0xe0 => ret("FNSTSW", vec![self.reg_op(0, 2)]),
                5 => ret("FUCOMIP", vec![st(0), st(i)]),
                6 => ret("FCOMIP", vec![st(0), st(i)]),
                _ => None,
            },
        }
    }

    /// Operand pair for SSE/MMX integer ops: XMM with 66 prefix, else MMX.
    fn vw_or_pq(&mut self, m: ModRM) -> Option<Vec<Operand>> {
        if self.opsz {
            let w = self.rm(m, RK::Xmm, 16, 16)?;
            Some(vec![self.regk(m, RK::Xmm), w])
        } else {
            let q = self.rm(m, RK::Mmx, 8, 8)?;
            Some(vec![self.regk(m, RK::Mmx), q])
        }
    }
    fn vw(&mut self, m: ModRM, msize: u16) -> Option<Vec<Operand>> {
        let w = self.rm(m, RK::Xmm, 16, msize)?;
        Some(vec![self.regk(m, RK::Xmm), w])
    }
    fn wv(&mut self, m: ModRM, msize: u16) -> Option<Vec<Operand>> {
        let w = self.rm(m, RK::Xmm, 16, msize)?;
        Some(vec![w, self.regk(m, RK::Xmm)])
    }
    fn xmm_or_mmx_rm(&mut self, m: ModRM) -> Option<Operand> {
        if self.opsz {
            self.rm(m, RK::Xmm, 16, 16)
        } else {
            self.rm(m, RK::Mmx, 8, 8)
        }
    }

    fn two(&mut self) -> R {
        let op = self.u8()?;
        let v = self.osz();
        let p = self.pfx();
        let pick = |a: &'static str, b: &'static str, c: &'static str, d: &'static str| match p {
            Pfx::None => (a, 16u16),
            Pfx::P66 => (b, 16),
            Pfx::F3 => (c, 4),
            Pfx::F2 => (d, 8),
        };
        match op {
            0x00 => {
                let m = self.modrm()?;
                let mn = ["SLDT", "STR", "LLDT", "LTR", "VERR", "VERW", "JMPE", "UD"][m.reg as usize];
                ret(mn, vec![self.e(m, 2)?])
            }
            0x01 => {
                let m = self.modrm()?;
                if m.md == 3 {
                    let full = 0xc0 | (m.reg << 3) | m.rm;
                    let mn = match full {
                        0xc1 => "VMCALL",
                        0xc2 => "VMLAUNCH",
                        0xc3 => "VMRESUME",
                        0xc4 => "VMXOFF",
                        0xc8 => "MONITOR",
                        0xc9 => "MWAIT",
                        0xca => "CLAC",
                        0xcb => "STAC",
                        0xd0 => "XGETBV",
                        0xd1 => "XSETBV",
                        0xd5 => "XEND",
                        0xd6 => "XTEST",
                        0xf8 => "SWAPGS",
                        0xf9 => "RDTSCP",
                        _ => {
                            if m.reg == 4 {
                                return ret("SMSW", vec![self.e(m, v)?]);
                            }
                            if m.reg == 6 {
                                return ret("LMSW", vec![self.e(m, 2)?]);
                            }
                            "SYSOP"
                        }
                    };
                    ret(mn, vec![])
                } else {
                    let (mn, sz) = match m.reg {
                        0 => ("SGDT", 10),
                        1 => ("SIDT", 10),
                        2 => ("LGDT", 10),
                        3 => ("LIDT", 10),
                        4 => ("SMSW", 2),
                        6 => ("LMSW", 2),
                        7 => ("INVLPG", 1),
                        _ => return None,
                    };
                    ret(mn, vec![self.mem_only(m, sz)?])
                }
            }
            0x02 | 0x03 => {
                let m = self.modrm()?;
                let e = self.e(m, 2)?;
                ret(if op == 2 { "LAR" } else { "LSL" }, vec![self.g(m, v), e])
            }
            0x05 => ret("SYSCALL", vec![]),
            0x06 => ret("CLTS", vec![]),
            0x07 => ret("SYSRET", vec![]),
            0x08 => ret("INVD", vec![]),
            0x09 => ret("WBINVD", vec![]),
            0x0b => ret("UD2", vec![]),
            0x0d => {
                let m = self.modrm()?;
                ret("PREFETCHW", vec![self.e(m, 1)?])
            }
            0x0e => ret("FEMMS", vec![]),
            0x10 | 0x11 => {
                let (mn, sz) = pick("MOVUPS", "MOVUPD", "MOVSS", "MOVSD");
                let m = self.modrm()?;
                ret(mn, if op == 0x10 { self.vw(m, sz)? } else { self.wv(m, sz)? })
            }
            0x12 | 0x13 | 0x16 | 0x17 => {
                let m = self.modrm()?;
                let hi = op >= 0x16;
                let load = op & 1 == 0;
                let mn = if load && p == Pfx::F2 && !hi {
                    "MOVDDUP"
                } else if load && p == Pfx::F3 {
                    if hi {
                        "MOVSHDUP"
                    } else {
                        "MOVSLDUP"
                    }
                } else if p == Pfx::P66 {
                    if hi {
                        "MOVHPD"
                    } else {
                        "MOVLPD"
                    }
                } else if load && m.md == 3 {
                    if hi {
                        "MOVLHPS"
                    } else {
                        "MOVHLPS"
                    }
                } else if hi {
                    "MOVHPS"
                } else {
                    "MOVLPS"
                };
                let sz = if p == Pfx::F3 { 16 } else { 8 };
                ret(mn, if load { self.vw(m, sz)? } else { self.wv(m, sz)? })
            }
            0x14 | 0x15 => {
                let m = self.modrm()?;
                let mn = match (op, self.opsz) {
                    (0x14, false) => "UNPCKLPS",
                    (0x14, true) => "UNPCKLPD",
                    (_, false) => "UNPCKHPS",
                    _ => "UNPCKHPD",
                };
                ret(mn, self.vw(m, 16)?)
            }
            0x18 => {
                let m = self.modrm()?;
                let mn = match m.reg {
                    0 => "PREFETCHNTA",
                    1 => "PREFETCHT0",
                    2 => "PREFETCHT1",
                    3 => "PREFETCHT2",
                    _ => "NOP",
                };
                ret(mn, vec![self.e(m, 1)?])
            }
            0x19..=0x1f => {
                let m = self.modrm()?;
                if op == 0x1e && self.rep && m.md == 3 && m.reg == 7 && (m.rm == 2 || m.rm == 3) {
                    return ret(if m.rm == 2 { "ENDBR64" } else { "ENDBR32" }, vec![]);
                }
                ret("NOP", vec![self.e(m, v)?])
            }
            0x20..=0x23 => {
                let m = self.modrm()?;
                let kind = if op & 1 == 0 { RK::Cr } else { RK::Dr };
                let sz = if self.mode64 { 8 } else { 4 };
                let gp = Operand::Reg(self.gpr(m.rm | self.rex_b(), sz));
                let cr = Operand::Reg(self.mk(kind, m.reg | self.rex_r(), sz));
                ret("MOV", if op < 0x22 { vec![gp, cr] } else { vec![cr, gp] })
            }
            0x28 | 0x29 => {
                let m = self.modrm()?;
                let mn = if self.opsz { "MOVAPD" } else { "MOVAPS" };
                ret(mn, if op == 0x28 { self.vw(m, 16)? } else { self.wv(m, 16)? })
            }
            0x2a => {
                let m = self.modrm()?;
                match p {
                    Pfx::F3 | Pfx::F2 => {
                        let ys = self.ysz();
                        let e = self.e(m, ys)?;
                        ret(if p == Pfx::F3 { "CVTSI2SS" } else { "CVTSI2SD" }, vec![self.regk(m, RK::Xmm), e])
                    }
                    _ => {
                        let q = self.rm(m, RK::Mmx, 8, 8)?;
                        ret(if self.opsz { "CVTPI2PD" } else { "CVTPI2PS" }, vec![self.regk(m, RK::Xmm), q])
                    }
                }
            }
            0x2b => {
                let m = self.modrm()?;
                ret(if self.opsz { "MOVNTPD" } else { "MOVNTPS" }, self.wv(m, 16)?)
            }
            0x2c | 0x2d => {
                let m = self.modrm()?;
                let t = op == 0x2c;
                match p {
                    Pfx::F3 | Pfx::F2 => {
                        let sz = if p == Pfx::F3 { 4 } else { 8 };
                        let w = self.rm(m, RK::Xmm, 16, sz)?;
                        let mn = match (p, t) {
                            (Pfx::F3, true) => "CVTTSS2SI",
                            (Pfx::F3, false) => "CVTSS2SI",
                            (_, true) => "CVTTSD2SI",
                            _ => "CVTSD2SI",
                        };
                        let ys = self.ysz();
                        ret(mn, vec![self.g(m, ys), w])
                    }
                    _ => {
                        let w = self.rm(m, RK::Xmm, 16, 16)?;
                        let mn = match (self.opsz, t) {
                            (true, true) => "CVTTPD2PI",
                            (true, false) => "CVTPD2PI",
                            (false, true) => "CVTTPS2PI",
                            _ => "CVTPS2PI",
                        };
                        ret(mn, vec![self.regk(m, RK::Mmx), w])
                    }
                }
            }
            0x2e | 0x2f => {
                let m = self.modrm()?;
                let mn = match (op, self.opsz) {
                    (0x2e, false) => "UCOMISS",
                    (0x2e, true) => "UCOMISD",
                    (_, false) => "COMISS",
                    _ => "COMISD",
                };
                ret(mn, self.vw(m, if self.opsz { 8 } else { 4 })?)
            }
            0x30 => ret("WRMSR", vec![]),
            0x31 => ret("RDTSC", vec![]),
            0x32 => ret("RDMSR", vec![]),
            0x33 => ret("RDPMC", vec![]),
            0x34 => ret("SYSENTER", vec![]),
            0x35 => ret("SYSEXIT", vec![]),
            0x37 => ret("GETSEC", vec![]),
            0x38 => {
                let op3 = self.u8()?;
                let m = self.modrm()?;
                if op3 == 0xf0 || op3 == 0xf1 {
                    if p == Pfx::F2 {
                        let sz = if op3 == 0xf0 { 1 } else { v };
                        let e = self.e(m, sz)?;
                        let ys = self.ysz();
                        return ret("CRC32", vec![self.g(m, ys), e]);
                    }
                    let e = self.mem_only(m, v as u16)?;
                    let g = self.g(m, v);
                    return ret("MOVBE", if op3 == 0xf0 { vec![g, e] } else { vec![e, g] });
                }
                let mn = match op3 {
                    0x00 => "PSHUFB",
                    0x01 => "PHADDW",
                    0x02 => "PHADDD",
                    0x04 => "PMADDUBSW",
                    0x0b => "PMULHRSW",
                    0x10 => "PBLENDVB",
                    0x17 => "PTEST",
                    0x1c => "PABSB",
                    0x1d => "PABSW",
                    0x1e => "PABSD",
                    0x20 => "PMOVSXBW",
                    0x29 => "PCMPEQQ",
                    0x2b => "PACKUSDW",
                    0x30 => "PMOVZXBW",
                    0x37 => "PCMPGTQ",
                    0x38 => "PMINSB",
                    0x39 => "PMINSD",
                    0x3a => "PMINUW",
                    0x3b => "PMINUD",
                    0x3c => "PMAXSB",
                    0x3d => "PMAXSD",
                    0x3e => "PMAXUW",
                    0x3f => "PMAXUD",
                    0x40 => "PMULLD",
                    0xdb => "AESIMC",
                    0xdc => "AESENC",
                    0xdd => "AESENCLAST",
                    0xde => "AESDEC",
                    0xdf => "AESDECLAST",
                    _ => "SSE_0F38",
                };
                ret(mn, self.vw_or_pq(m)?)
            }
            0x3a => {
                let op3 = self.u8()?;
                let m = self.modrm()?;
                let mn = match op3 {
                    0x08 => "ROUNDPS",
                    0x09 => "ROUNDPD",
                    0x0a => "ROUNDSS",
                    0x0b => "ROUNDSD",
                    0x0c => "BLENDPS",
                    0x0d => "BLENDPD",
                    0x0e => "PBLENDW",
                    0x0f => "PALIGNR",
                    0x14 => "PEXTRB",
                    0x16 => "PEXTRD",
                    0x17 => "EXTRACTPS",
                    0x20 => "PINSRB",
                    0x21 => "INSERTPS",
                    0x22 => "PINSRD",
                    0x44 => "PCLMULQDQ",
                    0x60 => "PCMPESTRM",
                    0x61 => "PCMPESTRI",
                    0x62 => "PCMPISTRM",
                    0x63 => "PCMPISTRI",
                    0xdf => "AESKEYGENASSIST",
                    _ => "SSE_0F3A",
                };
                let mut ops = if matches!(op3, 0x14 | 0x16 | 0x17) {
                    let ys = if op3 == 0x14 { 1 } else { self.ysz() };
                    let e = self.e(m, ys)?;
                    vec![e, self.regk(m, RK::Xmm)]
                } else if matches!(op3, 0x20 | 0x22) {
                    let ys = if op3 == 0x20 { 1 } else { self.ysz() };
                    let e = self.e(m, ys)?;
                    vec![self.regk(m, RK::Xmm), e]
                } else {
                    self.vw_or_pq(m)?
                };
                ops.push(self.ib()?);
                ret(mn, ops)
            }
            0x40..=0x4f => {
                let m = self.modrm()?;
                let e = self.e(m, v)?;
                Some((CMOVCC[(op & 15) as usize], vec![self.g(m, v), e], Some(op & 15)))
            }
            0x50 => {
                let m = self.modrm()?;
                let u = self.rm(m, RK::Xmm, 16, 16)?;
                ret(if self.opsz { "MOVMSKPD" } else { "MOVMSKPS" }, vec![self.g(m, 4), u])
            }
            0x51..=0x5f => {
                let m = self.modrm()?;
                let (mn, sz) = match op {
                    0x51 => pick("SQRTPS", "SQRTPD", "SQRTSS", "SQRTSD"),
                    0x52 => pick("RSQRTPS", "RSQRTPS", "RSQRTSS", "RSQRTSS"),
                    0x53 => pick("RCPPS", "RCPPS", "RCPSS", "RCPSS"),
                    0x54 => pick("ANDPS", "ANDPD", "ANDPS", "ANDPD"),
                    0x55 => pick("ANDNPS", "ANDNPD", "ANDNPS", "ANDNPD"),
                    0x56 => pick("ORPS", "ORPD", "ORPS", "ORPD"),
                    0x57 => pick("XORPS", "XORPD", "XORPS", "XORPD"),
                    0x58 => pick("ADDPS", "ADDPD", "ADDSS", "ADDSD"),
                    0x59 => pick("MULPS", "MULPD", "MULSS", "MULSD"),
                    0x5a => pick("CVTPS2PD", "CVTPD2PS", "CVTSS2SD", "CVTSD2SS"),
                    0x5b => pick("CVTDQ2PS", "CVTPS2DQ", "CVTTPS2DQ", "CVTDQ2PS"),
                    0x5c => pick("SUBPS", "SUBPD", "SUBSS", "SUBSD"),
                    0x5d => pick("MINPS", "MINPD", "MINSS", "MINSD"),
                    0x5e => pick("DIVPS", "DIVPD", "DIVSS", "DIVSD"),
                    _ => pick("MAXPS", "MAXPD", "MAXSS", "MAXSD"),
                };
                let sz = if (0x54..=0x57).contains(&op) { 16 } else { sz };
                ret(mn, self.vw(m, sz)?)
            }
            0x60..=0x6d => {
                let m = self.modrm()?;
                ret(SSE_60[(op - 0x60) as usize], self.vw_or_pq(m)?)
            }
            0x6e => {
                let m = self.modrm()?;
                let ys = self.ysz();
                let e = self.e(m, ys)?;
                let dst = if self.opsz { self.regk(m, RK::Xmm) } else { self.regk(m, RK::Mmx) };
                ret(if ys == 8 { "MOVQ" } else { "MOVD" }, vec![dst, e])
            }
            0x6f | 0x7f => {
                let m = self.modrm()?;
                let load = op == 0x6f;
                match p {
                    Pfx::P66 => ret("MOVDQA", if load { self.vw(m, 16)? } else { self.wv(m, 16)? }),
                    Pfx::F3 => ret("MOVDQU", if load { self.vw(m, 16)? } else { self.wv(m, 16)? }),
                    _ => {
                        let q = self.rm(m, RK::Mmx, 8, 8)?;
                        let r = self.regk(m, RK::Mmx);
                        ret("MOVQ", if load { vec![r, q] } else { vec![q, r] })
                    }
                }
            }
            0x70 => {
                let m = self.modrm()?;
                let mn = match p {
                    Pfx::P66 => "PSHUFD",
                    Pfx::F3 => "PSHUFHW",
                    Pfx::F2 => "PSHUFLW",
                    Pfx::None => "PSHUFW",
                };
                let mut ops = if p == Pfx::None { self.vw_or_pq(m)? } else { self.vw(m, 16)? };
                ops.push(self.ib()?);
                ret(mn, ops)
            }
            0x71..=0x73 => {
                let m = self.modrm()?;
                if m.md != 3 {
                    return None;
                }
                let mn = match (op, m.reg) {
                    (0x71, 2) => "PSRLW",
                    (0x71, 4) => "PSRAW",
                    (0x71, 6) => "PSLLW",
                    (0x72, 2) => "PSRLD",
                    (0x72, 4) => "PSRAD",
                    (0x72, 6) => "PSLLD",
                    (0x73, 2) => "PSRLQ",
                    (0x73, 3) => "PSRLDQ",
                    (0x73, 6) => "PSLLQ",
                    (0x73, 7) => "PSLLDQ",
                    _ => return None,
                };
                let r = self.xmm_or_mmx_rm(m)?;
                ret(mn, vec![r, self.ib()?])
            }
            0x74..=0x76 => {
                let m = self.modrm()?;
                ret(["PCMPEQB", "PCMPEQW", "PCMPEQD"][(op - 0x74) as usize], self.vw_or_pq(m)?)
            }
            0x77 => ret("EMMS", vec![]),
            0x78 | 0x79 => {
                let m = self.modrm()?;
                let s = if self.mode64 { 8 } else { 4 };
                let e = self.e(m, s)?;
                let g = self.g(m, s);
                if op == 0x78 {
                    ret("VMREAD", vec![e, g])
                } else {
                    ret("VMWRITE", vec![g, e])
                }
            }
            0x7c | 0x7d => {
                let m = self.modrm()?;
                let mn = match (op, self.opsz) {
                    (0x7c, true) => "HADDPD",
                    (0x7c, false) => "HADDPS",
                    (_, true) => "HSUBPD",
                    _ => "HSUBPS",
                };
                ret(mn, self.vw(m, 16)?)
            }
            0x7e => {
                let m = self.modrm()?;
                if p == Pfx::F3 {
                    return ret("MOVQ", self.vw(m, 8)?);
                }
                let ys = self.ysz();
                let e = self.e(m, ys)?;
                let src = if self.opsz { self.regk(m, RK::Xmm) } else { self.regk(m, RK::Mmx) };
                ret(if ys == 8 { "MOVQ" } else { "MOVD" }, vec![e, src])
            }
            0x80..=0x8f => Some((JCC[(op & 15) as usize], vec![self.rel32()?], Some(op & 15))),
            0x90..=0x9f => {
                let m = self.modrm()?;
                Some((SETCC[(op & 15) as usize], vec![self.e(m, 1)?], Some(op & 15)))
            }
            0xa0 => ret("PUSH", vec![self.seg_reg(4)]),
            0xa1 => ret("POP", vec![self.seg_reg(4)]),
            0xa2 => ret("CPUID", vec![]),
            0xa8 => ret("PUSH", vec![self.seg_reg(5)]),
            0xa9 => ret("POP", vec![self.seg_reg(5)]),
            0xaa => ret("RSM", vec![]),
            0xa3 | 0xab | 0xb3 | 0xbb => {
                let m = self.modrm()?;
                let e = self.e(m, v)?;
                let mn = match op {
                    0xa3 => "BT",
                    0xab => "BTS",
                    0xb3 => "BTR",
                    _ => "BTC",
                };
                ret(mn, vec![e, self.g(m, v)])
            }
            0xa4 | 0xa5 | 0xac | 0xad => {
                let m = self.modrm()?;
                let e = self.e(m, v)?;
                let g = self.g(m, v);
                let c = if op & 1 == 0 { self.ib()? } else { self.reg_op(1, 1) };
                ret(if op < 0xa8 { "SHLD" } else { "SHRD" }, vec![e, g, c])
            }
            0xae => {
                let m = self.modrm()?;
                if m.md == 3 {
                    if p == Pfx::F3 {
                        let mn = ["RDFSBASE", "RDGSBASE", "WRFSBASE", "WRGSBASE"].get(m.reg as usize).copied()?;
                        let ys = self.ysz();
                        return ret(mn, vec![self.e(m, ys)?]);
                    }
                    let mn = match m.reg {
                        5 => "LFENCE",
                        6 => "MFENCE",
                        7 => "SFENCE",
                        _ => return None,
                    };
                    ret(mn, vec![])
                } else {
                    let (mn, sz) = match m.reg {
                        0 => ("FXSAVE", 512),
                        1 => ("FXRSTOR", 512),
                        2 => ("LDMXCSR", 4),
                        3 => ("STMXCSR", 4),
                        4 => ("XSAVE", 512),
                        5 => ("XRSTOR", 512),
                        6 => ("XSAVEOPT", 512),
                        _ => ("CLFLUSH", 1),
                    };
                    ret(mn, vec![self.mem_only(m, sz)?])
                }
            }
            0xaf => {
                let m = self.modrm()?;
                let e = self.e(m, v)?;
                ret("IMUL", vec![self.g(m, v), e])
            }
            0xb0 | 0xb1 | 0xc0 | 0xc1 => {
                let sz = if op & 1 == 0 { 1 } else { v };
                let m = self.modrm()?;
                let e = self.e(m, sz)?;
                ret(if op < 0xc0 { "CMPXCHG" } else { "XADD" }, vec![e, self.g(m, sz)])
            }
            0xb2 | 0xb4 | 0xb5 => {
                let m = self.modrm()?;
                let e = self.mem_only(m, v as u16 + 2)?;
                let mn = match op {
                    0xb2 => "LSS",
                    0xb4 => "LFS",
                    _ => "LGS",
                };
                ret(mn, vec![self.g(m, v), e])
            }
            0xb6 | 0xb7 | 0xbe | 0xbf => {
                let m = self.modrm()?;
                let sz = if op & 1 == 0 { 1 } else { 2 };
                let e = self.e(m, sz)?;
                ret(if op < 0xb8 { "MOVZX" } else { "MOVSX" }, vec![self.g(m, v), e])
            }
            0xb8 => {
                if p != Pfx::F3 {
                    return None;
                }
                let m = self.modrm()?;
                let e = self.e(m, v)?;
                ret("POPCNT", vec![self.g(m, v), e])
            }
            0xb9 => {
                let m = self.modrm()?;
                let e = self.e(m, v)?;
                ret("UD1", vec![self.g(m, v), e])
            }
            0xba => {
                let m = self.modrm()?;
                let mn = match m.reg {
                    4 => "BT",
                    5 => "BTS",
                    6 => "BTR",
                    7 => "BTC",
                    _ => return None,
                };
                let e = self.e(m, v)?;
                ret(mn, vec![e, self.ib()?])
            }
            0xbc | 0xbd => {
                let m = self.modrm()?;
                let e = self.e(m, v)?;
                let mn = match (op, p == Pfx::F3) {
                    (0xbc, false) => "BSF",
                    (0xbc, true) => "TZCNT",
                    (_, false) => "BSR",
                    _ => "LZCNT",
                };
                ret(mn, vec![self.g(m, v), e])
            }
            0xc2 => {
                let m = self.modrm()?;
                let (mn, sz) = pick("CMPPS", "CMPPD", "CMPSS", "CMPSD");
                let mut ops = self.vw(m, sz)?;
                ops.push(self.ib()?);
                ret(mn, ops)
            }
            0xc3 => {
                let m = self.modrm()?;
                let ys = self.ysz();
                let e = self.mem_only(m, ys as u16)?;
                ret("MOVNTI", vec![e, self.g(m, ys)])
            }
            0xc4 => {
                let m = self.modrm()?;
                let e = self.rm(m, RK::Gpr, 4, 2)?;
                let r = if self.opsz { self.regk(m, RK::Xmm) } else { self.regk(m, RK::Mmx) };
                ret("PINSRW", vec![r, e, self.ib()?])
            }
            0xc5 => {
                let m = self.modrm()?;
                let r = self.xmm_or_mmx_rm(m)?;
                ret("PEXTRW", vec![self.g(m, 4), r, self.ib()?])
            }
            0xc6 => {
                let m = self.modrm()?;
                let mut ops = self.vw(m, 16)?;
                ops.push(self.ib()?);
                ret(if self.opsz { "SHUFPD" } else { "SHUFPS" }, ops)
            }
            0xc7 => {
                let m = self.modrm()?;
                if m.md == 3 {
                    let mn = match m.reg {
                        6 => "RDRAND",
                        7 => {
                            if p == Pfx::F3 {
                                "RDPID"
                            } else {
                                "RDSEED"
                            }
                        }
                        _ => return None,
                    };
                    ret(mn, vec![self.e(m, v)?])
                } else {
                    match m.reg {
                        1 => {
                            if self.rex_w() {
                                ret("CMPXCHG16B", vec![self.mem_only(m, 16)?])
                            } else {
                                ret("CMPXCHG8B", vec![self.mem_only(m, 8)?])
                            }
                        }
                        3 => ret("XRSTORS", vec![self.mem_only(m, 512)?]),
                        4 => ret("XSAVEC", vec![self.mem_only(m, 512)?]),
                        5 => ret("XSAVES", vec![self.mem_only(m, 512)?]),
                        6 => ret("VMPTRLD", vec![self.mem_only(m, 8)?]),
                        7 => ret("VMPTRST", vec![self.mem_only(m, 8)?]),
                        _ => None,
                    }
                }
            }
            0xc8..=0xcf => {
                let sz = if self.rex_w() { 8 } else { 4 };
                ret("BSWAP", vec![self.reg_op((op & 7) | self.rex_b(), sz)])
            }
            0xd0..=0xff => {
                let m = self.modrm()?;
                match op {
                    0xd6 if self.opsz => return ret("MOVQ", self.wv(m, 8)?),
                    0xd7 => {
                        let r = self.xmm_or_mmx_rm(m)?;
                        return ret("PMOVMSKB", vec![self.g(m, 4), r]);
                    }
                    0xe6 => {
                        let mn = match p {
                            Pfx::P66 => "CVTTPD2DQ",
                            Pfx::F3 => "CVTDQ2PD",
                            Pfx::F2 => "CVTPD2DQ",
                            Pfx::None => return None,
                        };
                        return ret(mn, self.vw(m, 16)?);
                    }
                    0xe7 => {
                        let e = self.mem_only(m, if self.opsz { 16 } else { 8 })?;
                        let r = if self.opsz { self.regk(m, RK::Xmm) } else { self.regk(m, RK::Mmx) };
                        return ret(if self.opsz { "MOVNTDQ" } else { "MOVNTQ" }, vec![e, r]);
                    }
                    0xf0 if p == Pfx::F2 => return ret("LDDQU", self.vw(m, 16)?),
                    _ => {}
                }
                ret(SSE_D0[(op - 0xd0) as usize], self.vw_or_pq(m)?)
            }
            _ => None,
        }
    }

    fn vex(&mut self, first: u8) -> R {
        let b1 = self.u8()?;
        let (map, w, vvvv, l, pp);
        if first == 0xc5 {
            self.rex = ((!b1 >> 7) & 1) << 2;
            map = 1;
            w = false;
            vvvv = (!b1 >> 3) & 15;
            l = (b1 >> 2) & 1 == 1;
            pp = b1 & 3;
        } else {
            let b2 = self.u8()?;
            let r = (!b1 >> 7) & 1;
            let x = (!b1 >> 6) & 1;
            let b = (!b1 >> 5) & 1;
            map = b1 & 0x1f;
            w = b2 >> 7 == 1;
            vvvv = (!b2 >> 3) & 15;
            l = (b2 >> 2) & 1 == 1;
            pp = b2 & 3;
            self.rex = (r << 2) | (x << 1) | b | if w { 8 } else { 0 };
        }
        if !(1..=3).contains(&map) {
            return None;
        }
        if !self.mode64 {
            self.rex &= 8;
        }
        self.rex_present = true;
        self.vex = true;
        self.vex_v = if self.mode64 { vvvv } else { vvvv & 7 };
        self.opsz = pp == 1;
        self.rep = pp == 2;
        self.repne = pp == 3;
        let op = self.u8()?;
        if map == 1 && op == 0x77 {
            self.vex = false;
            return ret(if l { "VZEROALL" } else { "VZEROUPPER" }, vec![]);
        }
        let m = self.modrm()?;
        let kind = if l { RK::Ymm } else { RK::Xmm };
        let vsz: u16 = if l { 32 } else { 16 };
        let p = self.pfx();
        let scalar = matches!(p, Pfx::F3 | Pfx::F2);
        let mn: &'static str = match map {
            1 => match op {
                0x10 | 0x11 => ["MOVUPS", "MOVUPD", "MOVSS", "MOVSD"][pp as usize],
                0x28 | 0x29 => {
                    if self.opsz {
                        "MOVAPD"
                    } else {
                        "MOVAPS"
                    }
                }
                0x2e => {
                    if self.opsz {
                        "UCOMISD"
                    } else {
                        "UCOMISS"
                    }
                }
                0x2f => {
                    if self.opsz {
                        "COMISD"
                    } else {
                        "COMISS"
                    }
                }
                0x54 => {
                    if self.opsz {
                        "ANDPD"
                    } else {
                        "ANDPS"
                    }
                }
                0x57 => {
                    if self.opsz {
                        "XORPD"
                    } else {
                        "XORPS"
                    }
                }
                0x58 => ["ADDPS", "ADDPD", "ADDSS", "ADDSD"][pp as usize],
                0x59 => ["MULPS", "MULPD", "MULSS", "MULSD"][pp as usize],
                0x5c => ["SUBPS", "SUBPD", "SUBSS", "SUBSD"][pp as usize],
                0x5e => ["DIVPS", "DIVPD", "DIVSS", "DIVSD"][pp as usize],
                0x6e => {
                    if w {
                        "MOVQ"
                    } else {
                        "MOVD"
                    }
                }
                0x7e => {
                    if p == Pfx::F3 || w {
                        "MOVQ"
                    } else {
                        "MOVD"
                    }
                }
                0x6f | 0x7f => match p {
                    Pfx::P66 => "MOVDQA",
                    Pfx::F3 => "MOVDQU",
                    _ => "MOVQ",
                },
                0x70 => "PSHUFD",
                0x74 => "PCMPEQB",
                0x75 => "PCMPEQW",
                0x76 => "PCMPEQD",
                0xd6 => "MOVQ",
                0xd7 => "PMOVMSKB",
                0xda => "PMINUB",
                0xdb => "PAND",
                0xde => "PMAXUB",
                0xdf => "PANDN",
                0xe7 => "MOVNTDQ",
                0xeb => "POR",
                0xef => "PXOR",
                0xf8 => "PSUBB",
                0xfa => "PSUBD",
                0xfc => "PADDB",
                0xfe => "PADDD",
                _ => "VEX_0F",
            },
            2 => match op {
                0x00 => "PSHUFB",
                0x17 => "PTEST",
                0x18 => "BROADCASTSS",
                0x58 => "PBROADCASTD",
                0x78 => "PBROADCASTB",
                0x79 => "PBROADCASTW",
                0xf2 => {
                    self.vex = false;
                    "ANDN"
                }
                0xf7 => {
                    self.vex = false;
                    match p {
                        Pfx::None => "BEXTR",
                        Pfx::P66 => "SHLX",
                        Pfx::F3 => "SARX",
                        Pfx::F2 => "SHRX",
                    }
                }
                _ => "VEX_0F38",
            },
            _ => "VEX_0F3A",
        };
        if !self.vex {
            // BMI-style GPR instructions.
            let sz = if w { 8 } else { 4 };
            let e = self.e(m, sz)?;
            let g = self.g(m, sz);
            let vreg = Operand::Reg(self.gpr(self.vex_v, sz));
            return ret(mn, if op == 0xf2 { vec![g, vreg, e] } else { vec![g, e, vreg] });
        }
        let msize = if map == 1 && scalar && matches!(op, 0x10 | 0x11 | 0x58 | 0x59 | 0x5c | 0x5e) {
            if p == Pfx::F3 {
                4
            } else {
                8
            }
        } else if map == 1 && matches!(op, 0x2e | 0x2f) {
            if self.opsz {
                8
            } else {
                4
            }
        } else {
            vsz
        };
        let mut ops = Vec::new();
        let reg = Operand::Reg(self.mk(kind, m.reg | self.rex_r(), 0));
        let vv = Operand::Reg(self.mk(kind, self.vex_v, 0));
        match (map, op) {
            (1, 0x6e) => {
                let s = if w { 8 } else { 4 };
                let e = self.e(m, s)?;
                ops.push(Operand::Reg(self.mk(RK::Xmm, m.reg | self.rex_r(), 0)));
                ops.push(e);
            }
            (1, 0x7e) if p != Pfx::F3 => {
                let s = if w { 8 } else { 4 };
                let e = self.e(m, s)?;
                ops.push(e);
                ops.push(Operand::Reg(self.mk(RK::Xmm, m.reg | self.rex_r(), 0)));
            }
            (1, 0xd7) => {
                let r = self.rm(m, kind, 0, vsz)?;
                ops.push(self.g(m, 4));
                ops.push(r);
            }
            (1, 0x11) | (1, 0x29) | (1, 0x7f) | (1, 0xe7) | (1, 0xd6) => {
                let r = self.rm(m, kind, 0, msize)?;
                ops.push(r);
                if op == 0x11 && scalar && m.md == 3 {
                    ops.push(vv);
                }
                ops.push(reg);
            }
            (1, 0x10) | (1, 0x28) | (1, 0x6f) | (1, 0x2e) | (1, 0x2f) | (1, 0x7e) | (1, 0x70) | (2, 0x17)
            | (2, 0x18) | (2, 0x58) | (2, 0x78) | (2, 0x79) => {
                let r = self.rm(m, kind, 0, msize)?;
                ops.push(reg);
                if op == 0x10 && scalar && m.md == 3 {
                    ops.push(vv);
                }
                ops.push(r);
            }
            _ => {
                let r = self.rm(m, kind, 0, msize)?;
                ops.push(reg);
                ops.push(vv);
                ops.push(r);
            }
        }
        if map == 3 || (map == 1 && matches!(op, 0x70..=0x73 | 0xc2 | 0xc4 | 0xc5 | 0xc6)) {
            ops.push(self.ib()?);
        }
        ret(mn, ops)
    }
}

fn string_like(mn: &str) -> bool {
    mn.len() == 5
        && matches!(&mn[..4], "MOVS" | "STOS" | "LODS" | "CMPS" | "SCAS" | "OUTS")
        || mn == "INSB"
        || mn == "INSD"
}

/// Decode one instruction at `addr` from `bytes`. Returns `None` for invalid/truncated encodings.
pub fn decode(bytes: &[u8], addr: u64, mode64: bool) -> Option<Insn> {
    let mut d = D {
        b: &bytes[..bytes.len().min(15)],
        pos: 0,
        addr,
        mode64,
        rex: 0,
        rex_present: false,
        opsz: false,
        adsz: false,
        rep: false,
        repne: false,
        lock: false,
        seg: None,
        vex: false,
        vex_v: 0,
    };
    d.decode()
}
