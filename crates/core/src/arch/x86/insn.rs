//! Decoded x86 instruction and Ghidra-style Intel syntax formatting.

use super::regs::{Reg, RegClass};
use crate::util::mask;

#[derive(Clone, Debug, PartialEq)]
pub struct Mem {
    /// Access size in bytes (0 for LEA / address-only operands).
    pub size: u16,
    pub seg: Option<Reg>,
    pub base: Option<Reg>,
    pub index: Option<Reg>,
    pub scale: u8,
    pub disp: i64,
    pub addr_size: u8,
}

impl Mem {
    pub fn is_rip_relative(&self) -> bool {
        matches!(self.base, Some(r) if r.class == RegClass::Ip)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Operand {
    Reg(Reg),
    /// Immediate. `val` is already extended to the operand size; `sext` marks
    /// sign-extended encodings (shown as negative numbers, like Ghidra).
    Imm { val: i64, size: u8, sext: bool },
    Mem(Mem),
    /// Absolute branch target.
    Rel(u64),
    /// Far pointer seg:offset.
    Far { seg: u16, off: u32 },
}

impl Operand {
    pub fn imm(&self) -> Option<i64> {
        match self {
            Operand::Imm { val, .. } => Some(*val),
            _ => None,
        }
    }
    pub fn reg(&self) -> Option<Reg> {
        match self {
            Operand::Reg(r) => Some(*r),
            _ => None,
        }
    }
    pub fn mem(&self) -> Option<&Mem> {
        match self {
            Operand::Mem(m) => Some(m),
            _ => None,
        }
    }
    pub fn size(&self) -> u8 {
        match self {
            Operand::Reg(r) => r.size,
            Operand::Imm { size, .. } => *size,
            Operand::Mem(m) => m.size.min(255) as u8,
            Operand::Rel(_) => 8,
            Operand::Far { .. } => 6,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Fall,
    Jump(u64),
    CondJump(u64),
    IndirectJump,
    Call(u64),
    IndirectCall,
    Return,
    /// Execution does not continue (HLT, UD2, INT3).
    Halt,
}

#[derive(Clone, Debug)]
pub struct Insn {
    pub addr: u64,
    pub len: u8,
    pub mn: &'static str,
    pub ops: Vec<Operand>,
    /// Condition code (0..15) for Jcc/SETcc/CMOVcc.
    pub cc: Option<u8>,
    pub rep: bool,
    pub repne: bool,
    pub lock: bool,
    /// VEX-encoded (mnemonic is shown with a V prefix).
    pub vex: bool,
    pub opsize: u8,
    pub addrsize: u8,
    pub mode64: bool,
}

pub const CC_NAMES: [&str; 16] =
    ["O", "NO", "C", "NC", "Z", "NZ", "BE", "A", "S", "NS", "P", "NP", "L", "GE", "LE", "G"];

impl Insn {
    pub fn end(&self) -> u64 {
        self.addr + self.len as u64
    }

    pub fn flow(&self) -> Flow {
        let target = || match self.ops.first() {
            Some(Operand::Rel(t)) => Some(*t),
            _ => None,
        };
        match self.mn {
            "JMP" => match target() {
                Some(t) => Flow::Jump(t),
                None => Flow::IndirectJump,
            },
            "JMPF" => Flow::IndirectJump,
            "CALL" => match target() {
                Some(t) => Flow::Call(t),
                None => Flow::IndirectCall,
            },
            "CALLF" => Flow::IndirectCall,
            "RET" | "RETF" | "IRET" | "IRETD" | "IRETQ" | "SYSRET" | "SYSEXIT" => Flow::Return,
            "HLT" | "UD2" | "UD0" | "UD1" | "INT3" => Flow::Halt,
            "LOOP" | "LOOPE" | "LOOPNE" | "JRCXZ" | "JECXZ" | "JCXZ" => match target() {
                Some(t) => Flow::CondJump(t),
                None => Flow::Fall,
            },
            m if self.cc.is_some() && m.starts_with('J') => match target() {
                Some(t) => Flow::CondJump(t),
                None => Flow::Fall,
            },
            _ => Flow::Fall,
        }
    }

    pub fn is_terminator(&self) -> bool {
        !matches!(self.flow(), Flow::Fall | Flow::Call(_) | Flow::IndirectCall)
    }

    /// Absolute address referenced by a memory operand (RIP-relative or absolute disp).
    pub fn mem_abs(&self, m: &Mem) -> Option<u64> {
        if m.index.is_some() {
            return None;
        }
        let am = if m.addr_size == 8 { u64::MAX } else { 0xffff_ffff };
        match m.base {
            Some(r) if r.class == RegClass::Ip => Some(self.end().wrapping_add(m.disp as u64) & am),
            None => Some((m.disp as u64) & am),
            _ => None,
        }
    }

    pub fn mnemonic(&self) -> String {
        let mut s = String::new();
        if self.lock {
            s.push_str("LOCK ");
        }
        let string_op = matches!(
            self.mn,
            "MOVSB" | "MOVSW" | "MOVSD" | "MOVSQ" | "STOSB" | "STOSW" | "STOSD" | "STOSQ" | "LODSB" | "LODSW"
                | "LODSD" | "LODSQ" | "CMPSB" | "CMPSW" | "CMPSD" | "CMPSQ" | "SCASB" | "SCASW" | "SCASD"
                | "SCASQ" | "INSB" | "INSD" | "OUTSB" | "OUTSD"
        ) && self.ops.is_empty();
        if string_op {
            if self.rep {
                s.push_str(if self.mn.starts_with("CMPS") || self.mn.starts_with("SCAS") { "REPE " } else { "REP " });
            } else if self.repne {
                s.push_str("REPNE ");
            }
        }
        if self.vex {
            s.push('V');
        }
        s.push_str(self.mn);
        s
    }

    /// Format in Ghidra-like Intel syntax. `sym` resolves addresses to names.
    pub fn format(&self, sym: &dyn Fn(u64) -> Option<String>) -> String {
        let mut s = self.mnemonic();
        if !self.ops.is_empty() {
            while s.len() < 7 {
                s.push(' ');
            }
            s.push(' ');
            let parts: Vec<String> = self.ops.iter().map(|o| self.format_op(o, sym)).collect();
            s.push_str(&parts.join(","));
        }
        s
    }

    pub fn format_op(&self, o: &Operand, sym: &dyn Fn(u64) -> Option<String>) -> String {
        match o {
            Operand::Reg(r) => r.name(),
            Operand::Imm { val, size, sext } => fmt_imm(*val, *size, *sext),
            Operand::Rel(t) => sym(*t).unwrap_or_else(|| self.fmt_addr(*t)),
            Operand::Far { seg, off } => format!("0x{:x}:0x{:x}", seg, off),
            Operand::Mem(m) => {
                let mut s = String::new();
                if let Some(sz) = size_name(m.size) {
                    s.push_str(sz);
                    s.push_str(" ptr ");
                }
                if let Some(seg) = m.seg {
                    s.push_str(&seg.name());
                    s.push(':');
                }
                s.push('[');
                if let Some(a) = self.mem_abs(m) {
                    s.push_str(&sym(a).unwrap_or_else(|| self.fmt_addr(a)));
                } else {
                    let mut first = true;
                    if let Some(b) = m.base {
                        s.push_str(&b.name());
                        first = false;
                    }
                    if let Some(i) = m.index {
                        if !first {
                            s.push_str(" + ");
                        }
                        s.push_str(&i.name());
                        if m.scale > 1 {
                            s.push_str(&format!("*0x{:x}", m.scale));
                        }
                        first = false;
                    }
                    if m.disp != 0 || first {
                        if !first {
                            s.push_str(" + ");
                        }
                        if m.disp < 0 {
                            s.push_str(&format!("-0x{:x}", m.disp.unsigned_abs()));
                        } else {
                            s.push_str(&format!("0x{:x}", m.disp));
                        }
                    }
                }
                s.push(']');
                s
            }
        }
    }

    fn fmt_addr(&self, a: u64) -> String {
        if self.mode64 && a > 0xffff_ffff {
            format!("0x{:016x}", a)
        } else {
            format!("0x{:08x}", a)
        }
    }
}

pub fn fmt_imm(val: i64, size: u8, sext: bool) -> String {
    if sext && val < 0 {
        format!("-0x{:x}", val.unsigned_abs())
    } else {
        let v = (val as u64) & mask(size.max(1));
        format!("0x{:x}", v)
    }
}

pub fn size_name(sz: u16) -> Option<&'static str> {
    Some(match sz {
        1 => "byte",
        2 => "word",
        4 => "dword",
        6 => "fword",
        8 => "qword",
        10 => "tword",
        16 => "xmmword",
        32 => "ymmword",
        64 => "zmmword",
        _ => return None,
    })
}
