//! A small x86 / x86-64 assembler for patching, reading the syntax the
//! disassembler prints. It covers the general-purpose integer instructions;
//! `DB 90 90 ...` puts in any other bytes.

use super::insn::CC_NAMES;
use super::regs::{Reg, RegClass};

/// Looks up a symbol or function name.
pub type Resolve<'a> = dyn Fn(&str) -> Option<u64> + 'a;

#[derive(Clone, Debug)]
struct Mem {
    size: u8,
    seg: Option<u8>,
    base: Option<Reg>,
    index: Option<Reg>,
    scale: u8,
    disp: i64,
    /// An address (or name) alone inside the brackets.
    absolute: bool,
}

#[derive(Clone, Debug)]
enum Op {
    Reg(Reg),
    Imm(i64),
    Mem(Mem),
}

fn register(s: &str) -> Option<Reg> {
    let up = s.to_ascii_uppercase();
    for size in [8u8, 4, 2, 1] {
        for num in 0..16u8 {
            let r = Reg::gpr(num, size);
            if r.name() == up {
                return Some(r);
            }
        }
    }
    for num in 0..4u8 {
        let r = Reg { class: RegClass::High8, num, size: 1 };
        if r.name() == up {
            return Some(r);
        }
    }
    match up.as_str() {
        "RIP" => Some(Reg { class: RegClass::Ip, num: 0, size: 8 }),
        "EIP" => Some(Reg { class: RegClass::Ip, num: 0, size: 4 }),
        _ => None,
    }
}

fn number(s: &str) -> Option<i64> {
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r.trim()),
        None => (false, s),
    };
    let v = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()?
    } else if let Some(h) = s.strip_suffix(['h', 'H']) {
        u64::from_str_radix(h, 16).ok()?
    } else {
        s.parse::<u64>().ok()?
    } as i64;
    Some(if neg { v.wrapping_neg() } else { v })
}

fn value(s: &str, resolve: &Resolve) -> Result<i64, String> {
    number(s).or_else(|| resolve(s).map(|a| a as i64)).ok_or_else(|| format!("unknown operand '{}'", s))
}

fn operand(text: &str, resolve: &Resolve) -> Result<Op, String> {
    let text = text.trim();
    if let Some(r) = register(text) {
        return Ok(Op::Reg(r));
    }
    let Some(open) = text.find('[').filter(|_| text.ends_with(']')) else {
        return Ok(Op::Imm(value(text, resolve)?));
    };
    let mut m = Mem { size: 0, seg: None, base: None, index: None, scale: 1, disp: 0, absolute: false };
    let mut prefix = text[..open].trim().to_ascii_lowercase();
    if let Some(p) = prefix.strip_suffix(':') {
        let (rest, seg) = p.split_at(p.len().saturating_sub(2));
        m.seg = Some(match seg {
            "es" => 0x26,
            "cs" => 0x2e,
            "ss" => 0x36,
            "ds" => 0x3e,
            "fs" => 0x64,
            "gs" => 0x65,
            _ => return Err(format!("unknown segment '{}'", seg)),
        });
        prefix = rest.trim().to_string();
    }
    m.size = match prefix.trim_end_matches("ptr").trim() {
        "" => 0,
        "byte" => 1,
        "word" => 2,
        "dword" => 4,
        "qword" => 8,
        other => return Err(format!("unsupported operand size '{}'", other)),
    };
    let inner = text[open + 1..text.len() - 1].trim();
    // split into signed terms; a name may itself hold '+' or '-'
    if let Some(v) = resolve(inner).map(|a| a as i64).or_else(|| number(inner)) {
        m.disp = v;
        m.absolute = true;
        return Ok(Op::Mem(m));
    }
    let spaced = inner.replace('+', " + ").replace('-', " - ");
    let mut sign = 1i64;
    for term in spaced.split_whitespace() {
        match term {
            "+" => continue,
            "-" => {
                sign = -sign;
                continue;
            }
            _ => {}
        }
        if let Some((r, s)) = term.split_once('*') {
            m.index = Some(register(r).ok_or_else(|| format!("bad index '{}'", r))?);
            m.scale = match number(s) {
                Some(v @ (1 | 2 | 4 | 8)) => v as u8,
                _ => return Err("the scale must be 1, 2, 4 or 8".into()),
            };
        } else if let Some(r) = register(term) {
            if m.base.is_none() {
                m.base = Some(r);
            } else if m.index.is_none() {
                m.index = Some(r);
            } else {
                return Err("too many registers in an address".into());
            }
        } else {
            m.disp = m.disp.wrapping_add(sign.wrapping_mul(value(term, resolve)?));
        }
        sign = 1;
    }
    Ok(Op::Mem(m))
}

/// One instruction being put together.
struct Enc {
    is64: bool,
    addr: u64,
    legacy: Vec<u8>,
    rex: u8,
    /// SPL, BPL, SIL and DIL need a REX prefix, AH..BH forbid one.
    need_rex: bool,
    high8: bool,
    opcode: Vec<u8>,
    modrm: Vec<u8>,
    /// Position in `modrm` of a 32-bit field to make RIP relative, and its target.
    rip: Option<(usize, u64)>,
    imm: Vec<u8>,
}

impl Enc {
    fn size_prefix(&mut self, size: u8) -> Result<(), String> {
        match size {
            2 => self.legacy.push(0x66),
            8 if !self.is64 => return Err("64-bit operands need a 64-bit program".into()),
            8 => self.rex |= 8,
            _ => {}
        }
        Ok(())
    }

    fn reg_bits(&mut self, r: Reg, bit: u8) -> Result<u8, String> {
        let n = match r.class {
            RegClass::Gpr => {
                if r.size == 1 && (4..8).contains(&r.num) {
                    self.need_rex = true;
                }
                r.num
            }
            RegClass::High8 => {
                self.high8 = true;
                r.num + 4
            }
            _ => return Err(format!("{} cannot be used here", r.name())),
        };
        if n >= 8 && r.class == RegClass::Gpr {
            self.rex |= bit;
        }
        Ok(n & 7)
    }

    /// Put a register in the opcode byte.
    fn plus_reg(&mut self, base: u8, r: Reg) -> Result<(), String> {
        let n = self.reg_bits(r, 1)?;
        self.opcode.push(base + n);
        Ok(())
    }

    /// The ModRM byte (and SIB, displacement) for `rm` with `reg` in the middle.
    fn rm(&mut self, reg: u8, rm: &Op) -> Result<(), String> {
        let m = match rm {
            Op::Reg(r) => {
                let n = self.reg_bits(*r, 1)?;
                self.modrm.push(0xc0 | reg << 3 | n);
                return Ok(());
            }
            Op::Mem(m) => m,
            Op::Imm(_) => return Err("an immediate cannot be the destination".into()),
        };
        if let Some(seg) = m.seg {
            self.legacy.push(seg);
        }
        let addr_size = m.base.or(m.index).map(|r| r.size);
        match (self.is64, addr_size) {
            (true, Some(4)) | (false, Some(2)) => self.legacy.push(0x67),
            (false, Some(8)) => return Err("64-bit registers need a 64-bit program".into()),
            (_, Some(1 | 2)) => return Err("unsupported address size".into()),
            _ => {}
        }
        let disp32 = |v: i64| -> Result<[u8; 4], String> {
            i32::try_from(v).or_else(|_| u32::try_from(v).map(|u| u as i32)).map(|v| v.to_le_bytes()).map_err(|_| format!("address {:#x} does not fit in 32 bits", v))
        };
        let ip = m.base.is_some_and(|r| r.class == RegClass::Ip);
        if (m.absolute && self.is64 && m.seg.is_none()) || ip {
            self.modrm.push(reg << 3 | 5);
            if ip {
                self.modrm.extend(disp32(m.disp)?);
            } else {
                self.rip = Some((self.modrm.len(), m.disp as u64));
                self.modrm.extend([0; 4]);
            }
            return Ok(());
        }
        let index = m.index;
        if index.is_some_and(|i| i.num == 4 && i.class == RegClass::Gpr) {
            return Err("RSP cannot be an index".into());
        }
        let Some(base) = m.base else {
            match index {
                Some(i) => {
                    let n = self.reg_bits(i, 2)?;
                    self.modrm.push(reg << 3 | 4);
                    self.modrm.push((m.scale.trailing_zeros() as u8) << 6 | n << 3 | 5);
                }
                None if self.is64 => {
                    self.modrm.push(reg << 3 | 4);
                    self.modrm.push(0x25);
                }
                None => self.modrm.push(reg << 3 | 5),
            }
            self.modrm.extend(disp32(m.disp)?);
            return Ok(());
        };
        let b = self.reg_bits(base, 1)?;
        // [rbp] and [r13] have no form without a displacement
        let mode = if m.disp == 0 && b != 5 {
            0
        } else if i8::try_from(m.disp).is_ok() {
            1
        } else {
            2
        };
        if index.is_some() || b == 4 {
            let n = match index {
                Some(i) => self.reg_bits(i, 2)?,
                None => 4,
            };
            self.modrm.push(mode << 6 | reg << 3 | 4);
            self.modrm.push((m.scale.trailing_zeros() as u8) << 6 | n << 3 | b);
        } else {
            self.modrm.push(mode << 6 | reg << 3 | b);
        }
        match mode {
            1 => self.modrm.push(m.disp as u8),
            2 => self.modrm.extend(disp32(m.disp)?),
            _ => {}
        }
        Ok(())
    }

    fn imm(&mut self, v: i64, size: u8) -> Result<(), String> {
        let bits = size as u32 * 8;
        if bits < 64 && (v < -(1i64 << (bits - 1)) || v >= (1i64 << bits)) {
            return Err(format!("{:#x} does not fit in {} bytes", v, size));
        }
        self.imm.extend_from_slice(&v.to_le_bytes()[..size as usize]);
        Ok(())
    }

    /// An immediate of an instruction that sign-extends 32 bits to 64.
    fn imm_z(&mut self, v: i64, size: u8) -> Result<(), String> {
        if size == 8 && i32::try_from(v).is_err() {
            return Err(format!("{:#x} does not fit in a sign-extended 32-bit immediate", v));
        }
        self.imm(v, size.min(4))
    }

    /// Displacement of a branch whose opcode is already in place.
    fn relative(&mut self, target: u64, width: u8) -> Result<(), String> {
        let end = self.addr + (self.legacy.len() + self.opcode.len() + width as usize) as u64;
        let rel = target.wrapping_sub(end) as i64;
        let rel = if self.is64 { rel } else { rel as i32 as i64 };
        let fits = if width == 1 { i8::try_from(rel).is_ok() } else { i32::try_from(rel).is_ok() };
        if !fits {
            return Err(format!("the target {:#x} is too far", target));
        }
        self.imm.extend_from_slice(&rel.to_le_bytes()[..width as usize]);
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<u8>, String> {
        let rex = self.rex != 0 || self.need_rex;
        if rex && !self.is64 {
            return Err("this register needs a 64-bit program".into());
        }
        if rex && self.high8 {
            return Err("AH, CH, DH and BH cannot be combined with these registers".into());
        }
        if let Some((at, target)) = self.rip {
            let len = self.legacy.len() + rex as usize + self.opcode.len() + self.modrm.len() + self.imm.len();
            let rel = target.wrapping_sub(self.addr + len as u64) as i64;
            let rel = i32::try_from(rel).map_err(|_| format!("the address {:#x} is too far", target))?;
            self.modrm[at..at + 4].copy_from_slice(&rel.to_le_bytes());
        }
        let mut out = self.legacy;
        if rex {
            out.push(0x40 | self.rex);
        }
        out.extend(self.opcode);
        out.extend(self.modrm);
        out.extend(self.imm);
        Ok(out)
    }
}

fn condition(suffix: &str) -> Option<u8> {
    let alias = match suffix {
        "E" => "Z",
        "NE" => "NZ",
        "B" | "NAE" => "C",
        "AE" | "NB" => "NC",
        "NA" => "BE",
        "NBE" => "A",
        "PE" => "P",
        "PO" => "NP",
        "NGE" => "L",
        "NL" => "GE",
        "NG" => "LE",
        "NLE" => "G",
        other => other,
    };
    CC_NAMES.iter().position(|&n| n == alias).map(|i| i as u8)
}

/// Instructions without operands.
fn plain(mn: &str) -> Option<&'static [u8]> {
    Some(match mn {
        "NOP" => &[0x90],
        "INT3" => &[0xcc],
        "RET" => &[0xc3],
        "RETF" => &[0xcb],
        "LEAVE" => &[0xc9],
        "HLT" => &[0xf4],
        "CMC" => &[0xf5],
        "CLC" => &[0xf8],
        "STC" => &[0xf9],
        "CLI" => &[0xfa],
        "STI" => &[0xfb],
        "CLD" => &[0xfc],
        "STD" => &[0xfd],
        "CWD" => &[0x66, 0x99],
        "CDQ" => &[0x99],
        "CQO" => &[0x48, 0x99],
        "CBW" => &[0x66, 0x98],
        "CWDE" => &[0x98],
        "CDQE" => &[0x48, 0x98],
        "PUSHF" | "PUSHFD" | "PUSHFQ" => &[0x9c],
        "POPF" | "POPFD" | "POPFQ" => &[0x9d],
        "SAHF" => &[0x9e],
        "LAHF" => &[0x9f],
        "SYSCALL" => &[0x0f, 0x05],
        "CPUID" => &[0x0f, 0xa2],
        "RDTSC" => &[0x0f, 0x31],
        "UD2" => &[0x0f, 0x0b],
        "PAUSE" => &[0xf3, 0x90],
        "ENDBR64" => &[0xf3, 0x0f, 0x1e, 0xfa],
        "ENDBR32" => &[0xf3, 0x0f, 0x1e, 0xfb],
        "INT1" => &[0xf1],
        "MOVSB" => &[0xa4],
        "MOVSD" => &[0xa5],
        "MOVSW" => &[0x66, 0xa5],
        "MOVSQ" => &[0x48, 0xa5],
        "STOSB" => &[0xaa],
        "STOSD" => &[0xab],
        "STOSW" => &[0x66, 0xab],
        "STOSQ" => &[0x48, 0xab],
        "LODSB" => &[0xac],
        "LODSD" => &[0xad],
        "CMPSB" => &[0xa6],
        "CMPSD" => &[0xa7],
        "SCASB" => &[0xae],
        "SCASD" => &[0xaf],
        _ => return None,
    })
}

/// Split at commas that are not inside `<...>` of a C++ name.
fn split_operands(s: &str) -> Vec<&str> {
    let (mut depth, mut start, mut out) = (0i32, 0, Vec::new());
    for (i, c) in s.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            ',' if depth <= 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if !s[start..].trim().is_empty() {
        out.push(&s[start..]);
    }
    out
}

/// Assemble one instruction that will sit at `addr`.
pub fn assemble(line: &str, addr: u64, is64: bool, resolve: &Resolve) -> Result<Vec<u8>, String> {
    let line = line.trim();
    let (mut mn, mut rest) = line.split_once(char::is_whitespace).map(|(a, b)| (a.to_ascii_uppercase(), b.trim())).unwrap_or((line.to_ascii_uppercase(), ""));
    let mut e = Enc { is64, addr, legacy: Vec::new(), rex: 0, need_rex: false, high8: false, opcode: Vec::new(), modrm: Vec::new(), rip: None, imm: Vec::new() };
    if let Some(p) = match mn.as_str() {
        "LOCK" => Some(0xf0),
        "REP" | "REPE" | "REPZ" => Some(0xf3),
        "REPNE" | "REPNZ" => Some(0xf2),
        _ => None,
    } {
        e.legacy.push(p);
        let (a, b) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        mn = a.to_ascii_uppercase();
        rest = b.trim();
    }
    if mn == "DB" {
        let hex: String = rest.chars().filter(|c| !c.is_whitespace() && *c != ',').collect();
        if hex.is_empty() || hex.len() % 2 != 0 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("DB takes pairs of hex digits".into());
        }
        return Ok((0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap_or(0)).collect());
    }
    let ops = split_operands(rest).into_iter().map(|t| operand(t, resolve)).collect::<Result<Vec<_>, _>>()?;
    if ops.is_empty() {
        let bytes = plain(&mn).ok_or_else(|| format!("unsupported instruction '{}'", mn))?;
        if !is64 && bytes[0] == 0x48 {
            return Err("this instruction needs a 64-bit program".into());
        }
        let mut out = e.legacy;
        out.extend_from_slice(bytes);
        return Ok(out);
    }
    // the operand size: from a register, else from `... ptr`
    let size_of = |o: &Op| match o {
        Op::Reg(r) => r.size,
        Op::Mem(m) => m.size,
        Op::Imm(_) => 0,
    };
    let size = ops.first().map(size_of).filter(|&s| s != 0).or_else(|| ops.get(1).map(size_of)).unwrap_or(0);
    let sized = || if size == 0 { Err("say the size: byte ptr, dword ptr, ...".to_string()) } else { Ok(size) };
    let wide = (size != 1) as u8;
    let unsupported = || Err(format!("unsupported operands for {}", mn));

    let alu = ["ADD", "OR", "ADC", "SBB", "AND", "SUB", "XOR", "CMP"].iter().position(|&n| n == mn);
    let shift = ["ROL", "ROR", "RCL", "RCR", "SHL", "SHR", "SAL", "SAR"].iter().position(|&n| n == mn).map(|i| if i == 6 { 4 } else { i as u8 });
    let group3 = match mn.as_str() {
        "NOT" => Some(2),
        "NEG" => Some(3),
        "MUL" => Some(4),
        "IMUL" if ops.len() == 1 => Some(5),
        "DIV" => Some(6),
        "IDIV" => Some(7),
        _ => None,
    };

    if let Some(n) = alu {
        let base = n as u8 * 8;
        e.size_prefix(sized()?)?;
        match ops.as_slice() {
            [dst, Op::Reg(src)] => {
                e.opcode.push(base + wide);
                let r = e.reg_bits(*src, 4)?;
                e.rm(r, dst)?;
            }
            [Op::Reg(dst), src @ Op::Mem(_)] => {
                e.opcode.push(base + 2 + wide);
                let r = e.reg_bits(*dst, 4)?;
                e.rm(r, src)?;
            }
            [dst, Op::Imm(v)] => {
                // a byte that sign-extends to the value is the short form
                let short = size > 1 && sign_extends(*v, size);
                e.opcode.push(if size == 1 { 0x80 } else if short { 0x83 } else { 0x81 });
                e.rm(n as u8, dst)?;
                if size == 1 || short {
                    e.imm(*v, 1)?;
                } else {
                    e.imm_z(*v, size)?;
                }
            }
            _ => return unsupported(),
        }
    } else if let Some(n) = shift {
        e.size_prefix(sized()?)?;
        match ops.as_slice() {
            [dst] | [dst, Op::Imm(1)] => {
                e.opcode.push(0xd0 + wide);
                e.rm(n, dst)?;
            }
            [dst, Op::Reg(Reg { class: RegClass::Gpr, num: 1, size: 1 })] => {
                e.opcode.push(0xd2 + wide);
                e.rm(n, dst)?;
            }
            [dst, Op::Imm(v)] => {
                e.opcode.push(0xc0 + wide);
                e.rm(n, dst)?;
                e.imm(*v, 1)?;
            }
            _ => return unsupported(),
        }
    } else if let Some(n) = group3 {
        let [dst] = ops.as_slice() else { return unsupported() };
        e.size_prefix(sized()?)?;
        e.opcode.push(0xf6 + wide);
        e.rm(n, dst)?;
    } else {
        match (mn.as_str(), ops.as_slice()) {
            ("MOV", [dst, Op::Reg(src)]) => {
                e.size_prefix(sized()?)?;
                e.opcode.push(0x88 + wide);
                let r = e.reg_bits(*src, 4)?;
                e.rm(r, dst)?;
            }
            ("MOV", [Op::Reg(dst), src @ Op::Mem(_)]) => {
                e.size_prefix(sized()?)?;
                e.opcode.push(0x8a + wide);
                let r = e.reg_bits(*dst, 4)?;
                e.rm(r, src)?;
            }
            ("MOV", [Op::Reg(dst), Op::Imm(v)]) => {
                let v = *v;
                if size == 8 && i32::try_from(v).is_ok() {
                    e.size_prefix(8)?;
                    e.opcode.push(0xc7);
                    e.rm(0, &Op::Reg(*dst))?;
                    e.imm(v, 4)?;
                } else {
                    e.size_prefix(size)?;
                    e.plus_reg(if size == 1 { 0xb0 } else { 0xb8 }, *dst)?;
                    e.imm(v, size)?;
                }
            }
            ("MOV", [dst @ Op::Mem(_), Op::Imm(v)]) => {
                e.size_prefix(sized()?)?;
                e.opcode.push(0xc6 + wide);
                e.rm(0, dst)?;
                e.imm_z(*v, size)?;
            }
            ("TEST", [dst, Op::Reg(src)]) => {
                e.size_prefix(sized()?)?;
                e.opcode.push(0x84 + wide);
                let r = e.reg_bits(*src, 4)?;
                e.rm(r, dst)?;
            }
            ("TEST", [dst, Op::Imm(v)]) => {
                e.size_prefix(sized()?)?;
                e.opcode.push(0xf6 + wide);
                e.rm(0, dst)?;
                e.imm_z(*v, size)?;
            }
            ("XCHG", [dst, Op::Reg(src)]) => {
                e.size_prefix(sized()?)?;
                e.opcode.push(0x86 + wide);
                let r = e.reg_bits(*src, 4)?;
                e.rm(r, dst)?;
            }
            ("LEA", [Op::Reg(dst), src @ Op::Mem(_)]) => {
                e.size_prefix(dst.size)?;
                e.opcode.push(0x8d);
                let r = e.reg_bits(*dst, 4)?;
                e.rm(r, src)?;
            }
            ("MOVZX" | "MOVSX", [Op::Reg(dst), src]) => {
                e.size_prefix(dst.size)?;
                let from = size_of(src);
                let base = if mn == "MOVZX" { 0xb6 } else { 0xbe };
                match from {
                    1 => e.opcode.extend([0x0f, base]),
                    2 => e.opcode.extend([0x0f, base + 1]),
                    _ => return Err("say the source size: byte ptr or word ptr".into()),
                }
                let r = e.reg_bits(*dst, 4)?;
                e.rm(r, src)?;
            }
            ("MOVSXD", [Op::Reg(dst), src]) => {
                e.size_prefix(dst.size)?;
                e.opcode.push(0x63);
                let r = e.reg_bits(*dst, 4)?;
                e.rm(r, src)?;
            }
            ("IMUL", [Op::Reg(dst), src]) => {
                e.size_prefix(dst.size)?;
                e.opcode.extend([0x0f, 0xaf]);
                let r = e.reg_bits(*dst, 4)?;
                e.rm(r, src)?;
            }
            ("IMUL", [Op::Reg(dst), src, Op::Imm(v)]) => {
                e.size_prefix(dst.size)?;
                let short = sign_extends(*v, dst.size);
                e.opcode.push(if short { 0x6b } else { 0x69 });
                let r = e.reg_bits(*dst, 4)?;
                e.rm(r, src)?;
                if short {
                    e.imm(*v, 1)?;
                } else {
                    e.imm_z(*v, dst.size)?;
                }
            }
            ("XADD" | "CMPXCHG", [dst, Op::Reg(src)]) => {
                e.size_prefix(sized()?)?;
                e.opcode.extend([0x0f, if mn == "XADD" { 0xc0 } else { 0xb0 } + wide]);
                let r = e.reg_bits(*src, 4)?;
                e.rm(r, dst)?;
            }
            ("BSF" | "BSR" | "TZCNT" | "LZCNT" | "POPCNT", [Op::Reg(dst), src]) => {
                e.size_prefix(dst.size)?;
                if matches!(mn.as_str(), "TZCNT" | "LZCNT" | "POPCNT") {
                    e.legacy.push(0xf3);
                }
                let code = match mn.as_str() {
                    "BSF" | "TZCNT" => 0xbc,
                    "BSR" | "LZCNT" => 0xbd,
                    _ => 0xb8,
                };
                e.opcode.extend([0x0f, code]);
                let r = e.reg_bits(*dst, 4)?;
                e.rm(r, src)?;
            }
            ("BT" | "BTS" | "BTR" | "BTC", [dst, src]) => {
                let n = match mn.as_str() {
                    "BT" => 0u8,
                    "BTS" => 1,
                    "BTR" => 2,
                    _ => 3,
                };
                e.size_prefix(sized()?)?;
                match src {
                    Op::Reg(src) => {
                        e.opcode.extend([0x0f, 0xa3 + n * 8]);
                        let r = e.reg_bits(*src, 4)?;
                        e.rm(r, dst)?;
                    }
                    Op::Imm(v) => {
                        e.opcode.extend([0x0f, 0xba]);
                        e.rm(4 + n, dst)?;
                        e.imm(*v, 1)?;
                    }
                    Op::Mem(_) => return unsupported(),
                }
            }
            ("SHLD" | "SHRD", [dst, Op::Reg(src), count]) => {
                e.size_prefix(sized()?)?;
                let base = if mn == "SHLD" { 0xa4 } else { 0xac };
                let by_cl = matches!(count, Op::Reg(Reg { class: RegClass::Gpr, num: 1, size: 1 }));
                e.opcode.extend([0x0f, base + by_cl as u8]);
                let r = e.reg_bits(*src, 4)?;
                e.rm(r, dst)?;
                match count {
                    Op::Imm(v) => e.imm(*v, 1)?,
                    _ if by_cl => {}
                    _ => return unsupported(),
                }
            }
            ("INC" | "DEC", [dst]) => {
                e.size_prefix(sized()?)?;
                e.opcode.push(0xfe + wide);
                e.rm((mn == "DEC") as u8, dst)?;
            }
            ("PUSH" | "POP", [Op::Reg(r)]) if r.class == RegClass::Gpr => {
                let native = if is64 { 8 } else { 4 };
                if r.size != native && r.size != 2 {
                    return unsupported();
                }
                if r.size == 2 {
                    e.legacy.push(0x66);
                }
                e.plus_reg(if mn == "PUSH" { 0x50 } else { 0x58 }, *r)?;
            }
            ("PUSH", [Op::Imm(v)]) => {
                let short = i8::try_from(*v).is_ok();
                e.opcode.push(if short { 0x6a } else { 0x68 });
                e.imm(*v, if short { 1 } else { 4 })?;
            }
            ("PUSH", [dst @ Op::Mem(_)]) => {
                e.opcode.push(0xff);
                e.rm(6, dst)?;
            }
            ("POP", [dst @ Op::Mem(_)]) => {
                e.opcode.push(0x8f);
                e.rm(0, dst)?;
            }
            ("CALL", [Op::Imm(t)]) => {
                e.opcode.push(0xe8);
                e.relative(*t as u64, 4)?;
            }
            ("JMP", [Op::Imm(t)]) => {
                // short when it reaches
                let end = addr + e.legacy.len() as u64 + 2;
                if i8::try_from((*t as u64).wrapping_sub(end) as i64).is_ok() {
                    e.opcode.push(0xeb);
                    e.relative(*t as u64, 1)?;
                } else {
                    e.opcode.push(0xe9);
                    e.relative(*t as u64, 4)?;
                }
            }
            ("CALL" | "JMP", [dst]) => {
                e.opcode.push(0xff);
                e.rm(if mn == "CALL" { 2 } else { 4 }, dst)?;
            }
            ("RET", [Op::Imm(v)]) => {
                e.opcode.push(0xc2);
                e.imm(*v, 2)?;
            }
            ("INT", [Op::Imm(v)]) => {
                e.opcode.push(0xcd);
                e.imm(*v, 1)?;
            }
            ("NOP", [dst]) => {
                e.size_prefix(sized()?)?;
                e.opcode.extend([0x0f, 0x1f]);
                e.rm(0, dst)?;
            }
            _ => {
                if let Some(cc) = mn.strip_prefix('J').and_then(condition) {
                    let [Op::Imm(t)] = ops.as_slice() else { return unsupported() };
                    let end = addr + e.legacy.len() as u64 + 2;
                    if i8::try_from((*t as u64).wrapping_sub(end) as i64).is_ok() {
                        e.opcode.push(0x70 + cc);
                        e.relative(*t as u64, 1)?;
                    } else {
                        e.opcode.extend([0x0f, 0x80 + cc]);
                        e.relative(*t as u64, 4)?;
                    }
                } else if let Some(cc) = mn.strip_prefix("SET").and_then(condition) {
                    let [dst] = ops.as_slice() else { return unsupported() };
                    e.opcode.extend([0x0f, 0x90 + cc]);
                    e.rm(0, dst)?;
                } else if let Some(cc) = mn.strip_prefix("CMOV").and_then(condition) {
                    let [Op::Reg(dst), src] = ops.as_slice() else { return unsupported() };
                    e.size_prefix(dst.size)?;
                    e.opcode.extend([0x0f, 0x40 + cc]);
                    let r = e.reg_bits(*dst, 4)?;
                    e.rm(r, src)?;
                } else {
                    return Err(format!("unsupported instruction or operands: {}", line));
                }
            }
        }
    }
    e.finish()
}

/// Whether one sign-extended byte gives `v` at this operand size.
fn sign_extends(v: i64, size: u8) -> bool {
    let bits = (size as u32 * 8).min(64);
    let mask = if bits == 64 { u64::MAX } else { (1 << bits) - 1 };
    ((v as u8 as i8 as i64 as u64) ^ v as u64) & mask == 0
}

/// Assemble several instructions separated by `;` or new lines.
pub fn assemble_all(text: &str, addr: u64, is64: bool, resolve: &Resolve) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for line in text.split([';', '\n']).map(str::trim).filter(|l| !l.is_empty()) {
        let bytes = assemble(line, addr + out.len() as u64, is64, resolve)?;
        out.extend(bytes);
    }
    if out.is_empty() {
        return Err("nothing to assemble".into());
    }
    Ok(out)
}
