//! x86 register model and its mapping onto the p-code register space.

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RegClass {
    Gpr,
    /// AH, CH, DH, BH (num 0..3)
    High8,
    Seg,
    Xmm,
    Ymm,
    Mmx,
    St,
    Cr,
    Dr,
    Ip,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Reg {
    pub class: RegClass,
    pub num: u8,
    pub size: u8,
}

const GPR64: [&str; 16] = [
    "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15",
];
const GPR32: [&str; 16] = [
    "EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI", "R8D", "R9D", "R10D", "R11D", "R12D", "R13D", "R14D",
    "R15D",
];
const GPR16: [&str; 16] = [
    "AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI", "R8W", "R9W", "R10W", "R11W", "R12W", "R13W", "R14W", "R15W",
];
const GPR8: [&str; 16] = [
    "AL", "CL", "DL", "BL", "SPL", "BPL", "SIL", "DIL", "R8B", "R9B", "R10B", "R11B", "R12B", "R13B", "R14B", "R15B",
];
const HIGH8: [&str; 4] = ["AH", "CH", "DH", "BH"];
const SEG: [&str; 6] = ["ES", "CS", "SS", "DS", "FS", "GS"];

pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RBX: u8 = 3;
pub const RSP: u8 = 4;
pub const RBP: u8 = 5;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;

impl Reg {
    pub fn gpr(num: u8, size: u8) -> Reg {
        Reg { class: RegClass::Gpr, num, size }
    }
    pub fn name(&self) -> String {
        let n = self.num as usize;
        match self.class {
            RegClass::Gpr => match self.size {
                8 => GPR64[n & 15].into(),
                4 => GPR32[n & 15].into(),
                2 => GPR16[n & 15].into(),
                _ => GPR8[n & 15].into(),
            },
            RegClass::High8 => HIGH8[n & 3].into(),
            RegClass::Seg => SEG.get(n).copied().unwrap_or("?S").into(),
            RegClass::Xmm => format!("XMM{}", n),
            RegClass::Ymm => format!("YMM{}", n),
            RegClass::Mmx => format!("MM{}", n),
            RegClass::St => format!("ST{}", n),
            RegClass::Cr => format!("CR{}", n),
            RegClass::Dr => format!("DR{}", n),
            RegClass::Ip => match self.size {
                8 => "RIP".into(),
                4 => "EIP".into(),
                _ => "IP".into(),
            },
        }
    }

    /// Offset of this register in the p-code register space.
    pub fn offset(&self) -> u64 {
        match self.class {
            RegClass::Gpr => self.num as u64 * 8,
            RegClass::High8 => self.num as u64 * 8 + 1,
            RegClass::Seg => 0x100 + self.num as u64 * 2,
            RegClass::Ip => 0x288,
            RegClass::Xmm | RegClass::Ymm => 0x1000 + self.num as u64 * 0x20,
            RegClass::Mmx | RegClass::St => 0x1400 + self.num as u64 * 0x10,
            RegClass::Cr => 0x1800 + self.num as u64 * 8,
            RegClass::Dr => 0x1900 + self.num as u64 * 8,
        }
    }
}

// Flag registers (one byte each), matching Ghidra's x86 layout.
pub const CF: u64 = 0x200;
pub const PF: u64 = 0x202;
pub const AF: u64 = 0x204;
pub const ZF: u64 = 0x206;
pub const SF: u64 = 0x207;
pub const DF: u64 = 0x20a;
pub const OF: u64 = 0x20b;
pub const FS_OFFSET: u64 = 0x110;
pub const GS_OFFSET: u64 = 0x118;
pub const ST_TOP: u64 = 0x1480;

/// Name a register-space varnode (offset/size) for display.
pub fn reg_name(offset: u64, size: u8) -> String {
    match offset {
        CF => return "CF".into(),
        PF => return "PF".into(),
        AF => return "AF".into(),
        ZF => return "ZF".into(),
        SF => return "SF".into(),
        DF => return "DF".into(),
        OF => return "OF".into(),
        FS_OFFSET => return "FS_OFFSET".into(),
        GS_OFFSET => return "GS_OFFSET".into(),
        0x288 => return if size == 8 { "RIP".into() } else { "EIP".into() },
        _ => {}
    }
    if offset < 0x80 {
        let num = (offset / 8) as u8;
        let sub = offset % 8;
        if sub == 1 && size == 1 && num < 4 {
            return HIGH8[num as usize].into();
        }
        if sub == 0 {
            return Reg::gpr(num, size).name();
        }
    }
    if (0x1000..0x1400).contains(&offset) {
        let n = (offset - 0x1000) / 0x20;
        let sub = (offset - 0x1000) % 0x20;
        return if sub == 0 {
            format!("XMM{}", n)
        } else {
            format!("XMM{}_{:x}", n, sub)
        };
    }
    if (0x1400..0x1480).contains(&offset) {
        return format!("ST{}", (offset - 0x1400) / 0x10);
    }
    if (0x100..0x10c).contains(&offset) {
        return SEG[((offset - 0x100) / 2) as usize].into();
    }
    format!("reg_{:x}:{}", offset, size)
}
