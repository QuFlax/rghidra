//! x86 / x86-64 processor module: decoder, Intel-syntax formatter and p-code lifter.

pub mod decode;
pub mod asm;
pub mod insn;
pub mod lift;
pub mod regs;

pub use decode::decode;
pub use insn::{Flow, Insn, Mem, Operand};
pub use regs::{Reg, RegClass};
