//! rghidra — a reverse-engineering framework in Rust, modelled on Ghidra.
//!
//! Pipeline:
//!   bytes ──loader──▶ [`program::Program`] (memory blocks, symbols, imports)
//!         ──arch::x86 decoder──▶ instructions
//!         ──lifter──▶ [`pcode`] (Ghidra-style register-transfer IR)
//!         ──analysis──▶ functions, basic blocks, xrefs, strings, switch tables
//!         ──decompiler──▶ structured pseudo-C

pub mod error;
pub mod util;
pub mod memory;
pub mod program;
pub mod loader;
pub mod arch;
pub mod pcode;
pub mod analysis;
pub mod decompiler;
pub mod project;
pub mod types;
pub mod protos;
pub mod debuginfo;
pub mod values;
pub mod cpp;
pub mod patch;
pub mod recompile;
pub mod analyzers;

pub use error::{Error, Result};
pub use memory::{Addr, Memory, MemoryBlock};
pub use program::Program;
