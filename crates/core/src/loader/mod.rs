//! File-format loaders (Ghidra "importers").

pub mod elf;
pub mod pe;
pub mod raw;

use crate::error::Result;
use crate::program::{Arch, Program};

#[derive(Clone, Debug, Default)]
pub struct LoadOptions {
    /// Force the raw loader with this architecture.
    pub raw_arch: Option<Arch>,
    /// Base address for raw binaries.
    pub raw_base: Option<u64>,
}

pub fn detect(data: &[u8]) -> &'static str {
    if data.starts_with(b"\x7fELF") {
        "elf"
    } else if data.starts_with(b"MZ") {
        "pe"
    } else {
        "raw"
    }
}

pub fn load_bytes(name: &str, data: &[u8], opts: &LoadOptions) -> Result<Program> {
    if let Some(arch) = opts.raw_arch {
        return raw::load(name, data, arch, opts.raw_base.unwrap_or(0));
    }
    match detect(data) {
        "elf" => elf::load(name, data),
        "pe" => pe::load(name, data),
        _ => raw::load(name, data, Arch::X86_64, opts.raw_base.unwrap_or(0)),
    }
}

pub fn load_file(path: &std::path::Path, opts: &LoadOptions) -> Result<Program> {
    let data = std::fs::read(path)
        .map_err(|e| crate::Error(format!("cannot read {}: {}", path.display(), e)))?;
    let name = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let mut prog = load_bytes(&name, &data, opts)?;
    crate::debuginfo::import(&mut prog, Some(path));
    crate::cpp::analyze(&mut prog);
    Ok(prog)
}
