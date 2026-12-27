use crate::error::Result;
use crate::memory::MemoryBlock;
use crate::program::{Arch, Format, Program};

pub fn load(name: &str, data: &[u8], arch: Arch, base: u64) -> Result<Program> {
    let mut p = Program::new(name, Format::Raw, arch);
    p.image_base = base;
    p.file_map.push((base, 0, data.len() as u64));
    p.memory.add_block(MemoryBlock {
        name: "ram".into(),
        start: base,
        size: data.len() as u64,
        data: data.to_vec(),
        read: true,
        write: true,
        exec: true,
        initialized: true,
    });
    p.entry = Some(base);
    p.info.push(("Format".into(), Format::Raw.name().into()));
    Ok(p)
}
