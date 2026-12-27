//! Changing a program: assembling over instructions and writing the changed
//! bytes into a copy of the file.

use crate::analysis::Analysis;
use crate::arch::x86::{asm, decode};
use crate::memory::Addr;
use crate::program::{Format, Program};
use std::collections::{BTreeMap, HashMap};

/// The bytes to write at `addr` for the assembly `text`. Where they end inside
/// an instruction, the rest of it is filled with NOPs.
pub fn assemble(prog: &Program, an: &Analysis, addr: Addr, text: &str) -> Result<Vec<u8>, String> {
    let mut names: HashMap<&str, Addr> = prog.symbols.iter().map(|s| (s.name.as_str(), s.addr)).collect();
    names.extend(an.functions.values().map(|f| (f.name.as_str(), f.entry)));
    let resolve = |n: &str| {
        // the listing's generated names (LAB_, DAT_, s_, PTR_...) end in their address
        names.get(n).copied().or_else(|| {
            let a = u64::from_str_radix(n.rsplit_once('_')?.1, 16).ok()?;
            (n.starts_with("FUN_") || an.name_for(prog, a).as_deref() == Some(n)).then_some(a)
        })
    };
    let mut bytes = asm::assemble_all(text, addr, prog.arch.is_64(), &resolve)?;
    let end = addr + bytes.len() as u64;
    let mut at = addr;
    while at < end {
        match decode(prog.memory.bytes_from(at), at, prog.arch.is_64()) {
            Some(i) => at = i.end(),
            None => break,
        }
    }
    // data has no instruction boundaries to keep
    if prog.memory.is_exec(addr) && at > end {
        bytes.resize((at - addr) as usize, 0x90);
    }
    Ok(bytes)
}

/// The original file with the patches applied.
pub fn patched_file(prog: &Program, original: &[u8], patches: &BTreeMap<Addr, u8>) -> Result<Vec<u8>, String> {
    let mut out = original.to_vec();
    for (&a, &byte) in patches {
        let off = prog.file_offset(a).ok_or_else(|| format!("{:x} is not stored in the file (uninitialized data)", a))?;
        *out.get_mut(off as usize).ok_or_else(|| format!("{:x} is past the end of the file", a))? = byte;
    }
    if prog.format == Format::Pe {
        update_pe_checksum(&mut out);
    }
    Ok(out)
}

/// Recompute the checksum of a PE file that had one.
fn update_pe_checksum(data: &mut [u8]) {
    let Some(pe) = data.get(0x3c..0x40).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize) else { return };
    // signature (4) + file header (20) + offset in the optional header
    let at = pe + 24 + 64;
    if data.get(at..at + 4).is_none_or(|c| c == [0; 4]) {
        return;
    }
    data[at..at + 4].fill(0);
    let mut sum = 0u64;
    for pair in data.chunks(2) {
        sum += pair[0] as u64 | (*pair.get(1).unwrap_or(&0) as u64) << 8;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = (sum as u32 & 0xffff) + data.len() as u32;
    data[at..at + 4].copy_from_slice(&checksum.to_le_bytes());
}
