//! Import of compiler debug information (DWARF and PDB) into a [`Program`]:
//! function names and prototypes, local variables, global variables and types.

mod dwarf;
mod pdb;

use crate::memory::Addr;
use crate::program::{Program, Symbol, SymbolKind};
use std::path::Path;

/// Add a function or data name unless the file already had a symbol there.
pub(crate) fn add_symbol(p: &mut Program, addr: Addr, name: &str, kind: SymbolKind, size: u64) {
    if name.is_empty() || !p.memory.is_mapped(addr) {
        return;
    }
    let decorated = |s: &str| s == "entry" || (s.starts_with('_') && !name.starts_with('_') && s[1..].split('@').next() == Some(name));
    if p.symbols.all_at(addr).is_empty() {
        p.symbols.add(Symbol { name: name.to_string(), addr, kind, size, user: false, global: true });
    } else if p.symbols.all_at(addr).iter().all(|s| decorated(&s.name)) {
        p.symbols.rename(addr, name, kind);
    }
}

/// Import whatever debug information is available. `path` is the binary
/// itself, used to locate a PDB file.
pub fn import(p: &mut Program, path: Option<&Path>) {
    let sections = std::mem::take(&mut p.debug_sections);
    let had_dwarf = sections.contains_key(".debug_info");
    if had_dwarf {
        let before = p.funcs_info.len();
        match dwarf::import(p, &sections) {
            Ok(()) => p.info.push(("DWARF".into(), format!("{} functions", p.funcs_info.len() - before))),
            Err(e) => p.info.push(("DWARF".into(), format!("failed: {}", e))),
        }
    }
    let Some(path) = path else { return };
    let mut candidates = Vec::new();
    if let Some(hint) = &p.pdb_hint {
        let hint = Path::new(hint);
        candidates.push(hint.to_path_buf());
        if let Some(n) = hint.file_name() {
            candidates.push(path.with_file_name(n));
        }
    }
    candidates.push(path.with_extension("pdb"));
    // only look for a PDB when the file says it has one, or one sits next to it
    if let Some(pdb_path) = candidates.iter().find(|c| c.is_file()) {
        let before = p.funcs_info.len();
        match pdb::import(p, pdb_path) {
            Ok(()) => p.info.push(("PDB".into(), format!("{} ({} functions)", pdb_path.display(), p.funcs_info.len() - before))),
            Err(e) => p.info.push(("PDB".into(), format!("{}: {}", pdb_path.display(), e))),
        }
    }
}
