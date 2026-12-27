//! ELF loader (32/64-bit little-endian, i386 and x86-64).

use crate::bail;
use crate::error::Result;
use crate::memory::MemoryBlock;
use crate::program::{Arch, Export, Format, Import, Program, Symbol, SymbolKind};
use crate::util::Reader;
use std::collections::HashMap;

const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_EXEC: u64 = 4;
const PT_LOAD: u32 = 1;

struct Section {
    name: String,
    typ: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
}

#[derive(Clone)]
struct ElfSym {
    name: String,
    value: u64,
    size: u64,
    typ: u8,
    bind: u8,
    shndx: u16,
}

pub fn load(name: &str, data: &[u8]) -> Result<Program> {
    let r = Reader::new(data);
    if !data.starts_with(b"\x7fELF") {
        bail!("not an ELF file");
    }
    let is64 = match r.u8(4) {
        Some(1) => false,
        Some(2) => true,
        _ => bail!("bad ELF class"),
    };
    if r.u8(5) != Some(1) {
        bail!("big-endian ELF is not supported");
    }
    let e_type = r.u16(16).unwrap_or(0);
    let machine = r.u16(18).unwrap_or(0);
    let arch = match machine {
        3 => Arch::X86,
        62 => Arch::X86_64,
        m => bail!("unsupported ELF machine {}", m),
    };
    let (entry, phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if is64 {
        (
            r.u64(24).unwrap_or(0),
            r.u64(32).unwrap_or(0),
            r.u64(40).unwrap_or(0),
            r.u16(54).unwrap_or(0) as u64,
            r.u16(56).unwrap_or(0) as u64,
            r.u16(58).unwrap_or(0) as u64,
            r.u16(60).unwrap_or(0) as u64,
            r.u16(62).unwrap_or(0) as usize,
        )
    } else {
        (
            r.u32(24).unwrap_or(0) as u64,
            r.u32(28).unwrap_or(0) as u64,
            r.u32(32).unwrap_or(0) as u64,
            r.u16(42).unwrap_or(0) as u64,
            r.u16(44).unwrap_or(0) as u64,
            r.u16(46).unwrap_or(0) as u64,
            r.u16(48).unwrap_or(0) as u64,
            r.u16(50).unwrap_or(0) as usize,
        )
    };

    let mut p = Program::new(name, Format::Elf, arch);
    p.info.push(("Format".into(), Format::Elf.name().into()));
    p.info.push((
        "ELF Type".into(),
        match e_type {
            1 => "REL (relocatable)".into(),
            2 => "EXEC (executable)".into(),
            3 => "DYN (shared object / PIE)".into(),
            4 => "CORE".into(),
            t => format!("{}", t),
        },
    ));

    // Program headers.
    struct Seg {
        typ: u32,
        flags: u32,
        offset: u64,
        vaddr: u64,
        filesz: u64,
        memsz: u64,
    }
    let mut segs = Vec::new();
    for i in 0..phnum {
        let o = (phoff + i * phentsize) as usize;
        let s = if is64 {
            Seg {
                typ: r.u32(o).unwrap_or(0),
                flags: r.u32(o + 4).unwrap_or(0),
                offset: r.u64(o + 8).unwrap_or(0),
                vaddr: r.u64(o + 16).unwrap_or(0),
                filesz: r.u64(o + 32).unwrap_or(0),
                memsz: r.u64(o + 40).unwrap_or(0),
            }
        } else {
            Seg {
                typ: r.u32(o).unwrap_or(0),
                offset: r.u32(o + 4).unwrap_or(0) as u64,
                vaddr: r.u32(o + 8).unwrap_or(0) as u64,
                filesz: r.u32(o + 16).unwrap_or(0) as u64,
                memsz: r.u32(o + 20).unwrap_or(0) as u64,
                flags: r.u32(o + 24).unwrap_or(0),
            }
        };
        segs.push(s);
    }

    // Section headers.
    let mut secs: Vec<Section> = Vec::new();
    for i in 0..shnum {
        let o = (shoff + i * shentsize) as usize;
        let s = if is64 {
            Section {
                name: String::new(),
                typ: r.u32(o + 4).unwrap_or(0),
                flags: r.u64(o + 8).unwrap_or(0),
                addr: r.u64(o + 16).unwrap_or(0),
                offset: r.u64(o + 24).unwrap_or(0),
                size: r.u64(o + 32).unwrap_or(0),
                link: r.u32(o + 40).unwrap_or(0),
                entsize: r.u64(o + 56).unwrap_or(0),
            }
        } else {
            Section {
                name: String::new(),
                typ: r.u32(o + 4).unwrap_or(0),
                flags: r.u32(o + 8).unwrap_or(0) as u64,
                addr: r.u32(o + 12).unwrap_or(0) as u64,
                offset: r.u32(o + 16).unwrap_or(0) as u64,
                size: r.u32(o + 20).unwrap_or(0) as u64,
                link: r.u32(o + 24).unwrap_or(0),
                entsize: r.u32(o + 36).unwrap_or(0) as u64,
            }
        };
        let name_off = r.u32(o).unwrap_or(0);
        secs.push(s);
        secs.last_mut().unwrap().name = name_off.to_string(); // resolved below
    }
    if shstrndx < secs.len() {
        let stroff = secs[shstrndx].offset as usize;
        for s in secs.iter_mut() {
            let off: usize = s.name.parse().unwrap_or(0);
            s.name = r.cstr(stroff + off).unwrap_or_default();
        }
    }

    // Image base: Ghidra rebases position-independent images to 0x100000.
    let min_vaddr = secs
        .iter()
        .filter(|s| s.flags & SHF_ALLOC != 0 && s.addr != 0)
        .map(|s| s.addr)
        .chain(segs.iter().filter(|s| s.typ == PT_LOAD).map(|s| s.vaddr))
        .min()
        .unwrap_or(0);
    let is_rel = e_type == 1;
    let base: u64 = if (e_type == 3 && min_vaddr < 0x10000) || is_rel { 0x100000 } else { 0 };
    p.image_base = base + if is_rel { 0 } else { min_vaddr & !0xfff };

    // DWARF (not for relocatable objects: their addresses need relocation).
    if !is_rel {
        for s in &secs {
            if s.name.starts_with(".debug_") && s.flags & 0x800 == 0 {
                if let Some(b) = r.bytes(s.offset as usize, s.size as usize) {
                    p.debug_sections.insert(s.name.clone(), b.to_vec());
                }
            }
        }
        p.debug_bias = base;
    }

    // Memory blocks: prefer allocated sections, fall back to segments.
    let alloc_secs: Vec<usize> = (0..secs.len())
        .filter(|&i| secs[i].flags & SHF_ALLOC != 0 && secs[i].size > 0)
        .collect();
    let mut sec_addr: HashMap<usize, u64> = HashMap::new();
    if !alloc_secs.is_empty() {
        let mut rel_cursor = base; // for ET_REL, lay sections out sequentially
        for &i in &alloc_secs {
            let s = &secs[i];
            let start = if is_rel {
                let a = crate::util::align_up(rel_cursor, 16);
                rel_cursor = a + s.size;
                a
            } else {
                base + s.addr
            };
            sec_addr.insert(i, start);
            let init = s.typ != SHT_NOBITS;
            let bytes = if init {
                r.bytes(s.offset as usize, s.size as usize).unwrap_or(&[]).to_vec()
            } else {
                Vec::new()
            };
            p.file_map.push((start, s.offset as u64, bytes.len() as u64));
            p.memory.add_block(MemoryBlock {
                name: s.name.clone(),
                start,
                size: s.size,
                data: bytes,
                read: true,
                write: s.flags & SHF_WRITE != 0,
                exec: s.flags & SHF_EXEC != 0,
                initialized: init,
            });
        }
    } else {
        for (i, s) in segs.iter().filter(|s| s.typ == PT_LOAD).enumerate() {
            let bytes = r.bytes(s.offset as usize, s.filesz as usize).unwrap_or(&[]).to_vec();
            p.file_map.push((base + s.vaddr, s.offset as u64, bytes.len() as u64));
            p.memory.add_block(MemoryBlock {
                name: format!("segment_{}", i),
                start: base + s.vaddr,
                size: s.memsz,
                data: bytes,
                read: s.flags & 4 != 0,
                write: s.flags & 2 != 0,
                exec: s.flags & 1 != 0,
                initialized: true,
            });
        }
    }
    if !is_rel && entry != 0 {
        p.entry = Some(base + entry);
    }

    // Symbol tables.
    let read_syms = |idx: usize| -> Vec<ElfSym> {
        let s = &secs[idx];
        let strtab = secs.get(s.link as usize).map(|t| t.offset as usize).unwrap_or(0);
        let ent = if s.entsize != 0 { s.entsize } else if is64 { 24 } else { 16 };
        let n = s.size / ent;
        let mut out = Vec::new();
        for k in 0..n {
            let o = (s.offset + k * ent) as usize;
            let sym = if is64 {
                ElfSym {
                    name: r.cstr(strtab + r.u32(o).unwrap_or(0) as usize).unwrap_or_default(),
                    typ: r.u8(o + 4).unwrap_or(0) & 0xf,
                    bind: r.u8(o + 4).unwrap_or(0) >> 4,
                    shndx: r.u16(o + 6).unwrap_or(0),
                    value: r.u64(o + 8).unwrap_or(0),
                    size: r.u64(o + 16).unwrap_or(0),
                }
            } else {
                ElfSym {
                    name: r.cstr(strtab + r.u32(o).unwrap_or(0) as usize).unwrap_or_default(),
                    value: r.u32(o + 4).unwrap_or(0) as u64,
                    size: r.u32(o + 8).unwrap_or(0) as u64,
                    typ: r.u8(o + 12).unwrap_or(0) & 0xf,
                    bind: r.u8(o + 12).unwrap_or(0) >> 4,
                    shndx: r.u16(o + 14).unwrap_or(0),
                }
            };
            out.push(sym);
        }
        out
    };

    let mut symtabs: HashMap<usize, Vec<ElfSym>> = HashMap::new();
    for i in 0..secs.len() {
        if secs[i].typ == SHT_SYMTAB || secs[i].typ == SHT_DYNSYM {
            symtabs.insert(i, read_syms(i));
        }
    }

    let sym_addr = |s: &ElfSym| -> Option<u64> {
        if s.shndx == 0 || s.shndx >= 0xff00 {
            return if s.shndx == 0xfff1 { Some(s.value) } else { None };
        }
        if is_rel {
            sec_addr.get(&(s.shndx as usize)).map(|a| a + s.value)
        } else {
            Some(base + s.value)
        }
    };

    let mut defined = 0usize;
    for (&idx, syms) in &symtabs {
        let dynamic = secs[idx].typ == SHT_DYNSYM;
        for s in syms {
            if s.name.is_empty() || s.typ == 3 || s.typ == 4 {
                continue; // section / file symbols
            }
            let Some(addr) = sym_addr(s) else { continue };
            let kind = match s.typ {
                2 | 10 => SymbolKind::Function,
                1 => SymbolKind::Data,
                _ => SymbolKind::Label,
            };
            if addr == 0 && kind != SymbolKind::Function {
                continue;
            }
            p.symbols.add(Symbol {
                name: s.name.clone(),
                addr,
                kind,
                size: s.size,
                user: false,
                global: s.bind != 0,
            });
            defined += 1;
            if dynamic && s.bind != 0 && kind == SymbolKind::Function {
                p.exports.push(Export { name: s.name.clone(), addr, ordinal: None });
            }
        }
    }
    p.info.push(("Defined Symbols".into(), defined.to_string()));

    // Relocations → imports (GOT slots) and RELATIVE fixups.
    let ptr = if is64 { 8usize } else { 4 };
    let mut import_idx: HashMap<String, usize> = HashMap::new();
    let mut nrel = 0usize;
    for i in 0..secs.len() {
        let s = &secs[i];
        if s.typ != SHT_RELA && s.typ != SHT_REL {
            continue;
        }
        let rela = s.typ == SHT_RELA;
        let ent = if s.entsize != 0 {
            s.entsize
        } else {
            match (is64, rela) {
                (true, true) => 24,
                (true, false) => 16,
                (false, true) => 12,
                (false, false) => 8,
            }
        };
        let syms = symtabs.get(&(s.link as usize));
        for k in 0..s.size / ent {
            let o = (s.offset + k * ent) as usize;
            let (off, typ, symi, addend) = if is64 {
                let info = r.u64(o + 8).unwrap_or(0);
                (
                    r.u64(o).unwrap_or(0),
                    (info & 0xffff_ffff) as u32,
                    (info >> 32) as usize,
                    if rela { r.u64(o + 16).unwrap_or(0) as i64 } else { 0 },
                )
            } else {
                let info = r.u32(o + 4).unwrap_or(0);
                (
                    r.u32(o).unwrap_or(0) as u64,
                    info & 0xff,
                    (info >> 8) as usize,
                    if rela { r.u32(o + 8).unwrap_or(0) as i32 as i64 } else { 0 },
                )
            };
            if is_rel {
                continue; // object-file relocations are not applied
            }
            let where_ = base + off;
            nrel += 1;
            let sym = syms.and_then(|v| v.get(symi)).cloned();
            match typ {
                8 => {
                    // RELATIVE
                    let a = if rela {
                        addend as u64
                    } else {
                        p.memory.read_uint(where_, ptr).unwrap_or(0)
                    };
                    p.memory.write_uint(where_, base.wrapping_add(a), ptr);
                }
                1 | 6 | 7 => {
                    // R_*_64/32, GLOB_DAT, JUMP_SLOT
                    let Some(sym) = sym else { continue };
                    if sym.name.is_empty() {
                        continue;
                    }
                    if let Some(a) = sym_addr(&sym) {
                        p.memory.write_uint(where_, a.wrapping_add(addend as u64), ptr);
                        continue;
                    }
                    let idx = *import_idx.entry(sym.name.clone()).or_insert_with(|| {
                        p.imports.push(Import {
                            name: sym.name.clone(),
                            library: "<EXTERNAL>".into(),
                            ext_addr: 0,
                            slots: Vec::new(),
                        });
                        p.imports.len() - 1
                    });
                    if typ != 1 || addend == 0 {
                        p.imports[idx].slots.push(where_);
                    }
                }
                _ => {}
            }
        }
    }
    p.info.push(("Relocations".into(), nrel.to_string()));

    // Needed libraries from .dynamic (DT_NEEDED) for display.
    if let Some(dynsec) = secs.iter().find(|s| s.name == ".dynamic") {
        let strtab = secs.get(dynsec.link as usize).map(|t| t.offset as usize).unwrap_or(0);
        let ent = if is64 { 16 } else { 8 };
        let mut libs = Vec::new();
        for k in 0..dynsec.size / ent {
            let o = (dynsec.offset + k * ent) as usize;
            let (tag, val) = if is64 {
                (r.u64(o).unwrap_or(0), r.u64(o + 8).unwrap_or(0))
            } else {
                (r.u32(o).unwrap_or(0) as u64, r.u32(o + 4).unwrap_or(0) as u64)
            };
            if tag == 0 {
                break;
            }
            if tag == 1 {
                libs.push(r.cstr(strtab + val as usize).unwrap_or_default());
            }
        }
        if !libs.is_empty() {
            p.info.push(("Required Libraries".into(), libs.join(", ")));
        }
    }

    if let Some(got) = secs.iter().find(|s| s.name == ".got.plt").or(secs.iter().find(|s| s.name == ".got")) {
        p.got_base = Some(base + got.addr);
    }

    p.finalize_externals();
    if let Some(e) = p.entry {
        if p.symbols.name_at(e).is_none() {
            p.symbols.add(Symbol {
                name: "entry".into(),
                addr: e,
                kind: SymbolKind::Function,
                size: 0,
                user: false,
                global: true,
            });
        }
    }
    p.info.push(("Image Base".into(), format!("0x{:x}", p.image_base)));
    Ok(p)
}
