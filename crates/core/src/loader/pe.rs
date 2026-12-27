//! PE/COFF loader (PE32 and PE32+).

use crate::bail;
use crate::error::Result;
use crate::memory::MemoryBlock;
use crate::program::{Arch, Export, Format, Import, Program, Symbol, SymbolKind};
use crate::util::Reader;

struct Sec {
    name: String,
    vsize: u32,
    va: u32,
    raw_size: u32,
    raw_ptr: u32,
    chars: u32,
}

pub fn load(name: &str, data: &[u8]) -> Result<Program> {
    let r = Reader::new(data);
    if r.u16(0) != Some(0x5a4d) {
        bail!("missing MZ signature");
    }
    let pe = r.u32(0x3c).unwrap_or(0) as usize;
    if r.u32(pe) != Some(0x4550) {
        bail!("missing PE signature");
    }
    let coff = pe + 4;
    let machine = r.u16(coff).unwrap_or(0);
    let nsec = r.u16(coff + 2).unwrap_or(0) as usize;
    let timestamp = r.u32(coff + 4).unwrap_or(0);
    let symptr = r.u32(coff + 8).unwrap_or(0) as usize;
    let nsyms = r.u32(coff + 12).unwrap_or(0) as usize;
    let opt_size = r.u16(coff + 16).unwrap_or(0) as usize;
    let chars = r.u16(coff + 18).unwrap_or(0);
    let arch = match machine {
        0x14c => Arch::X86,
        0x8664 => Arch::X86_64,
        m => bail!("unsupported PE machine 0x{:x}", m),
    };
    let opt = coff + 20;
    let magic = r.u16(opt).unwrap_or(0);
    let plus = match magic {
        0x10b => false,
        0x20b => true,
        m => bail!("bad optional header magic 0x{:x}", m),
    };
    let entry_rva = r.u32(opt + 16).unwrap_or(0) as u64;
    let image_base = if plus { r.u64(opt + 24).unwrap_or(0) } else { r.u32(opt + 28).unwrap_or(0) as u64 };
    let size_headers = r.u32(opt + 60).unwrap_or(0x400) as u64;
    let subsystem = r.u16(opt + 68).unwrap_or(0);
    let (ndirs, dirs) = if plus {
        (r.u32(opt + 108).unwrap_or(0) as usize, opt + 112)
    } else {
        (r.u32(opt + 92).unwrap_or(0) as usize, opt + 96)
    };
    let dir = |i: usize| -> (u32, u32) {
        if i >= ndirs {
            return (0, 0);
        }
        (r.u32(dirs + i * 8).unwrap_or(0), r.u32(dirs + i * 8 + 4).unwrap_or(0))
    };

    let mut p = Program::new(name, Format::Pe, arch);
    p.image_base = image_base;
    p.info.push(("Format".into(), Format::Pe.name().into()));
    p.info.push(("PE Type".into(), if plus { "PE32+".into() } else { "PE32".into() }));
    p.info.push(("Timestamp".into(), format!("0x{:08x}", timestamp)));
    p.info.push((
        "Subsystem".into(),
        match subsystem {
            1 => "Native".into(),
            2 => "Windows GUI".into(),
            3 => "Windows Console".into(),
            10 => "EFI Application".into(),
            s => s.to_string(),
        },
    ));
    p.info.push(("DLL".into(), (chars & 0x2000 != 0).to_string()));

    // COFF string table (for long section names and symbols).
    let strtab = if symptr != 0 { symptr + nsyms * 18 } else { 0 };

    // Headers block.
    let hsize = size_headers.min(data.len() as u64);
    p.file_map.push((image_base, 0, hsize));
    p.memory.add_block(MemoryBlock {
        name: "Headers".into(),
        start: image_base,
        size: hsize,
        data: data[..hsize as usize].to_vec(),
        read: true,
        write: false,
        exec: false,
        initialized: true,
    });

    let sec_table = opt + opt_size;
    let mut secs = Vec::new();
    for i in 0..nsec {
        let o = sec_table + i * 40;
        let raw_name = r.bytes(o, 8).unwrap_or(&[0; 8]);
        let end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let mut nm = String::from_utf8_lossy(&raw_name[..end]).into_owned();
        if let Some(rest) = nm.strip_prefix('/') {
            if let (Ok(off), true) = (rest.parse::<usize>(), strtab != 0) {
                nm = r.cstr(strtab + off).unwrap_or(nm);
            }
        }
        secs.push(Sec {
            name: nm,
            vsize: r.u32(o + 8).unwrap_or(0),
            va: r.u32(o + 12).unwrap_or(0),
            raw_size: r.u32(o + 16).unwrap_or(0),
            raw_ptr: r.u32(o + 20).unwrap_or(0),
            chars: r.u32(o + 36).unwrap_or(0),
        });
    }
    for s in &secs {
        let size = if s.vsize != 0 { s.vsize } else { s.raw_size } as u64;
        let take = (s.raw_size as u64).min(size) as usize;
        let bytes = r.bytes(s.raw_ptr as usize, take).map(|b| b.to_vec()).unwrap_or_else(|| {
            data.get(s.raw_ptr as usize..).map(|b| b[..b.len().min(take)].to_vec()).unwrap_or_default()
        });
        p.file_map.push((image_base + s.va as u64, s.raw_ptr as u64, bytes.len() as u64));
        if s.name.starts_with(".debug_") {
            p.debug_sections.insert(s.name.clone(), bytes.clone());
        }
        p.memory.add_block(MemoryBlock {
            name: s.name.clone(),
            start: image_base + s.va as u64,
            size,
            data: bytes,
            read: s.chars & 0x4000_0000 != 0,
            write: s.chars & 0x8000_0000 != 0,
            exec: s.chars & 0x2000_0000 != 0 || s.chars & 0x20 != 0,
            initialized: s.raw_size != 0,
        });
    }

    // Room for one more section: a free header slot, and page-aligned sections.
    let header = sec_table + nsec * 40;
    let section_align = r.u32(opt + 32).unwrap_or(0) as u64;
    if section_align == 0x1000 && header + 40 <= hsize as usize && data[header..header + 40].iter().all(|&b| b == 0) {
        let virtual_top = secs.iter().map(|s| s.va as u64 + if s.vsize != 0 { s.vsize } else { s.raw_size } as u64).max().unwrap_or(0x1000);
        p.hook_area = Some(image_base + crate::util::align_up(virtual_top, section_align));
    }

    // Helpers that read through the mapped image (RVA based).
    let rva_u32 = |p: &Program, rva: u64| p.memory.read_u32(image_base + rva).unwrap_or(0);
    let rva_str = |p: &Program, rva: u64| p.memory.read_cstring(image_base + rva, 512).unwrap_or_default();

    // Imports (directory 1).
    let (imp_rva, _) = dir(1);
    if imp_rva != 0 {
        let psz = if plus { 8u64 } else { 4 };
        let mut d = imp_rva as u64;
        for _ in 0..4096 {
            let ilt = rva_u32(&p, d) as u64;
            let name_rva = rva_u32(&p, d + 12) as u64;
            let iat = rva_u32(&p, d + 16) as u64;
            if name_rva == 0 && iat == 0 {
                break;
            }
            let lib = rva_str(&p, name_rva);
            let lookup = if ilt != 0 { ilt } else { iat };
            let mut k = 0u64;
            loop {
                let ent = p.memory.read_uint(image_base + lookup + k * psz, psz as usize).unwrap_or(0);
                if ent == 0 {
                    break;
                }
                let ord_flag = if plus { 1u64 << 63 } else { 1u64 << 31 };
                let fname = if ent & ord_flag != 0 {
                    format!("{}_Ordinal_{}", lib.trim_end_matches(".dll").trim_end_matches(".DLL"), ent & 0xffff)
                } else {
                    rva_str(&p, (ent & 0x7fff_ffff) + 2)
                };
                p.imports.push(Import {
                    name: fname,
                    library: lib.clone(),
                    ext_addr: 0,
                    slots: vec![image_base + iat + k * psz],
                });
                k += 1;
                if k > 65536 {
                    break;
                }
            }
            d += 20;
        }
    }

    // Exports (directory 0).
    let (exp_rva, exp_size) = dir(0);
    if exp_rva != 0 {
        let e = exp_rva as u64;
        let ord_base = rva_u32(&p, e + 16);
        let nfuncs = rva_u32(&p, e + 20) as u64;
        let nnames = rva_u32(&p, e + 24) as u64;
        let funcs = rva_u32(&p, e + 28) as u64;
        let names = rva_u32(&p, e + 32) as u64;
        let ords = rva_u32(&p, e + 36) as u64;
        let mut named = std::collections::HashMap::new();
        for i in 0..nnames.min(1 << 20) {
            let nrva = rva_u32(&p, names + i * 4) as u64;
            let ord = p.memory.read_u16(image_base + ords + i * 2).unwrap_or(0) as u64;
            named.insert(ord, rva_str(&p, nrva));
        }
        for i in 0..nfuncs.min(1 << 20) {
            let frva = rva_u32(&p, funcs + i * 4) as u64;
            if frva == 0 {
                continue;
            }
            if frva >= exp_rva as u64 && frva < exp_rva as u64 + exp_size as u64 {
                continue; // forwarder
            }
            let ordinal = ord_base + i as u32;
            let name = named.get(&i).cloned().unwrap_or_else(|| format!("Ordinal_{}", ordinal));
            p.exports.push(Export { name, addr: image_base + frva, ordinal: Some(ordinal) });
        }
    }

    // Base relocations (directory 5).
    let (rel_rva, rel_size) = dir(5);
    let mut at = 0u64;
    while rel_rva != 0 && at + 8 <= rel_size as u64 {
        let page = rva_u32(&p, rel_rva as u64 + at) as u64;
        let size = rva_u32(&p, rel_rva as u64 + at + 4) as u64;
        if size < 8 || size > rel_size as u64 {
            break;
        }
        for i in 0..(size - 8) / 2 {
            let e = p.memory.read_u16(image_base + rel_rva as u64 + at + 8 + i * 2).unwrap_or(0) as u64;
            if e >> 12 != 0 {
                p.relocs.insert(image_base + page + (e & 0xfff));
            }
        }
        at += size;
    }

    // Debug directory (6): the CodeView record names the PDB.
    let (dbg_rva, dbg_size) = dir(6);
    if dbg_rva != 0 {
        for i in 0..(dbg_size as u64 / 28).min(16) {
            let e = dbg_rva as u64 + i * 28;
            let file_off = rva_u32(&p, e + 24) as usize;
            if rva_u32(&p, e + 12) == 2 && r.bytes(file_off, 4) == Some(b"RSDS") {
                p.pdb_hint = r.cstr(file_off + 24);
            }
        }
    }

    // Exception directory (x64 .pdata) gives precise function starts.
    let (exc_rva, exc_size) = dir(3);
    if plus && exc_rva != 0 {
        for i in 0..(exc_size as u64 / 12) {
            let begin = rva_u32(&p, exc_rva as u64 + i * 12) as u64;
            if begin != 0 {
                p.function_hints.push(image_base + begin);
            }
        }
    }

    // COFF symbol table (MinGW keeps one).
    let mut ncoff = 0;
    if symptr != 0 && nsyms != 0 && symptr + nsyms * 18 <= data.len() {
        let mut i = 0;
        while i < nsyms {
            let o = symptr + i * 18;
            let name = if r.u32(o) == Some(0) {
                r.cstr(strtab + r.u32(o + 4).unwrap_or(0) as usize).unwrap_or_default()
            } else {
                let raw = r.bytes(o, 8).unwrap_or(&[]);
                let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                String::from_utf8_lossy(&raw[..end]).into_owned()
            };
            let value = r.u32(o + 8).unwrap_or(0) as u64;
            let secn = r.u16(o + 12).unwrap_or(0) as i16;
            let typ = r.u16(o + 14).unwrap_or(0);
            let class = r.u8(o + 16).unwrap_or(0);
            let naux = r.u8(o + 17).unwrap_or(0) as usize;
            i += 1 + naux;
            if secn <= 0 || (secn as usize) > secs.len() || name.is_empty() {
                continue;
            }
            if !(class == 2 || class == 3 || class == 6) || name.starts_with('.') {
                continue;
            }
            let sec = &secs[secn as usize - 1];
            let addr = image_base + sec.va as u64 + value;
            let is_func = (typ >> 4) & 3 == 2 || (sec.chars & 0x2000_0000 != 0 && class == 2);
            p.symbols.add(Symbol {
                name,
                addr,
                kind: if is_func { SymbolKind::Function } else { SymbolKind::Data },
                size: 0,
                user: false,
                global: class == 2,
            });
            ncoff += 1;
        }
    }
    if ncoff > 0 {
        p.info.push(("COFF Symbols".into(), ncoff.to_string()));
    }

    for e in p.exports.clone() {
        p.symbols.add(Symbol {
            name: e.name,
            addr: e.addr,
            kind: if p.memory.is_exec(e.addr) { SymbolKind::Function } else { SymbolKind::Data },
            size: 0,
            user: false,
            global: true,
        });
    }

    p.finalize_externals();
    if entry_rva != 0 {
        let e = image_base + entry_rva;
        p.entry = Some(e);
        p.symbols.add(Symbol { name: "entry".into(), addr: e, kind: SymbolKind::Function, size: 0, user: false, global: true });
    }
    p.info.push(("Image Base".into(), format!("0x{:x}", image_base)));
    Ok(p)
}
