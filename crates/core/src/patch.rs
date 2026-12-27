//! Changing a program: assembling over instructions and writing the changed
//! bytes into a copy of the file.

use crate::analysis::Analysis;
use crate::arch::x86::{asm, decode, Flow, Insn, Operand};
use crate::memory::{Addr, MemoryBlock};
use crate::program::{Format, Import, Program};
use std::collections::BTreeMap;

/// Size of the section added to a PE file for the user's code.
pub const HOOK_AREA_SIZE: u64 = 0x1000;

/// The address of a function, symbol or generated label.
pub fn resolve_name(prog: &Program, an: &Analysis, name: &str) -> Option<Addr> {
    if let Some(f) = an.functions.values().find(|f| f.name == name) {
        return Some(f.entry);
    }
    if let Some(a) = prog.symbols.lookup(name) {
        return Some(a);
    }
    if let Some((a, _)) = an.auto_names.iter().find(|(_, n)| *n == name) {
        return Some(*a);
    }
    // the listing's generated names (LAB_, DAT_, s_, PTR_...) end in their address
    let a = u64::from_str_radix(name.rsplit_once('_')?.1, 16).ok()?;
    (name.starts_with("FUN_") || an.name_for(prog, a).as_deref() == Some(name)).then_some(a)
}

/// Assemble at `addr`, with the program's names usable as operands.
fn assemble_named(prog: &Program, an: &Analysis, addr: Addr, text: &str) -> Result<Vec<u8>, String> {
    asm::assemble_all(text, addr, prog.arch.is_64(), &|n: &str| resolve_name(prog, an, n))
}

/// The bytes to write at `addr` for the assembly `text`. Where they end inside
/// an instruction, the rest of it is filled with NOPs.
pub fn assemble(prog: &Program, an: &Analysis, addr: Addr, text: &str) -> Result<Vec<u8>, String> {
    let mut bytes = assemble_named(prog, an, addr, text)?;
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

/// What has to be written to make the code at one address run the user's code.
pub struct Hook {
    /// Where the user's code starts.
    pub cave: Addr,
    pub writes: Vec<(Addr, Vec<u8>)>,
    /// Changes that stay when this one is reverted.
    pub keep: Vec<(Addr, Vec<u8>)>,
    /// Bytes of original instructions replaced by the jump.
    pub replaced: usize,
    pub notes: Vec<String>,
}

pub(crate) fn jmp(from: Addr, to: Addr) -> Result<Vec<u8>, String> {
    let rel = i32::try_from(to.wrapping_sub(from + 5) as i64).map_err(|_| "the jump does not reach that far".to_string())?;
    let mut out = vec![0xe9];
    out.extend(rel.to_le_bytes());
    Ok(out)
}

/// The instruction as it must be encoded to do the same at `to`.
fn relocate(prog: &Program, i: &Insn, bytes: &[u8], to: Addr) -> Result<Vec<u8>, String> {
    let is64 = prog.arch.is_64();
    let cannot = || format!("cannot move the instruction at {:x} ({})", i.addr, i.mn);
    let rel32 = |mut op: Vec<u8>, target: Addr| {
        let end = to + op.len() as u64 + 4;
        let rel = i32::try_from(target.wrapping_sub(end) as i64).map_err(|_| cannot())?;
        op.extend(rel.to_le_bytes());
        Ok::<_, String>(op)
    };
    if let Some(Operand::Rel(target)) = i.ops.first() {
        return match (i.mn, i.cc) {
            ("CALL", _) => rel32(vec![0xe8], *target),
            ("JMP", _) => rel32(vec![0xe9], *target),
            (m, Some(cc)) if m.starts_with('J') => rel32(vec![0x0f, 0x80 + cc], *target),
            _ => Err(cannot()),
        };
    }
    let Some(mem) = i.ops.iter().filter_map(|o| o.mem()).find(|m| m.is_rip_relative()) else { return Ok(bytes.to_vec()) };
    // the displacement sits before the immediate, if there is one
    let target = i.end().wrapping_add(mem.disp as u64);
    let old = (mem.disp as i32).to_le_bytes();
    let new = i32::try_from(target.wrapping_sub(to + i.len as u64) as i64).map_err(|_| cannot())?;
    for imm in [0, 1, 2, 4] {
        let Some(at) = bytes.len().checked_sub(4 + imm) else { continue };
        if bytes[at..at + 4] != old {
            continue;
        }
        let mut moved = bytes.to_vec();
        moved[at..at + 4].copy_from_slice(&new.to_le_bytes());
        let Some(d) = decode(&moved, to, is64) else { continue };
        let same = d.mn == i.mn
            && d.len == i.len
            && d.ops.len() == i.ops.len()
            && d.ops.iter().zip(&i.ops).all(|(a, b)| match (a, b) {
                (Operand::Mem(a), Operand::Mem(b)) if b.is_rip_relative() => d.end().wrapping_add(a.disp as u64) == target,
                _ => a == b,
            });
        if same {
            return Ok(moved);
        }
    }
    Err(cannot())
}

/// A free place for `len` bytes of code: in the section added to a PE file,
/// else in padding between functions.
pub(crate) fn find_cave(prog: &Program, an: &Analysis, patches: &BTreeMap<Addr, u8>, len: u64) -> Option<Addr> {
    if let Some(area) = prog.hook_area {
        // one untouched byte between hooks keeps their patches apart
        let used = patches.range(area..area + HOOK_AREA_SIZE).next_back().map_or(area, |(&a, _)| crate::util::align_up(a + 2, 16));
        return (used + len <= area + HOOK_AREA_SIZE).then_some(used);
    }
    for b in prog.memory.blocks().iter().filter(|b| b.exec) {
        let mut at = 0;
        while at < b.data.len() {
            let fill = b.data[at];
            let run = b.data[at..].iter().take_while(|&&x| x == fill).count();
            if matches!(fill, 0 | 0x90 | 0xcc) {
                // the first bytes of a run can be the end of an instruction
                let start = crate::util::align_up(b.start + at as u64 + 4, 16);
                let end = b.start + (at + run) as u64;
                if start + len <= end
                    && patches.range(start.saturating_sub(1)..=start + len).next().is_none()
                    && an.insns.range(start..start + len).all(|(_, i)| matches!(i.mn, "NOP" | "INT3" | "ADD"))
                    && an.xrefs_to.range(start..start + len).next().is_none()
                {
                    return Some(start);
                }
            }
            at += run;
        }
    }
    None
}

/// Make execution go from `addr` through the assembly `text` and back.
///
/// The instructions the jump overwrites run after the new code, or where a line
/// says `original`; a line `replace` drops them.
pub fn hook(prog: &Program, an: &Analysis, patches: &BTreeMap<Addr, u8>, addr: Addr, text: &str) -> Result<Hook, String> {
    let is64 = prog.arch.is_64();
    if !prog.memory.is_exec(addr) || !an.insns.contains_key(&addr) {
        return Err("choose the address of an instruction".into());
    }
    let mut lines: Vec<&str> = text.split([';', '\n']).map(str::trim).filter(|l| !l.is_empty()).collect();
    let replace = lines.iter().any(|l| l.eq_ignore_ascii_case("replace"));
    lines.retain(|l| !l.eq_ignore_ascii_case("replace"));
    let split = lines.iter().position(|l| l.eq_ignore_ascii_case("original"));
    let (before, after) = match split {
        Some(n) => (lines[..n].join(";"), lines[n + 1..].join(";")),
        None => (lines.join(";"), String::new()),
    };

    // whole instructions covering the five bytes of the jump
    let mut moved: Vec<Insn> = Vec::new();
    let mut end = addr;
    let mut ended = false;
    while end < addr + 5 {
        if ended {
            // after a jump or return only padding may be overwritten
            match prog.memory.read_u8(end) {
                Some(0xcc | 0x90) => end += 1,
                _ => return Err("there are less than 5 bytes before other code starts; choose an earlier address".into()),
            }
            continue;
        }
        let i = decode(prog.memory.bytes_from(end), end, is64).ok_or("cannot decode the instructions there")?;
        end = i.end();
        ended = matches!(i.flow(), Flow::Jump(_) | Flow::IndirectJump | Flow::Return | Flow::Halt);
        moved.push(i);
    }
    for a in addr + 1..end {
        let jumped_to = an.functions.contains_key(&a) || an.xrefs_to.get(&a).is_some_and(|v| !v.is_empty()) || an.functions.values().any(|f| f.blocks.contains_key(&a));
        if jumped_to {
            return Err(format!("{:x} is jumped to and would be inside the jump; choose another address", a));
        }
    }

    let mut notes = Vec::new();
    let mut writes = Vec::new();
    let mut keep = Vec::new();
    keep_base(prog, addr, end, !is64, &mut keep, &mut notes)?;

    // assemble once to learn the size, then at the place found
    let build = |cave: Addr| -> Result<Vec<u8>, String> {
        let mut code = Vec::new();
        if !before.is_empty() {
            code.extend(assemble_named(prog, an, cave, &before)?);
        }
        if !replace {
            for i in &moved {
                let bytes = prog.memory.read_bytes(i.addr, i.len as usize).ok_or("cannot read the instructions there")?;
                let at = cave + code.len() as u64;
                code.extend(relocate(prog, i, &bytes, at)?);
            }
        }
        if !after.is_empty() {
            let at = cave + code.len() as u64;
            code.extend(assemble_named(prog, an, at, &after)?);
        }
        let at = cave + code.len() as u64;
        code.extend(jmp(at, end)?);
        Ok(code)
    };
    let near = prog.hook_area.unwrap_or(addr);
    let size = build(near)?.len() as u64 + 16;
    let cave = find_cave(prog, an, patches, size).ok_or("there is no free space left for the code")?;
    let code = build(cave)?;
    let mut site = jmp(addr, cave)?;
    site.resize((end - addr) as usize, 0x90);
    writes.push((cave, code));
    writes.push((addr, site));
    Ok(Hook { cave, writes, keep, replaced: (end - addr) as usize, notes })
}

/// Make sure the bytes `start..end` can be replaced in a file Windows loads:
/// switch ASLR off where 32-bit absolute addresses need it.
pub(crate) fn keep_base(prog: &Program, start: Addr, end: Addr, absolute: bool, keep: &mut Vec<(Addr, Vec<u8>)>, notes: &mut Vec<String>) -> Result<(), String> {
    if prog.format != Format::Pe {
        return Ok(());
    }
    let is64 = prog.arch.is_64();
    let relocated = prog.relocs.range(start.saturating_sub(7)..end).any(|&r| r + if is64 { 8 } else { 4 } > start);
    let dll = prog.info.iter().any(|(k, v)| k == "DLL" && v == "true");
    if relocated && (is64 || dll) {
        return Err("Windows rewrites an address in these instructions when it loads the file; they cannot be changed".into());
    }
    // 32-bit code holds absolute addresses: the image must stay where it is
    if !is64 && (relocated || absolute) && !dll && !prog.relocs.is_empty() && keep.is_empty() {
        let pe = prog.memory.read_u32(prog.image_base + 0x3c).unwrap_or(0) as u64;
        let at = prog.image_base + pe + 24 + 70;
        if let Some(flags) = prog.memory.read_u16(at).filter(|f| f & 0x40 != 0) {
            keep.push((at, (flags & !0x40).to_le_bytes().to_vec()));
            notes.push("ASLR is switched off in the file, so that absolute addresses stay right".to_string());
        }
    }
    Ok(())
}

/// An import by name, or `library!name`.
pub fn find_import<'a>(prog: &'a Program, name: &str) -> Option<&'a Import> {
    let (library, name) = match name.split_once('!') {
        Some((l, n)) => (Some(l), n),
        None => (None, name),
    };
    prog.imports.iter().find(|i| i.name == name && library.is_none_or(|l| i.library.eq_ignore_ascii_case(l)))
}

/// The pointer the instruction reads, when it is at a fixed address.
fn reads_slot(i: &Insn, slot: Addr) -> bool {
    i.ops.iter().filter_map(|o| o.mem()).any(|m| {
        let at = if m.is_rip_relative() {
            i.end().wrapping_add(m.disp as u64)
        } else if m.base.is_none() && m.index.is_none() && !i.mode64 {
            m.disp as u64 & 0xffff_ffff
        } else {
            return false;
        };
        at == slot
    })
}

/// The instruction changed to use the function at `cave` instead of the one
/// the pointer it reads leads to; `None` if that cannot be done.
fn use_instead(i: &Insn, b: &[u8], cave: Addr) -> Option<Vec<u8>> {
    let rel = |end: Addr| i32::try_from(cave.wrapping_sub(end) as i64).ok().map(i32::to_le_bytes);
    let mut out = match i.mn {
        "CALL" | "JMP" => {
            let mut v = vec![if i.mn == "CALL" { 0xe8 } else { 0xe9 }];
            v.extend(rel(i.addr + 5)?);
            v
        }
        "MOV" if i.mode64 => {
            // mov r64, [rip+x] becomes lea r64, [rip+cave]
            if b.len() != 7 || b[0] & 0xf8 != 0x48 || b[1] != 0x8b || b[2] & 0xc7 != 5 {
                return None;
            }
            let mut v = vec![b[0], 0x8d, b[2]];
            v.extend(rel(i.end())?);
            v
        }
        "MOV" => {
            let reg = match b {
                [0xa1, ..] if b.len() == 5 => 0,
                [0x8b, m, ..] if b.len() == 6 && m & 0xc7 == 5 => m >> 3 & 7,
                _ => return None,
            };
            let mut v = vec![0xb8 + reg];
            v.extend(u32::try_from(cave).ok()?.to_le_bytes());
            v
        }
        _ => return None,
    };
    if out.len() > i.len as usize {
        return None;
    }
    out.resize(i.len as usize, 0x90);
    Some(out)
}

/// Make every call of an import run the user's assembly instead.
///
/// The code is the whole function; a `ret` is added if it does not end in one.
/// A line `original` goes on in the imported function, `call original` calls it.
pub fn redirect_import(prog: &Program, an: &Analysis, patches: &BTreeMap<Addr, u8>, name: &str, text: &str) -> Result<Hook, String> {
    let import = find_import(prog, name).ok_or_else(|| format!("there is no import '{}'", name))?;
    let slot = *import.slots.first().ok_or("this import has no pointer in the file")?;
    let is64 = prog.arch.is_64();
    let lines: Vec<&str> = text.split([';', '\n']).map(str::trim).filter(|l| !l.is_empty()).collect();
    let build = |cave: Addr| -> Result<Vec<u8>, String> {
        let mut code = Vec::new();
        let mut ended = false;
        for line in &lines {
            let at = cave + code.len() as u64;
            let words = line.split_whitespace().map(str::to_ascii_lowercase).collect::<Vec<_>>().join(" ");
            ended = words == "original" || words.starts_with("ret") || words.starts_with("jmp ");
            let through = match words.as_str() {
                "original" => Some(0x25),
                "call original" => Some(0x15),
                _ => None,
            };
            match through {
                Some(modrm) => {
                    let operand = if is64 { slot.wrapping_sub(at + 6) as u32 } else { slot as u32 };
                    code.extend([0xff, modrm]);
                    code.extend(operand.to_le_bytes());
                }
                None => code.extend(assemble_named(prog, an, at, line)?),
            }
        }
        if !ended {
            code.push(0xc3);
        }
        Ok(code)
    };

    let users: Vec<&Insn> = an.insns.values().filter(|i| reads_slot(i, slot)).collect();
    let near = prog.hook_area.or(users.first().map(|i| i.addr)).ok_or_else(|| format!("no use of '{}' was found in the code", name))?;
    let size = build(near)?.len() as u64 + 16;
    let cave = find_cave(prog, an, patches, size).ok_or("there is no free space left for the code")?;
    let mut writes = vec![(cave, build(cave)?)];
    let (mut keep, mut notes) = (Vec::new(), Vec::new());
    let mut missed = Vec::new();
    for i in users {
        let bytes = prog.memory.read_bytes(i.addr, i.len as usize).ok_or("cannot read the code")?;
        match use_instead(i, &bytes, cave) {
            Some(new) => {
                keep_base(prog, i.addr, i.end(), !is64, &mut keep, &mut notes)?;
                writes.push((i.addr, new));
            }
            None => missed.push(format!("{:x}", i.addr)),
        }
    }
    let replaced = writes.len() - 1;
    if replaced == 0 {
        return Err(format!("no call of '{}' that can be changed was found", name));
    }
    if !missed.is_empty() {
        notes.push(format!("still using the import: {}", missed.join(", ")));
    }
    Ok(Hook { cave, writes, keep, replaced, notes })
}

/// Have Windows take one imported function from another DLL (a PE file).
///
/// The import table is rebuilt in the added section; the pointer the program
/// reads stays where it is.
pub fn reimport(prog: &Program, an: &Analysis, patches: &BTreeMap<Addr, u8>, name: &str, dll: &str, new_name: Option<&str>) -> Result<Hook, String> {
    if prog.format != Format::Pe || prog.hook_area.is_none() {
        return Err("only a PE file with room for one more section can import from another DLL".into());
    }
    if dll.is_empty() || !dll.is_ascii() || new_name.is_some_and(|n| !n.is_ascii()) {
        return Err("name the DLL, e.g. mylib.dll".into());
    }
    let import = find_import(prog, name).ok_or_else(|| format!("there is no import '{}'", name))?;
    let slot = *import.slots.first().ok_or("this import has no pointer in the file")?;
    let base = prog.image_base;
    let psz = prog.ptr_size() as u64;
    let read = |a: Addr| prog.memory.read_u32(a).map(u64::from).ok_or("the import table is damaged");
    let opt = base + read(base + 0x3c)? + 24;
    let dirs = opt + if prog.arch.is_64() { 112 } else { 96 };
    let table = base + read(dirs + 8)?;

    // descriptors: lookup table, time stamp, forwarder, library name, pointers
    let mut list: Vec<[u32; 5]> = Vec::new();
    for n in 0..4096 {
        let mut d = [0u32; 5];
        for (k, v) in d.iter_mut().enumerate() {
            *v = read(table + n * 20 + k as u64 * 4)? as u32;
        }
        if d[3] == 0 && d[4] == 0 {
            break;
        }
        list.push(d);
    }
    let entry_at = |lookup: u32, k: u64| prog.memory.read_uint(base + lookup as u64 + k * psz, psz as usize).unwrap_or(0);
    let mut found = None;
    for (n, d) in list.iter().enumerate() {
        let first = base + d[4] as u64;
        if slot < first || d[0] == 0 || d[0] == d[4] {
            continue;
        }
        let k = (slot - first) / psz;
        if k < 65536 && (0..=k).all(|j| entry_at(d[0], j) != 0) {
            found = Some((n, k));
        }
    }
    let (n, k) = found.ok_or("this file keeps no import lookup table for that function")?;
    let old = list[n];
    let entry = entry_at(old[0], k);

    let build = |cave: Addr| -> Result<(Vec<u8>, u32, u32), String> {
        let rva = |off: usize| u32::try_from(cave + off as u64 - base).map_err(|_| "the image is too large".to_string());
        // the new lookup table: one entry and the end
        let mut blob = vec![0u8; 2 * psz as usize];
        let value = match new_name {
            Some(f) => {
                let at = rva(blob.len())? as u64;
                blob.extend([0, 0]);
                blob.extend(f.bytes());
                blob.push(0);
                at
            }
            None => entry,
        };
        blob[..psz as usize].copy_from_slice(&value.to_le_bytes()[..psz as usize]);
        let library = rva(blob.len())?;
        blob.extend(dll.bytes());
        blob.push(0);
        blob.resize(blob.len().div_ceil(4) * 4, 0);

        let mut new = list.clone();
        let mut split = Vec::new();
        if k > 0 {
            split.push([old[0], 0, 0, old[3], old[4]]);
        }
        split.push([rva(0)?, 0, 0, library, (slot - base) as u32]);
        if entry_at(old[0], k + 1) != 0 {
            split.push([old[0] + ((k + 1) * psz) as u32, 0, 0, old[3], old[4] + ((k + 1) * psz) as u32]);
        }
        new.splice(n..=n, split);
        new.push([0; 5]);
        let at = rva(blob.len())?;
        for d in &new {
            blob.extend(d.iter().flat_map(|v| v.to_le_bytes()));
        }
        Ok((blob, at, (new.len() * 20) as u32))
    };
    let size = build(prog.hook_area.unwrap_or(base))?.0.len() as u64;
    let cave = find_cave(prog, an, patches, size).ok_or("there is no free space left for the import table")?;
    let (blob, table_rva, table_size) = build(cave)?;
    let mut header = table_rva.to_le_bytes().to_vec();
    header.extend(table_size.to_le_bytes());
    let mut writes = vec![(cave, blob), (dirs + 8, header)];
    // the functions before this one now end here
    writes.push((base + old[0] as u64 + k * psz, vec![0; psz as usize]));
    // addresses bound in advance would no longer match
    if read(dirs + 11 * 8)? != 0 {
        writes.push((dirs + 11 * 8, vec![0; 8]));
    }
    Ok(Hook { cave, writes, keep: Vec::new(), replaced: 1, notes: Vec::new() })
}

/// The block for the user's code, if the program can have one.
pub fn add_hook_area(prog: &mut Program) {
    let Some(area) = prog.hook_area else { return };
    if prog.memory.is_mapped(area) {
        return;
    }
    prog.memory.add_block(MemoryBlock {
        name: ".rghook".into(),
        start: area,
        size: HOOK_AREA_SIZE,
        data: vec![0xcc; HOOK_AREA_SIZE as usize],
        read: true,
        write: false,
        exec: true,
        initialized: true,
    });
}

/// Add the section holding the user's code to a PE file.
fn add_section(prog: &Program, out: &mut Vec<u8>, area: Addr, code: &BTreeMap<Addr, u8>) -> Option<()> {
    let u32_at = |d: &[u8], at: usize| Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?));
    let pe = u32_at(out, 0x3c)? as usize;
    let count = u16::from_le_bytes(out.get(pe + 6..pe + 8)?.try_into().ok()?);
    let opt_size = u16::from_le_bytes(out.get(pe + 20..pe + 22)?.try_into().ok()?) as usize;
    let opt = pe + 24;
    let file_align = u32_at(out, opt + 36)?.max(0x200) as u64;
    let header = opt + opt_size + count as usize * 40;
    let used = code.keys().next_back()? - area + 1;
    let raw_size = crate::util::align_up(used, file_align);
    let raw_ptr = crate::util::align_up(out.len() as u64, file_align);
    let rva = area - prog.image_base;

    let mut body = vec![0xccu8; raw_size as usize];
    for (&a, &b) in code {
        body[(a - area) as usize] = b;
    }
    let mut h = [0u8; 40];
    h[..7].copy_from_slice(b".rghook");
    h[8..12].copy_from_slice(&(used as u32).to_le_bytes());
    h[12..16].copy_from_slice(&(rva as u32).to_le_bytes());
    h[16..20].copy_from_slice(&(raw_size as u32).to_le_bytes());
    h[20..24].copy_from_slice(&(raw_ptr as u32).to_le_bytes());
    // code, executable, readable
    h[36..40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    out.get_mut(header..header + 40)?.copy_from_slice(&h);
    out.get_mut(pe + 6..pe + 8)?.copy_from_slice(&(count + 1).to_le_bytes());
    let image_size = rva + crate::util::align_up(used, 0x1000);
    out.get_mut(opt + 56..opt + 60)?.copy_from_slice(&(image_size as u32).to_le_bytes());
    out.resize(raw_ptr as usize, 0);
    out.extend(body);
    Some(())
}

/// The original file with the patches applied.
pub fn patched_file(prog: &Program, original: &[u8], patches: &BTreeMap<Addr, u8>) -> Result<Vec<u8>, String> {
    let mut out = original.to_vec();
    let mut added = BTreeMap::new();
    for (&a, &byte) in patches {
        if prog.hook_area.is_some_and(|h| a >= h && a < h + HOOK_AREA_SIZE) {
            added.insert(a, byte);
            continue;
        }
        let off = prog.file_offset(a).ok_or_else(|| format!("{:x} is not stored in the file (uninitialized data)", a))?;
        *out.get_mut(off as usize).ok_or_else(|| format!("{:x} is past the end of the file", a))? = byte;
    }
    if let Some(area) = prog.hook_area.filter(|_| !added.is_empty()) {
        add_section(prog, &mut out, area, &added).ok_or("cannot add a section to this file")?;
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
