//! C++: readable names (MSVC and Itanium mangling) and classes recovered from
//! run-time type information and virtual function tables.

use crate::memory::Addr;
use crate::program::{Format, Program, Symbol, SymbolKind};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Clone, Debug)]
pub struct VTable {
    pub addr: Addr,
    /// Where in the object this table's pointer sits (0 for the main one).
    pub offset: u64,
    pub methods: Vec<Addr>,
}

#[derive(Clone, Debug)]
pub struct Class {
    pub name: String,
    pub type_info: Addr,
    /// Direct base classes.
    pub bases: Vec<String>,
    pub vtables: Vec<VTable>,
}

/// The readable form of a mangled name, without parameter lists.
pub fn demangle(name: &str) -> Option<String> {
    let out = if name.starts_with('?') {
        msvc_demangler::demangle(name, msvc_demangler::DemangleFlags::NAME_ONLY).ok()?
    } else if name.starts_with("_Z") || name.starts_with("__Z") {
        // 32-bit Windows puts one more underscore in front
        let mangled = if name.starts_with("__Z") { &name[1..] } else { name };
        let options = cpp_demangle::DemangleOptions::new().no_params().no_return_type();
        cpp_demangle::Symbol::new(mangled).ok()?.demangle_with_options(&options).ok()?
    } else {
        return None;
    };
    // names are single words everywhere else (command line, project file)
    Some(out.replace(", ", ",").replace(' ', "_"))
}

/// Demangle every symbol and import name, then recover classes.
pub fn analyze(prog: &mut Program) {
    let mut used: HashSet<String> = prog.symbols.iter().map(|s| s.name.clone()).collect();
    let mut renamed: HashMap<(Addr, String), String> = HashMap::new();
    for s in prog.symbols.iter() {
        if let Some(readable) = demangle(&s.name) {
            // overloads share a readable name
            let mut unique = readable.clone();
            let mut n = 1;
            while !used.insert(unique.clone()) {
                n += 1;
                unique = format!("{}_{}", readable, n);
            }
            renamed.insert((s.addr, s.name.clone()), unique);
        }
    }
    if !renamed.is_empty() {
        prog.symbols.map_names(|s| renamed.get(&(s.addr, s.name.clone())).cloned());
    }
    for i in &mut prog.imports {
        if let Some(readable) = demangle(&i.name) {
            i.name = readable;
        }
    }
    let classes = match prog.format {
        Format::Pe => {
            let mut c = msvc_rtti(prog);
            if c.is_empty() {
                c = itanium_rtti(prog);
            }
            c
        }
        Format::Elf => itanium_rtti(prog),
        Format::Raw => Vec::new(),
    };
    name_classes(prog, classes);
}

// ------------------------------------------------------------------ memory scan

/// Initialized, non-executable blocks: where type information and tables live.
struct Data<'a> {
    prog: &'a Program,
    ptr: u64,
}

impl Data<'_> {
    fn blocks(&self) -> impl Iterator<Item = &crate::memory::MemoryBlock> {
        self.prog.memory.blocks().iter().filter(|b| !b.exec && b.initialized && b.name != "EXTERNAL" && b.name != "Headers")
    }

    /// Every `step`-aligned address of the data blocks.
    fn addresses(&self, step: u64) -> impl Iterator<Item = Addr> + '_ {
        self.blocks().flat_map(move |b| {
            let end = b.start + b.data.len() as u64;
            (b.start.next_multiple_of(step)..end).step_by(step as usize)
        })
    }

    fn u32(&self, a: Addr) -> Option<u32> {
        let mut v = 0;
        for i in 0..4 {
            v |= (self.prog.memory.read_u8(a.wrapping_add(i))? as u32) << (8 * i);
        }
        Some(v)
    }

    fn pointer(&self, a: Addr) -> Option<Addr> {
        self.prog.read_ptr(a)
    }

    /// A short printable NUL-terminated string.
    fn text(&self, a: Addr) -> Option<String> {
        let mut out = String::new();
        for i in 0..256 {
            match self.prog.memory.read_u8(a.wrapping_add(i))? {
                0 => return Some(out),
                c if c.is_ascii_graphic() || c == b' ' => out.push(c as char),
                _ => return None,
            }
        }
        None
    }

    /// The run of code pointers at `a`: the slots of a virtual function table.
    fn methods(&self, a: Addr, stop: &HashSet<Addr>) -> Vec<Addr> {
        let mut out = Vec::new();
        let mut at = a;
        while out.len() < 1024 && (at == a || !stop.contains(&at)) {
            match self.pointer(at) {
                Some(p) if self.prog.memory.is_exec(p) || self.prog.import_at(p).is_some() => out.push(p),
                _ => break,
            }
            at += self.ptr;
        }
        out
    }
}

// ------------------------------------------------------------------------ MSVC

/// `.?AVRect@geo@@` -> `geo::Rect`
fn msvc_class_name(decorated: &str) -> Option<String> {
    let rest = decorated.strip_prefix(".?AV").or_else(|| decorated.strip_prefix(".?AU"))?;
    let full = demangle(&format!("??_7{}6B@", rest))?;
    let name = full.split("::`vftable'").next()?.trim_start_matches("const_").to_string();
    (!name.is_empty()).then_some(name)
}

fn msvc_rtti(prog: &Program) -> Vec<Class> {
    let d = Data { prog, ptr: prog.ptr_size() as u64 };
    let is_64 = prog.arch.is_64();
    // 64-bit records hold image-relative offsets, 32-bit ones addresses
    let at = |v: u32| if is_64 { prog.image_base + v as u64 } else { v as u64 };

    // type descriptors: { vftable, spare, ".?AVname@@" }
    let mut types: BTreeMap<Addr, String> = BTreeMap::new();
    for block in d.blocks() {
        for (i, w) in block.data.windows(4).enumerate() {
            if w == b".?AV" || w == b".?AU" {
                let text = block.start + i as u64;
                if let Some(name) = d.text(text).and_then(|t| msvc_class_name(&t)) {
                    types.insert(text - 2 * d.ptr, name);
                }
            }
        }
    }
    if types.is_empty() {
        return Vec::new();
    }
    // complete object locators: { signature, offset, cdOffset, type, hierarchy [, self] }
    let mut locators: HashMap<Addr, (Addr, u32, Addr)> = HashMap::new();
    for a in d.addresses(4) {
        if d.u32(a) != Some(is_64 as u32) {
            continue;
        }
        let (Some(offset), Some(td), Some(chd)) = (d.u32(a + 4), d.u32(a + 12), d.u32(a + 16)) else { continue };
        if !types.contains_key(&at(td)) || (is_64 && d.u32(a + 20).map(&at) != Some(a)) {
            continue;
        }
        locators.insert(a, (at(td), offset, at(chd)));
    }
    let mut classes: BTreeMap<Addr, Class> = BTreeMap::new();
    let mut hierarchies: HashMap<Addr, Addr> = HashMap::new();
    // a table follows the pointer to its locator
    let tables: Vec<(Addr, Addr)> = d.addresses(d.ptr).filter_map(|a| d.pointer(a).filter(|p| locators.contains_key(p)).map(|p| (a + d.ptr, p))).collect();
    let ends: HashSet<Addr> = tables.iter().map(|t| t.0 - d.ptr).collect();
    for (table, locator) in tables {
        let (td, offset, chd) = locators[&locator];
        let methods = d.methods(table, &ends);
        if methods.is_empty() {
            continue;
        }
        hierarchies.insert(td, chd);
        let class = classes.entry(td).or_insert_with(|| Class { name: types[&td].clone(), type_info: td, bases: Vec::new(), vtables: Vec::new() });
        class.vtables.push(VTable { addr: table, offset: offset as u64, methods });
    }
    // hierarchy: { signature, attributes, count, base array }; each base:
    // { type, number of its own bases, ... }, listed depth first
    for (td, chd) in hierarchies {
        let (Some(count), Some(array)) = (d.u32(chd + 8), d.u32(chd + 12)) else { continue };
        let array = at(array);
        let base = |i: u32| {
            let descriptor = at(d.u32(array + 4 * i as u64)?);
            Some((at(d.u32(descriptor)?), d.u32(descriptor + 4)?))
        };
        let mut i = 1;
        while i < count.min(64) {
            let Some((base_td, inner)) = base(i) else { break };
            if let (Some(name), Some(class)) = (types.get(&base_td), classes.get_mut(&td)) {
                class.bases.push(name.clone());
            }
            i += 1 + inner;
        }
    }
    classes.into_values().collect()
}

// --------------------------------------------------------------------- Itanium

fn itanium_rtti(prog: &Program) -> Vec<Class> {
    let d = Data { prog, ptr: prog.ptr_size() as u64 };
    // type_info objects: { vtable of the runtime's type_info class, name, ... }
    let mut infos: BTreeMap<Addr, String> = BTreeMap::new();
    for a in d.addresses(d.ptr) {
        if d.pointer(a).is_none_or(|p| !prog.memory.is_mapped(p)) {
            continue;
        }
        let Some(text) = d.pointer(a + d.ptr).and_then(|p| d.text(p)) else { continue };
        // "3Foo" or "N3geo4RectE"
        let text = text.strip_prefix('*').unwrap_or(&text);
        let digits = text.trim_start_matches('N');
        if !digits.starts_with(|c: char| c.is_ascii_digit()) && !digits.starts_with("St") {
            continue;
        }
        let Some(name) = demangle(&format!("_ZTS{}", text)) else { continue };
        let Some(name) = name.strip_prefix("typeinfo_name_for_") else { continue };
        infos.insert(a, name.to_string());
    }
    if infos.is_empty() {
        return Vec::new();
    }
    // tables: { offset to top, type_info, methods... }
    let mut tables: Vec<(Addr, Addr, u64)> = Vec::new();
    for a in d.addresses(d.ptr) {
        let Some(info) = d.pointer(a).filter(|p| infos.contains_key(p)) else { continue };
        let Some(raw) = d.pointer(a.wrapping_sub(d.ptr)) else { continue };
        let top = if d.ptr == 8 { raw as i64 } else { raw as u32 as i32 as i64 };
        let first = d.pointer(a + d.ptr);
        if (-0x10000..=0).contains(&top) && first.is_some_and(|p| prog.memory.is_exec(p) || prog.import_at(p).is_some()) {
            tables.push((a + d.ptr, info, (-top) as u64));
        }
    }
    let ends: HashSet<Addr> = tables.iter().map(|t| t.0 - 2 * d.ptr).collect();
    let mut bases: HashMap<Addr, Vec<Addr>> = HashMap::new();
    for &info in infos.keys() {
        let third = info + 2 * d.ptr;
        if let Some(base) = d.pointer(third).filter(|p| infos.contains_key(p) && *p != info) {
            // single inheritance
            bases.insert(info, vec![base]);
        } else if let (Some(flags), Some(count)) = (d.u32(third), d.u32(third + 4)) {
            // multiple or virtual inheritance: flags, count, { base, offset }
            if flags < 4 && (1..32).contains(&count) {
                let list: Vec<Addr> = (0..count as u64)
                    .filter_map(|i| d.pointer(third + 8 + i * 2 * d.ptr))
                    .filter(|p| infos.contains_key(p))
                    .collect();
                if list.len() == count as usize {
                    bases.insert(info, list);
                }
            }
        }
    }
    // a name alone proves little: keep what has a table or is a base of such
    let mut real: BTreeSet<Addr> = tables.iter().map(|t| t.1).collect();
    let mut queue: Vec<Addr> = real.iter().copied().collect();
    while let Some(info) = queue.pop() {
        for &b in bases.get(&info).into_iter().flatten() {
            if real.insert(b) {
                queue.push(b);
            }
        }
    }
    real.into_iter()
        .map(|info| Class {
            name: infos[&info].clone(),
            type_info: info,
            bases: bases.get(&info).into_iter().flatten().map(|b| infos[b].clone()).collect(),
            vtables: tables
                .iter()
                .filter(|t| t.1 == info)
                .map(|&(addr, _, offset)| VTable { addr, offset, methods: d.methods(addr, &ends) })
                .collect(),
        })
        .collect()
}

// ----------------------------------------------------------------------- naming

/// Add symbols for tables and for the virtual methods that have none.
fn name_classes(prog: &mut Program, mut classes: Vec<Class>) {
    // bases before the classes derived from them, so inherited methods get the base's name
    let by_name: HashMap<String, Vec<String>> = classes.iter().map(|c| (c.name.clone(), c.bases.clone())).collect();
    fn depth(name: &str, by_name: &HashMap<String, Vec<String>>, level: usize) -> usize {
        if level > 16 {
            return level;
        }
        by_name.get(name).into_iter().flatten().map(|b| depth(b, by_name, level + 1) + 1).max().unwrap_or(0)
    }
    classes.sort_by(|a, b| (depth(&a.name, &by_name, 0), &a.name).cmp(&(depth(&b.name, &by_name, 0), &b.name)));

    // one function in two different slots is a stub (pure virtual, shared empty body)
    let mut slots: HashMap<Addr, BTreeSet<usize>> = HashMap::new();
    for t in classes.iter().flat_map(|c| &c.vtables) {
        for (i, &m) in t.methods.iter().enumerate() {
            slots.entry(m).or_default().insert(i);
        }
    }
    let mut named: HashSet<Addr> = HashSet::new();
    let mut symbols = Vec::new();
    let symbol = |name: String, addr: Addr, kind: SymbolKind| Symbol { name, addr, kind, size: 0, user: false, global: true };
    for c in &classes {
        for t in &c.vtables {
            let suffix = if t.offset == 0 { String::new() } else { format!("_{:x}", t.offset) };
            if prog.symbols.name_at(t.addr).is_none_or(|n| n.starts_with('.')) {
                symbols.push(symbol(format!("{}::vftable{}", c.name, suffix), t.addr, SymbolKind::Data));
            }
            for (i, &m) in t.methods.iter().enumerate() {
                let shared = slots.get(&m).is_some_and(|s| s.len() > 1);
                if !shared && prog.memory.is_exec(m) && prog.symbols.name_at(m).is_none() && named.insert(m) {
                    symbols.push(symbol(format!("{}::vf{}{}", c.name, i, suffix), m, SymbolKind::Function));
                }
            }
        }
    }
    for s in symbols {
        prog.symbols.add(s);
    }
    // the analysis starts from every method, named or not
    prog.function_hints.extend(classes.iter().flat_map(|c| &c.vtables).flat_map(|t| &t.methods).copied());
    classes.sort_by(|a, b| a.name.cmp(&b.name));
    prog.classes = classes;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mangled_names_read_back() {
        assert_eq!(demangle("?area@Rect@geo@@UEBAHXZ").as_deref(), Some("geo::Rect::area"));
        assert_eq!(demangle("_ZNK3geo4Rect4areaEv").as_deref(), Some("geo::Rect::area"));
        assert_eq!(demangle("__ZN3geo4RectC1Eii").as_deref(), Some("geo::Rect::Rect"));
        assert_eq!(demangle("main"), None);
        assert_eq!(msvc_class_name(".?AVRect@geo@@").as_deref(), Some("geo::Rect"));
    }
}
