//! Microsoft PDB reader (via the `pdb` crate).

use super::add_symbol;
use crate::program::{FuncInfo, Program, SymbolKind, VarInfo};
use crate::types::{Field, Proto, Type, TypeDef};
use pdb::{FallibleIterator, PrimitiveKind, SymbolData, TypeData, TypeIndex};
use std::collections::HashMap;
use std::path::Path;

struct Types<'t> {
    finder: pdb::TypeFinder<'t>,
    /// full (non forward-reference) definitions by name
    defs: HashMap<String, TypeIndex>,
    cache: HashMap<TypeIndex, Type>,
    /// typedef names, used for anonymous types
    udt: HashMap<TypeIndex, String>,
}

fn anonymous(name: &str) -> bool {
    name.contains("<unnamed") || name.contains("<anonymous") || name.starts_with("__unnamed")
}

fn primitive(kind: PrimitiveKind) -> Type {
    use PrimitiveKind as K;
    let int = |size, signed| Type::Int { size, signed };
    match kind {
        K::Void | K::NoType => Type::Void,
        K::Char | K::RChar => Type::Char,
        K::UChar | K::U8 => int(1, false),
        K::I8 => int(1, true),
        K::WChar | K::RChar16 => Type::WChar,
        K::Short | K::I16 => int(2, true),
        K::UShort | K::U16 => int(2, false),
        K::Long | K::I32 | K::HRESULT => int(4, true),
        K::ULong | K::U32 | K::RChar32 => int(4, false),
        K::Quad | K::I64 => int(8, true),
        K::UQuad | K::U64 => int(8, false),
        K::F32 => Type::Float(4),
        K::F64 => Type::Float(8),
        K::Bool8 => Type::Bool,
        _ => Type::Unknown(8),
    }
}

impl<'t> Types<'t> {
    /// A usable, unique name for a type record.
    fn type_name(&self, i: TypeIndex, name: &str) -> String {
        if !anonymous(name) {
            return name.to_string();
        }
        self.udt.get(&i).cloned().unwrap_or_else(|| format!("anon_{:x}", i.0))
    }

    fn get(&mut self, p: &mut Program, i: TypeIndex, depth: u8) -> Type {
        if let Some(t) = self.cache.get(&i) {
            return t.clone();
        }
        if depth > 24 {
            return Type::Unknown(1);
        }
        let Ok(data) = self.finder.find(i).and_then(|t| t.parse()) else { return Type::Unknown(1) };
        let t = match data {
            TypeData::Primitive(pt) => {
                let base = primitive(pt.kind);
                if pt.indirection.is_some() {
                    Type::ptr(base)
                } else {
                    base
                }
            }
            TypeData::Pointer(pt) => Type::ptr(self.get(p, pt.underlying_type, depth + 1)),
            TypeData::Modifier(m) => self.get(p, m.underlying_type, depth + 1),
            TypeData::Procedure(_) | TypeData::MemberFunction(_) => Type::Code,
            TypeData::Bitfield(b) => self.get(p, b.underlying_type, depth + 1),
            TypeData::Array(a) => {
                let elem = self.get(p, a.element_type, depth + 1);
                let mut t = elem;
                // dimensions are cumulative byte sizes, innermost first
                let mut prev = p.types.size_of(&t).max(1);
                let mut counts = Vec::new();
                for d in &a.dimensions {
                    counts.push(*d as u64 / prev);
                    prev = (*d as u64).max(1);
                }
                for n in counts {
                    t = Type::Array(Box::new(t), n);
                }
                t
            }
            TypeData::Class(c) => {
                let raw = c.unique_name.unwrap_or(c.name).to_string().into_owned();
                let name = self.type_name(i, &c.name.to_string());
                if c.properties.forward_reference() {
                    match self.defs.get(&raw).copied() {
                        Some(full) if full != i => self.get(p, full, depth + 1),
                        _ => Type::Named(name),
                    }
                } else {
                    self.aggregate(p, i, name, c.fields, c.size as u64, false, depth)
                }
            }
            TypeData::Union(u) => {
                let raw = u.unique_name.unwrap_or(u.name).to_string().into_owned();
                let name = self.type_name(i, &u.name.to_string());
                if u.properties.forward_reference() {
                    match self.defs.get(&raw).copied() {
                        Some(full) if full != i => self.get(p, full, depth + 1),
                        _ => Type::Named(name),
                    }
                } else {
                    self.aggregate(p, i, name, Some(u.fields), u.size as u64, true, depth)
                }
            }
            TypeData::Enumeration(e) => {
                let name = self.type_name(i, &e.name.to_string());
                let size = {
                    let u = self.get(p, e.underlying_type, depth + 1);
                    p.types.size_of(&u).clamp(1, 8) as u8
                };
                if !p.types.contains(&name) {
                    let mut values = Vec::new();
                    let mut next = Some(e.fields);
                    while let Some(idx) = next.take() {
                        if let Ok(TypeData::FieldList(list)) = self.finder.find(idx).and_then(|t| t.parse()) {
                            for f in list.fields {
                                if let TypeData::Enumerate(v) = f {
                                    let value = match v.value {
                                        pdb::Variant::U8(x) => x as i64,
                                        pdb::Variant::U16(x) => x as i64,
                                        pdb::Variant::U32(x) => x as i64,
                                        pdb::Variant::U64(x) => x as i64,
                                        pdb::Variant::I8(x) => x as i64,
                                        pdb::Variant::I16(x) => x as i64,
                                        pdb::Variant::I32(x) => x as i64,
                                        pdb::Variant::I64(x) => x,
                                    };
                                    values.push((v.name.to_string().into_owned(), value));
                                }
                            }
                            next = list.continuation;
                        }
                    }
                    p.types.define(&name, TypeDef::Enum { size, values });
                }
                Type::Named(name)
            }
            _ => Type::Unknown(1),
        };
        self.cache.insert(i, t.clone());
        t
    }

    #[allow(clippy::too_many_arguments)]
    fn aggregate(&mut self, p: &mut Program, i: TypeIndex, name: String, fields: Option<TypeIndex>, size: u64, union: bool, depth: u8) -> Type {
        let t = Type::Named(name.clone());
        self.cache.insert(i, t.clone());
        if matches!(p.types.get(&name), Some(TypeDef::Struct { fields, .. }) if !fields.is_empty()) {
            return t;
        }
        p.types.define(&name, TypeDef::Struct { fields: Vec::new(), size, union });
        let mut out: Vec<Field> = Vec::new();
        let mut next = fields;
        while let Some(idx) = next.take() {
            if let Ok(TypeData::FieldList(list)) = self.finder.find(idx).and_then(|t| t.parse()) {
                for f in list.fields {
                    if let TypeData::Member(m) = f {
                        let ty = self.get(p, m.field_type, depth + 1);
                        out.push(Field { name: m.name.to_string().into_owned(), ty, offset: m.offset as u64 });
                    }
                }
                next = list.continuation;
            }
        }
        p.types.define(&name, TypeDef::Struct { fields: out, size, union });
        t
    }

    fn proto(&mut self, p: &mut Program, i: TypeIndex, names: &[String]) -> Option<Proto> {
        let TypeData::Procedure(pr) = self.finder.find(i).ok()?.parse().ok()? else { return None };
        let ret = pr.return_type.map(|r| self.get(p, r, 0)).filter(|t| *t != Type::Void);
        let args = match self.finder.find(pr.argument_list).ok()?.parse().ok()? {
            TypeData::ArgumentList(a) => a.arguments,
            _ => return None,
        };
        let mut params = Vec::new();
        let mut variadic = false;
        for (k, a) in args.iter().enumerate() {
            // a trailing "no type" argument marks `...`
            if a.0 == 0 {
                variadic = true;
                continue;
            }
            let t = self.get(p, *a, 0);
            let n = names.get(k).cloned().unwrap_or_else(|| format!("param_{}", k + 1));
            params.push((n, t));
        }
        Some(Proto { ret, params, variadic, stdcall: false })
    }
}

struct Func {
    addr: u64,
    name: String,
    type_index: TypeIndex,
    /// (register, offset, type, name)
    vars: Vec<(u16, i32, TypeIndex, String)>,
    param_names: Vec<String>,
}

const REG_EBP: u16 = 22;
const REG_RBP: u16 = 334;
const REG_RSP: u16 = 335;

pub fn import(p: &mut Program, path: &Path) -> Result<(), String> {
    let e = |e: pdb::Error| e.to_string();
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut db = pdb::PDB::open(file).map_err(e)?;
    let address_map = db.address_map().map_err(e)?;
    let base = p.image_base;
    let rva = |o: pdb::PdbInternalSectionOffset| o.to_rva(&address_map).map(|r| base + r.0 as u64);

    let globals = db.global_symbols().map_err(e)?;
    let mut udt = HashMap::new();
    let mut it = globals.iter();
    while let Some(sym) = it.next().map_err(e)? {
        if let Ok(SymbolData::UserDefinedType(u)) = sym.parse() {
            let n = u.name.to_string().into_owned();
            if !anonymous(&n) {
                udt.entry(u.type_index).or_insert(n);
            }
        }
    }

    let type_info = db.type_information().map_err(e)?;
    let mut types = Types { finder: type_info.finder(), defs: HashMap::new(), cache: HashMap::new(), udt };
    let mut iter = type_info.iter();
    while let Some(item) = iter.next().map_err(e)? {
        types.finder.update(&iter);
        match item.parse() {
            Ok(TypeData::Class(c)) if !c.properties.forward_reference() => {
                types.defs.insert(c.unique_name.unwrap_or(c.name).to_string().into_owned(), item.index());
            }
            Ok(TypeData::Union(u)) if !u.properties.forward_reference() => {
                types.defs.insert(u.unique_name.unwrap_or(u.name).to_string().into_owned(), item.index());
            }
            _ => {}
        }
    }

    // global variables and public names
    let mut it = globals.iter();
    let mut publics = Vec::new();
    while let Some(sym) = it.next().map_err(e)? {
        match sym.parse() {
            Ok(SymbolData::Data(d)) => {
                if let Some(a) = rva(d.offset) {
                    if p.memory.is_mapped(a) {
                        let ty = types.get(p, d.type_index, 0);
                        add_symbol(p, a, &d.name.to_string(), SymbolKind::Data, p.types.size_of(&ty));
                        p.data_types.entry(a).or_insert(ty);
                    }
                }
            }
            Ok(SymbolData::Public(s)) => {
                if let Some(a) = rva(s.offset) {
                    publics.push((a, s.name.to_string().into_owned(), s.function || s.code));
                }
            }
            _ => {}
        }
    }

    // procedures and their locals, module by module
    let dbi = db.debug_information().map_err(e)?;
    let mut modules = dbi.modules().map_err(e)?;
    while let Some(module) = modules.next().map_err(e)? {
        let Some(info) = db.module_info(&module).map_err(e)? else { continue };
        let mut symbols = info.symbols().map_err(e)?;
        let mut current: Option<(Func, pdb::SymbolIndex)> = None;
        let mut done = Vec::new();
        while let Some(sym) = symbols.next().map_err(e)? {
            if current.as_ref().map(|c| sym.index() >= c.1).unwrap_or(false) {
                done.extend(current.take().map(|c| c.0));
            }
            let Ok(data) = sym.parse() else { continue };
            match data {
                SymbolData::Procedure(pr) => {
                    done.extend(current.take().map(|c| c.0));
                    if let Some(addr) = rva(pr.offset) {
                        let f = Func { addr, name: pr.name.to_string().into_owned(), type_index: pr.type_index, vars: vec![], param_names: vec![] };
                        current = Some((f, pr.end));
                    }
                }
                SymbolData::RegisterRelative(r) => {
                    if let Some((f, _)) = &mut current {
                        f.vars.push((r.register.0, r.offset, r.type_index, r.name.to_string().into_owned()));
                    }
                }
                SymbolData::Local(l) => {
                    if let Some((f, _)) = &mut current {
                        if l.flags.isparam {
                            f.param_names.push(l.name.to_string().into_owned());
                        }
                    }
                }
                _ => {}
            }
        }
        done.extend(current.take().map(|c| c.0));

        for f in done {
            if !p.memory.is_exec(f.addr) {
                continue;
            }
            // parameters come first among the frame variables
            let mut names = f.param_names.clone();
            if names.is_empty() {
                names = f.vars.iter().map(|v| v.3.clone()).collect();
            }
            let mut info = FuncInfo { proto: types.proto(p, f.type_index, &names), ..Default::default() };
            for (reg, off, ti, name) in &f.vars {
                let var = VarInfo { name: name.clone(), ty: Some(types.get(p, *ti, 0)) };
                let off = *off as i64;
                match *reg {
                    REG_RSP => {
                        info.frame_sp.entry(off).or_insert(var);
                    }
                    REG_RBP => {
                        info.stack.entry(off - 8).or_insert(var);
                    }
                    REG_EBP => {
                        info.stack.entry(off - 4).or_insert(var);
                    }
                    _ => {}
                }
            }
            add_symbol(p, f.addr, &f.name, SymbolKind::Function, 0);
            p.function_hints.push(f.addr);
            p.funcs_info.entry(f.addr).or_insert(info);
        }
    }
    // public symbols fill in names for code without module information
    for (a, name, is_code) in publics {
        add_symbol(p, a, &name, if is_code { SymbolKind::Function } else { SymbolKind::Data }, 0);
    }
    Ok(())
}
