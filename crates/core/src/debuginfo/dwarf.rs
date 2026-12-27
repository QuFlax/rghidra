//! DWARF 2–5 reader (via `gimli`).

use super::add_symbol;
use crate::program::{FuncInfo, Program, SymbolKind, VarInfo};
use crate::types::{Field, Proto, Type, TypeDef};
use gimli::{AttributeValue, Dwarf, EndianSlice, LittleEndian, SectionId, Unit, UnitOffset};
use std::collections::HashMap;

type R<'a> = EndianSlice<'a, LittleEndian>;

/// One debugging information entry, copied out of the cursor.
struct Die<'a> {
    off: usize,
    tag: gimli::DwTag,
    attrs: Vec<(gimli::DwAt, AttributeValue<R<'a>>)>,
    children: Vec<usize>,
}

impl<'a> Die<'a> {
    fn attr(&self, at: gimli::DwAt) -> Option<AttributeValue<R<'a>>> {
        self.attrs.iter().find(|(n, _)| *n == at).map(|(_, v)| v.clone())
    }
}

struct Cu<'a, 'b> {
    dwarf: &'b Dwarf<R<'a>>,
    unit: Unit<R<'a>>,
    dies: Vec<Die<'a>>,
    by_off: HashMap<usize, usize>,
    types: HashMap<usize, Type>,
}

pub fn import(p: &mut Program, sections: &HashMap<String, Vec<u8>>) -> Result<(), String> {
    let load = |id: SectionId| -> Result<R, gimli::Error> {
        Ok(EndianSlice::new(sections.get(id.name()).map(|v| v.as_slice()).unwrap_or(&[]), LittleEndian))
    };
    let dwarf = Dwarf::load(load).map_err(|e| e.to_string())?;
    let mut units = dwarf.units();
    while let Some(header) = units.next().map_err(|e| e.to_string())? {
        let Ok(unit) = dwarf.unit(header) else { continue };
        let mut cu = Cu { dwarf: &dwarf, unit, dies: Vec::new(), by_off: HashMap::new(), types: HashMap::new() };
        if cu.collect().is_err() {
            continue;
        }
        cu.import(p);
    }
    Ok(())
}

fn uleb(b: &[u8]) -> u64 {
    let mut v = 0u64;
    for (i, &x) in b.iter().take(10).enumerate() {
        v |= ((x & 0x7f) as u64) << (7 * i);
        if x & 0x80 == 0 {
            break;
        }
    }
    v
}

fn sleb(b: &[u8]) -> i64 {
    let mut v = 0i64;
    let mut shift = 0;
    for &x in b.iter().take(10) {
        v |= ((x & 0x7f) as i64) << shift;
        shift += 7;
        if x & 0x80 == 0 {
            if x & 0x40 != 0 && shift < 64 {
                v |= -1i64 << shift;
            }
            break;
        }
    }
    v
}

impl<'a, 'b> Cu<'a, 'b> {
    fn collect(&mut self) -> Result<(), gimli::Error> {
        let mut cursor = self.unit.entries();
        let mut stack: Vec<(isize, usize)> = Vec::new();
        while let Some(e) = cursor.next_dfs()? {
            let depth = e.depth();
            let off = e.offset().0;
            let attrs = e.attrs().iter().map(|a| (a.name(), a.value())).collect();
            let idx = self.dies.len();
            self.dies.push(Die { off, tag: e.tag(), attrs, children: Vec::new() });
            self.by_off.insert(off, idx);
            while stack.last().map(|(d, _)| *d >= depth).unwrap_or(false) {
                stack.pop();
            }
            if let Some(&(_, parent)) = stack.last() {
                self.dies[parent].children.push(idx);
            }
            stack.push((depth, idx));
        }
        Ok(())
    }

    fn reference(&self, v: Option<AttributeValue<R<'a>>>) -> Option<usize> {
        let off = match v? {
            AttributeValue::UnitRef(UnitOffset(o)) => o,
            AttributeValue::DebugInfoRef(r) => {
                let base = self.unit.header.offset().to_debug_info_offset(&self.unit.header)?.0;
                r.0.checked_sub(base)?
            }
            _ => return None,
        };
        self.by_off.get(&off).copied()
    }

    /// Follow `DW_AT_abstract_origin` / `DW_AT_specification` to find an attribute.
    fn inherited(&self, i: usize, at: gimli::DwAt) -> Option<AttributeValue<R<'a>>> {
        let mut i = i;
        for _ in 0..4 {
            if let Some(v) = self.dies[i].attr(at) {
                return Some(v);
            }
            let next = self.dies[i].attr(gimli::DW_AT_abstract_origin).or_else(|| self.dies[i].attr(gimli::DW_AT_specification));
            i = self.reference(next)?;
        }
        None
    }

    fn name(&self, i: usize) -> Option<String> {
        let v = self.inherited(i, gimli::DW_AT_name)?;
        let s = self.dwarf.attr_string(&self.unit, v).ok()?;
        Some(String::from_utf8_lossy(s.slice()).into_owned())
    }

    fn udata(&self, i: usize, at: gimli::DwAt) -> Option<u64> {
        self.dies[i].attr(at).and_then(|v| v.udata_value().or_else(|| v.sdata_value().map(|x| x as u64)))
    }

    fn address(&self, v: Option<AttributeValue<R<'a>>>) -> Option<u64> {
        self.dwarf.attr_address(&self.unit, v?).ok().flatten()
    }

    fn location(&self, i: usize) -> Option<Vec<u8>> {
        match self.dies[i].attr(gimli::DW_AT_location)? {
            AttributeValue::Exprloc(e) => Some(e.0.slice().to_vec()),
            _ => None,
        }
    }

    fn type_of(&mut self, p: &mut Program, i: usize, depth: u8) -> Type {
        match self.reference(self.inherited(i, gimli::DW_AT_type)) {
            Some(t) => self.type_at(p, t, depth),
            None => Type::Void,
        }
    }

    fn type_name_for(&self, i: usize) -> String {
        self.name(i).unwrap_or_else(|| format!("anon_{:x}_{:x}", self.unit.header.offset().to_debug_info_offset(&self.unit.header).map(|o| o.0).unwrap_or(0), self.dies[i].off))
    }

    fn type_at(&mut self, p: &mut Program, i: usize, depth: u8) -> Type {
        if let Some(t) = self.types.get(&i) {
            return t.clone();
        }
        if depth > 24 {
            return Type::Unknown(1);
        }
        let size = self.udata(i, gimli::DW_AT_byte_size).unwrap_or(0);
        let tag = self.dies[i].tag;
        let t = match tag {
            gimli::DW_TAG_base_type => {
                let enc = match self.dies[i].attr(gimli::DW_AT_encoding) {
                    Some(AttributeValue::Encoding(e)) => e.0,
                    _ => self.udata(i, gimli::DW_AT_encoding).unwrap_or(0) as u8,
                };
                let name = self.name(i).unwrap_or_default();
                let size = size.min(16) as u8;
                match gimli::DwAte(enc) {
                    gimli::DW_ATE_boolean => Type::Bool,
                    gimli::DW_ATE_float => Type::Float(size),
                    gimli::DW_ATE_signed_char | gimli::DW_ATE_unsigned_char if name == "char" => Type::Char,
                    gimli::DW_ATE_signed | gimli::DW_ATE_signed_char => Type::Int { size, signed: true },
                    gimli::DW_ATE_unsigned | gimli::DW_ATE_unsigned_char if name == "wchar_t" => Type::WChar,
                    gimli::DW_ATE_unsigned | gimli::DW_ATE_unsigned_char => Type::Int { size, signed: false },
                    gimli::DW_ATE_UTF if size == 2 => Type::WChar,
                    _ => Type::Unknown(size),
                }
            }
            gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type => {
                Type::ptr(self.type_of(p, i, depth + 1))
            }
            gimli::DW_TAG_const_type | gimli::DW_TAG_volatile_type | gimli::DW_TAG_restrict_type | gimli::DW_TAG_atomic_type => {
                self.type_of(p, i, depth + 1)
            }
            gimli::DW_TAG_subroutine_type => Type::Code,
            gimli::DW_TAG_array_type => {
                let mut t = self.type_of(p, i, depth + 1);
                let dims: Vec<u64> = self.dies[i]
                    .children
                    .clone()
                    .into_iter()
                    .filter(|&c| self.dies[c].tag == gimli::DW_TAG_subrange_type)
                    .map(|c| self.udata(c, gimli::DW_AT_count).or_else(|| self.udata(c, gimli::DW_AT_upper_bound).map(|u| u.wrapping_add(1))).unwrap_or(0))
                    .collect();
                for n in dims.into_iter().rev() {
                    t = Type::Array(Box::new(t), if n > 1 << 24 { 0 } else { n });
                }
                t
            }
            gimli::DW_TAG_typedef => {
                let Some(name) = self.name(i) else { return self.type_of(p, i, depth + 1) };
                let target = self.reference(self.inherited(i, gimli::DW_AT_type));
                // `typedef struct { ... } name;` - give the anonymous struct the typedef's name
                if let Some(t) = target {
                    let anon = self.name(t).is_none()
                        && matches!(self.dies[t].tag, gimli::DW_TAG_structure_type | gimli::DW_TAG_union_type | gimli::DW_TAG_enumeration_type);
                    if anon {
                        let ty = self.aggregate(p, t, name.clone(), depth + 1);
                        self.types.insert(i, ty.clone());
                        return ty;
                    }
                }
                let inner = self.type_of(p, i, depth + 1);
                if !p.types.contains(&name) && inner != Type::Named(name.clone()) {
                    p.types.define(&name, TypeDef::Alias(inner));
                }
                Type::Named(name)
            }
            gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type | gimli::DW_TAG_enumeration_type => {
                let name = self.type_name_for(i);
                self.aggregate(p, i, name, depth + 1)
            }
            _ => Type::Unknown(size.min(16).max(1) as u8),
        };
        self.types.insert(i, t.clone());
        t
    }

    fn aggregate(&mut self, p: &mut Program, i: usize, name: String, depth: u8) -> Type {
        let t = Type::Named(name.clone());
        self.types.insert(i, t.clone());
        let size = self.udata(i, gimli::DW_AT_byte_size).unwrap_or(0);
        if self.dies[i].attr(gimli::DW_AT_declaration).is_some() {
            return t;
        }
        let complete = match p.types.get(&name) {
            Some(TypeDef::Struct { fields, .. }) => !fields.is_empty(),
            Some(TypeDef::Enum { values, .. }) => !values.is_empty(),
            _ => false,
        };
        if complete {
            return t;
        }
        let children = self.dies[i].children.clone();
        if self.dies[i].tag == gimli::DW_TAG_enumeration_type {
            let values = children
                .into_iter()
                .filter(|&c| self.dies[c].tag == gimli::DW_TAG_enumerator)
                .filter_map(|c| {
                    let v = self.dies[c].attr(gimli::DW_AT_const_value)?;
                    let v = v.sdata_value().or_else(|| v.udata_value().map(|x| x as i64))?;
                    Some((self.name(c)?, v))
                })
                .collect();
            p.types.define(&name, TypeDef::Enum { size: size.clamp(1, 8) as u8, values });
            return t;
        }
        let union = self.dies[i].tag == gimli::DW_TAG_union_type;
        // placeholder first, so self-referencing members terminate
        p.types.define(&name, TypeDef::Struct { fields: Vec::new(), size, union });
        let mut fields = Vec::new();
        for c in children {
            if self.dies[c].tag != gimli::DW_TAG_member || self.dies[c].attr(gimli::DW_AT_bit_size).is_some() {
                continue;
            }
            let ty = self.type_of(p, c, depth + 1);
            let offset = self.udata(c, gimli::DW_AT_data_member_location).unwrap_or(0);
            let fname = self.name(c).unwrap_or_else(|| format!("field_0x{:x}", offset));
            fields.push(Field { name: fname, ty, offset });
        }
        p.types.define(&name, TypeDef::Struct { fields, size, union });
        t
    }

    fn import(&mut self, p: &mut Program) {
        let bias = p.debug_bias;
        let psz = p.ptr_size() as i64;
        for i in 0..self.dies.len() {
            match self.dies[i].tag {
                gimli::DW_TAG_subprogram => {
                    let Some(low) = self.address(self.dies[i].attr(gimli::DW_AT_low_pc)) else { continue };
                    let addr = low.wrapping_add(bias);
                    if low == 0 || !p.memory.is_exec(addr) {
                        continue;
                    }
                    let name = self.name(i).unwrap_or_default();
                    // offset of the frame base from the stack pointer at entry
                    let frame_base = match self.dies[i].attr(gimli::DW_AT_frame_base) {
                        Some(AttributeValue::Exprloc(e)) => match e.0.slice() {
                            [0x9c] => Some(psz),                                  // DW_OP_call_frame_cfa
                            [0x55] if psz == 4 => Some(-psz),                     // DW_OP_reg5 (ebp)
                            [0x56] if psz == 8 => Some(-psz),                     // DW_OP_reg6 (rbp)
                            _ => None,
                        },
                        _ => None,
                    };
                    let mut info = FuncInfo::default();
                    let ret = self.type_of(p, i, 0);
                    let mut params = Vec::new();
                    let mut variadic = false;
                    let mut work = self.dies[i].children.clone();
                    let mut w = 0;
                    while w < work.len() {
                        let c = work[w];
                        w += 1;
                        match self.dies[c].tag {
                            gimli::DW_TAG_lexical_block => work.extend(self.dies[c].children.clone()),
                            gimli::DW_TAG_unspecified_parameters => variadic = true,
                            gimli::DW_TAG_formal_parameter | gimli::DW_TAG_variable => {
                                let is_param = self.dies[c].tag == gimli::DW_TAG_formal_parameter;
                                let ty = self.type_of(p, c, 0);
                                let vname = self.name(c).unwrap_or_else(|| format!("param_{}", params.len() + 1));
                                if is_param {
                                    params.push((vname.clone(), ty.clone()));
                                }
                                if let (Some(loc), Some(fb)) = (self.location(c), frame_base) {
                                    if loc.first() == Some(&0x91) {
                                        let off = fb + sleb(&loc[1..]);
                                        info.stack.entry(off).or_insert(VarInfo { name: vname, ty: Some(ty) });
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    info.proto = Some(Proto { ret: if ret == Type::Void { None } else { Some(ret) }, params, variadic, stdcall: false });
                    add_symbol(p, addr, &name, SymbolKind::Function, 0);
                    p.function_hints.push(addr);
                    p.funcs_info.entry(addr).or_insert(info);
                }
                gimli::DW_TAG_variable => {
                    let Some(loc) = self.location(i) else { continue };
                    let addr = match loc.first() {
                        Some(0x03) if loc.len() > psz as usize => {
                            let mut b = [0u8; 8];
                            b[..psz as usize].copy_from_slice(&loc[1..1 + psz as usize]);
                            Some(u64::from_le_bytes(b))
                        }
                        Some(0xa1) => self
                            .dwarf
                            .address(&self.unit, gimli::DebugAddrIndex(uleb(&loc[1..]) as usize))
                            .ok(),
                        _ => None,
                    };
                    let Some(a) = addr else { continue };
                    let a = a.wrapping_add(bias);
                    if a == bias || !p.memory.is_mapped(a) {
                        continue;
                    }
                    let ty = self.type_of(p, i, 0);
                    if let Some(name) = self.name(i) {
                        add_symbol(p, a, &name, SymbolKind::Data, p.types.size_of(&ty));
                    }
                    p.data_types.entry(a).or_insert(ty);
                }
                _ => {}
            }
        }
    }
}
