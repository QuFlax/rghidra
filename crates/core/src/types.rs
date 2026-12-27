//! The data-type manager: C types, structs, unions, enums, typedefs and
//! function prototypes, with a small C declaration parser and printer.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq)]
pub enum Type {
    Void,
    Bool,
    Char,
    WChar,
    Int { size: u8, signed: bool },
    Float(u8),
    Ptr(Box<Type>),
    Array(Box<Type>, u64),
    /// A struct, union, enum or typedef defined in the [`TypeDb`].
    Named(String),
    /// A function (only meaningful behind a pointer).
    Code,
    Unknown(u8),
}

impl Type {
    pub fn ptr(t: Type) -> Type {
        Type::Ptr(Box::new(t))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    pub name: String,
    pub ty: Type,
    pub offset: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum TypeDef {
    Struct { fields: Vec<Field>, size: u64, union: bool },
    Enum { size: u8, values: Vec<(String, i64)> },
    Alias(Type),
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Proto {
    pub ret: Option<Type>,
    pub params: Vec<(String, Type)>,
    pub variadic: bool,
    /// Callee removes its arguments (32-bit stdcall).
    pub stdcall: bool,
}

#[derive(Clone, Debug, Default)]
pub struct TypeDb {
    defs: BTreeMap<String, TypeDef>,
    /// Names that are predefined (Windows / libc typedefs): not listed or saved.
    builtin: BTreeSet<String>,
    pub ptr_size: u8,
}

impl TypeDb {
    pub fn new(ptr_size: u8, long_size: u8) -> TypeDb {
        let mut db = TypeDb { defs: BTreeMap::new(), builtin: BTreeSet::new(), ptr_size };
        let int = |size, signed| Type::Int { size, signed };
        let p = ptr_size;
        let mut add = |n: &str, t: Type| {
            db.defs.insert(n.to_string(), TypeDef::Alias(t));
            db.builtin.insert(n.to_string());
        };
        for (n, t) in [
            ("BYTE", int(1, false)),
            ("WORD", int(2, false)),
            ("DWORD", int(4, false)),
            ("QWORD", int(8, false)),
            ("UINT", int(4, false)),
            ("INT", int(4, true)),
            ("LONG", int(4, true)),
            ("ULONG", int(4, false)),
            ("BOOL", int(4, true)),
            ("BOOLEAN", int(1, false)),
            ("LSTATUS", int(4, true)),
            ("HRESULT", int(4, true)),
            ("NTSTATUS", int(4, true)),
            ("ATOM", int(2, false)),
            ("REGSAM", int(4, false)),
            ("SIZE_T", int(p, false)),
            ("size_t", int(p, false)),
            ("ssize_t", int(p, true)),
            ("off_t", int(long_size, true)),
            ("time_t", int(8, true)),
            ("uint8_t", int(1, false)),
            ("uint16_t", int(2, false)),
            ("uint32_t", int(4, false)),
            ("uint64_t", int(8, false)),
            ("int8_t", int(1, true)),
            ("int16_t", int(2, true)),
            ("int32_t", int(4, true)),
            ("int64_t", int(8, true)),
            ("uintptr_t", int(p, false)),
            ("intptr_t", int(p, true)),
            ("ULONG_PTR", int(p, false)),
            ("LONG_PTR", int(p, true)),
            ("DWORD_PTR", int(p, false)),
            ("WPARAM", int(p, false)),
            ("LPARAM", int(p, true)),
            ("LRESULT", int(p, true)),
            ("WCHAR", Type::WChar),
            ("wchar_t", Type::WChar),
            ("HANDLE", Type::ptr(Type::Void)),
            ("HMODULE", Type::ptr(Type::Void)),
            ("HINSTANCE", Type::ptr(Type::Void)),
            ("HWND", Type::ptr(Type::Void)),
            ("HKEY", Type::ptr(Type::Void)),
            ("HDC", Type::ptr(Type::Void)),
            ("HICON", Type::ptr(Type::Void)),
            ("HMENU", Type::ptr(Type::Void)),
            ("HCURSOR", Type::ptr(Type::Void)),
            ("HBRUSH", Type::ptr(Type::Void)),
            ("HGDIOBJ", Type::ptr(Type::Void)),
            ("HLOCAL", Type::ptr(Type::Void)),
            ("HGLOBAL", Type::ptr(Type::Void)),
            ("SOCKET", int(p, false)),
            ("PVOID", Type::ptr(Type::Void)),
            ("LPVOID", Type::ptr(Type::Void)),
            ("LPCVOID", Type::ptr(Type::Void)),
            ("LPSTR", Type::ptr(Type::Char)),
            ("LPCSTR", Type::ptr(Type::Char)),
            ("LPWSTR", Type::ptr(Type::WChar)),
            ("LPCWSTR", Type::ptr(Type::WChar)),
            ("PSTR", Type::ptr(Type::Char)),
            ("PWSTR", Type::ptr(Type::WChar)),
            ("LPDWORD", Type::ptr(int(4, false))),
            ("PDWORD", Type::ptr(int(4, false))),
            ("LPBYTE", Type::ptr(int(1, false))),
            ("PHKEY", Type::ptr(Type::ptr(Type::Void))),
            ("PHANDLE", Type::ptr(Type::ptr(Type::Void))),
            ("FARPROC", Type::ptr(Type::Code)),
            ("FILE", Type::Unknown(1)),
        ] {
            add(n, t);
        }
        db
    }

    pub fn get(&self, name: &str) -> Option<&TypeDef> {
        self.defs.get(name)
    }

    pub fn define(&mut self, name: &str, def: TypeDef) {
        self.builtin.remove(name);
        self.defs.insert(name.to_string(), def);
    }

    pub fn remove(&mut self, name: &str) {
        self.defs.remove(name);
    }

    pub fn contains(&self, name: &str) -> bool {
        self.defs.contains_key(name)
    }

    pub fn is_builtin(&self, name: &str) -> bool {
        self.builtin.contains(name)
    }

    /// Types that came from the file or the user.
    pub fn user_types(&self) -> impl Iterator<Item = (&String, &TypeDef)> {
        self.defs.iter().filter(|(n, _)| !self.builtin.contains(*n))
    }

    /// Follow typedefs.
    pub fn resolve(&self, t: &Type) -> Type {
        let mut t = t.clone();
        for _ in 0..32 {
            match &t {
                Type::Named(n) => match self.defs.get(n) {
                    Some(TypeDef::Alias(a)) => t = a.clone(),
                    _ => return t,
                },
                _ => return t,
            }
        }
        t
    }

    pub fn size_of(&self, t: &Type) -> u64 {
        self.size_rec(t, 0)
    }

    fn size_rec(&self, t: &Type, depth: u8) -> u64 {
        if depth > 16 {
            return 0;
        }
        match t {
            Type::Void => 0,
            Type::Bool | Type::Char => 1,
            Type::WChar => 2,
            Type::Int { size, .. } | Type::Unknown(size) => *size as u64,
            Type::Float(s) => *s as u64,
            Type::Ptr(_) => self.ptr_size as u64,
            Type::Code => 1,
            Type::Array(e, n) => self.size_rec(e, depth + 1).saturating_mul(*n),
            Type::Named(n) => match self.defs.get(n) {
                Some(TypeDef::Struct { size, .. }) => *size,
                Some(TypeDef::Enum { size, .. }) => *size as u64,
                Some(TypeDef::Alias(a)) => self.size_rec(a, depth + 1),
                None => 0,
            },
        }
    }

    pub fn align_of(&self, t: &Type) -> u64 {
        match self.resolve(t) {
            Type::Array(e, _) => self.align_of(&e),
            Type::Named(n) => match self.defs.get(&n) {
                Some(TypeDef::Struct { fields, .. }) => fields.iter().map(|f| self.align_of(&f.ty)).max().unwrap_or(1),
                _ => self.size_of(&Type::Named(n)).clamp(1, 8),
            },
            other => self.size_of(&other).clamp(1, 8),
        }
    }

    /// Fields of a struct or union type (following typedefs).
    pub fn struct_of(&self, t: &Type) -> Option<(&str, &[Field], u64)> {
        let Type::Named(n) = self.resolve(t) else { return None };
        match self.defs.get_key_value(&n) {
            Some((k, TypeDef::Struct { fields, size, .. })) => Some((k.as_str(), fields.as_slice(), *size)),
            _ => None,
        }
    }

    pub fn enum_of(&self, t: &Type) -> Option<&[(String, i64)]> {
        let Type::Named(n) = self.resolve(t) else { return None };
        match self.defs.get(&n) {
            Some(TypeDef::Enum { values, .. }) => Some(values),
            _ => None,
        }
    }

    pub fn is_aggregate(&self, t: &Type) -> bool {
        matches!(self.resolve(t), Type::Array(..)) || self.struct_of(t).is_some()
    }

    /// The member at byte `off` inside a value of type `t`: a C path such as
    /// `.pos.x` or `[3].id`, and the type of the member.
    pub fn member_at(&self, t: &Type, off: u64, access: u64) -> Option<(String, Type)> {
        let mut path = String::new();
        let mut ty = t.clone();
        let mut off = off;
        for _ in 0..16 {
            if let Type::Array(e, n) = self.resolve(&ty) {
                let es = self.size_of(&e);
                if es == 0 || off / es >= n {
                    return None;
                }
                path.push_str(&format!("[{}]", off / es));
                off %= es;
                ty = *e;
                continue;
            }
            if let Some((_, fields, _)) = self.struct_of(&ty) {
                let f = fields.iter().find(|f| off >= f.offset && off < f.offset + self.size_of(&f.ty).max(1))?;
                path.push('.');
                path.push_str(&f.name);
                off -= f.offset;
                ty = f.ty.clone();
                if off == 0 && access != 0 && self.size_of(&ty) == access {
                    return Some((path, ty));
                }
                continue;
            }
            break;
        }
        if off == 0 && !path.is_empty() {
            Some((path, ty))
        } else {
            None
        }
    }

    // ---------------------------------------------------------------- printing

    /// `int *name[4]` style declaration (name may be empty).
    pub fn declare(&self, t: &Type, name: &str) -> String {
        let mut dims = String::new();
        let mut t = t;
        while let Type::Array(e, n) = t {
            dims.push_str(&format!("[{}]", n));
            t = e;
        }
        let mut stars = 0;
        while let Type::Ptr(e) = t {
            stars += 1;
            t = e;
        }
        if *t == Type::Code && stars > 0 {
            return format!("code {}{}{}", "*".repeat(stars), name, dims);
        }
        let base = self.base_name(t);
        let mut s = base;
        if stars > 0 || !name.is_empty() {
            s.push(' ');
        }
        s.push_str(&"*".repeat(stars));
        s.push_str(name);
        s.push_str(&dims);
        s
    }

    pub fn type_name(&self, t: &Type) -> String {
        self.declare(t, "")
    }

    fn base_name(&self, t: &Type) -> String {
        match t {
            Type::Void => "void".into(),
            Type::Bool => "bool".into(),
            Type::Char => "char".into(),
            Type::WChar => "wchar_t".into(),
            Type::Int { size, signed } => {
                let n = match size {
                    1 => "char",
                    2 => "short",
                    4 => "int",
                    _ => "longlong",
                };
                match (signed, size) {
                    (true, 1) => "signed char".into(),
                    (true, _) => n.into(),
                    (false, 1) => "byte".into(),
                    (false, 2) => "ushort".into(),
                    (false, 4) => "uint".into(),
                    (false, _) => "ulonglong".into(),
                }
            }
            Type::Float(4) => "float".into(),
            Type::Float(_) => "double".into(),
            Type::Named(n) => n.clone(),
            Type::Code => "code".into(),
            Type::Unknown(n) => format!("undefined{}", n),
            Type::Ptr(_) | Type::Array(..) => self.declare(t, ""),
        }
    }

    /// C source of a definition, as accepted by [`TypeDb::parse_decls`].
    pub fn to_c(&self, name: &str) -> String {
        match self.defs.get(name) {
            Some(TypeDef::Struct { fields, size, union }) => {
                let mut s = format!("{} {} {{\n", if *union { "union" } else { "struct" }, name);
                let mut end = 0u64;
                for f in fields {
                    let explicit = !*union && f.offset != end.next_multiple_of(self.align_of(&f.ty).max(1));
                    s.push_str(&format!("    {}", self.declare(&f.ty, &f.name)));
                    if explicit {
                        s.push_str(&format!(" @ 0x{:x}", f.offset));
                    }
                    s.push_str(&format!(";    // +0x{:x}\n", f.offset));
                    end = f.offset + self.size_of(&f.ty);
                }
                s.push_str(&format!("}}; // size 0x{:x}\n", size));
                if !*union && *size != end.next_multiple_of(self.align_of(&Type::Named(name.into())).max(1)) {
                    s = s.replace(&format!("}}; // size 0x{:x}\n", size), &format!("}} @ 0x{:x};\n", size));
                }
                s
            }
            Some(TypeDef::Enum { values, .. }) => {
                let mut s = format!("enum {} {{\n", name);
                for (n, v) in values {
                    s.push_str(&format!("    {} = {},\n", n, v));
                }
                s.push_str("};\n");
                s
            }
            Some(TypeDef::Alias(t)) => format!("typedef {};\n", self.declare(t, name)),
            None => String::new(),
        }
    }

    // ---------------------------------------------------------------- parsing

    /// Parse a type such as `char *`, `struct node *` or `int[4]`.
    pub fn parse_type(&self, src: &str) -> Result<Type, String> {
        let mut p = Parser::new(src);
        let base = p.base_type(self)?;
        let (name, t) = p.declarator(base)?;
        if !name.is_empty() {
            return Err(format!("unexpected name '{}'", name));
        }
        p.eat(";");
        p.expect_end()?;
        self.check(&t)?;
        Ok(t)
    }

    /// Reject references to unknown type names.
    fn check(&self, t: &Type) -> Result<(), String> {
        match t {
            Type::Ptr(e) => match &**e {
                Type::Named(_) => Ok(()), // pointers to not-yet-defined structs are fine
                e => self.check(e),
            },
            Type::Array(e, _) => self.check(e),
            Type::Named(n) if !self.defs.contains_key(n) => Err(format!("unknown type '{}'", n)),
            _ => Ok(()),
        }
    }

    /// Parse `[stdcall] ret name(params);`.
    pub fn parse_proto(&self, src: &str) -> Result<(String, Proto), String> {
        let mut p = Parser::new(src);
        let stdcall = p.eat("stdcall") || p.eat("__stdcall");
        let base = p.base_type(self)?;
        let mut stars = 0;
        while p.eat("*") {
            stars += 1;
        }
        let stdcall = stdcall || p.eat("__stdcall") || p.eat("WINAPI");
        p.eat("__cdecl");
        let mut ret = base;
        for _ in 0..stars {
            ret = Type::ptr(ret);
        }
        let name = p.ident().ok_or("expected a function name")?;
        if !p.eat("(") {
            return Err("expected '('".into());
        }
        let mut proto = Proto { ret: if ret == Type::Void { None } else { Some(ret) }, params: vec![], variadic: false, stdcall };
        if !p.eat(")") {
            loop {
                if p.eat("...") {
                    proto.variadic = true;
                } else {
                    let base = p.base_type(self)?;
                    let (n, t) = p.declarator(base)?;
                    let t = match t {
                        Type::Array(e, _) => Type::Ptr(e),
                        t => t,
                    };
                    if !(t == Type::Void && n.is_empty()) {
                        let n = if n.is_empty() { format!("param_{}", proto.params.len() + 1) } else { n };
                        proto.params.push((n, t));
                    }
                }
                if p.eat(")") {
                    break;
                }
                if !p.eat(",") {
                    return Err("expected ',' or ')'".into());
                }
            }
        }
        p.eat(";");
        p.expect_end()?;
        Ok((name, proto))
    }

    /// Parse `struct`, `union`, `enum` and `typedef` declarations and add them.
    /// Returns the names defined. Nothing is changed if there is an error.
    pub fn parse_decls(&mut self, src: &str) -> Result<Vec<String>, String> {
        let mut db = self.clone();
        let mut names = Vec::new();
        let mut p = Parser::new(src);
        while !p.at_end() {
            if p.eat(";") {
                continue;
            }
            let typedef = p.eat("typedef");
            let union = p.peek() == Some("union");
            let kw = if p.eat("struct") || p.eat("union") {
                1
            } else if p.eat("enum") {
                2
            } else {
                0
            };
            if kw != 0 {
                let tag = p.ident();
                if p.eat("{") {
                    let tag = match tag {
                        Some(t) => t,
                        None => format!("anon_{}", db.defs.len()),
                    };
                    if kw == 1 {
                        db.parse_struct_body(&mut p, &tag, union)?;
                    } else {
                        db.parse_enum_body(&mut p, &tag)?;
                    }
                    names.push(tag.clone());
                    // optional `} name;` of a typedef
                    if typedef {
                        if let Some(alias) = p.ident() {
                            if alias != tag {
                                db.define(&alias, TypeDef::Alias(Type::Named(tag)));
                                names.push(alias);
                            }
                        }
                    }
                    if !p.eat(";") && !p.at_end() {
                        return Err("expected ';' after a declaration".into());
                    }
                    continue;
                }
                let tag = tag.ok_or("expected a name or '{'")?;
                if !typedef {
                    return Err(format!("expected '{{' after '{}'", tag));
                }
                let (name, t) = p.declarator(Type::Named(tag))?;
                if name.is_empty() {
                    return Err("typedef without a name".into());
                }
                db.define(&name, TypeDef::Alias(t));
                names.push(name);
            } else {
                if !typedef {
                    return Err(format!("expected struct, union, enum or typedef, found '{}'", p.peek().unwrap_or("")));
                }
                let base = p.base_type(&db)?;
                let (name, t) = p.declarator(base)?;
                if name.is_empty() {
                    return Err("typedef without a name".into());
                }
                db.check(&t)?;
                db.define(&name, TypeDef::Alias(t));
                names.push(name);
            }
            if !p.eat(";") && !p.at_end() {
                return Err("expected ';' after a declaration".into());
            }
        }
        if names.is_empty() {
            return Err("no declarations".into());
        }
        *self = db;
        Ok(names)
    }

    fn parse_struct_body(&mut self, p: &mut Parser, name: &str, union: bool) -> Result<(), String> {
        // allow self-referencing pointers while parsing
        self.define(name, TypeDef::Struct { fields: vec![], size: 0, union });
        let mut fields: Vec<Field> = Vec::new();
        let mut end = 0u64;
        let mut max = 0u64;
        let mut align = 1u64;
        while !p.eat("}") {
            let base = p.base_type(self)?;
            loop {
                let (fname, t) = p.declarator(base.clone())?;
                if fname.is_empty() {
                    return Err("field without a name".into());
                }
                self.check(&t)?;
                let size = self.size_of(&t);
                if size == 0 {
                    return Err(format!("field '{}' has an incomplete type", fname));
                }
                let a = self.align_of(&t).max(1);
                align = align.max(a);
                let off = if p.eat("@") {
                    p.number().ok_or("expected an offset after '@'")? as u64
                } else if union {
                    0
                } else {
                    end.next_multiple_of(a)
                };
                if fields.iter().any(|f| f.name == fname) {
                    return Err(format!("duplicate field '{}'", fname));
                }
                end = off + size;
                max = max.max(end);
                fields.push(Field { name: fname, ty: t, offset: off });
                if !p.eat(",") {
                    break;
                }
            }
            if !p.eat(";") {
                return Err(format!("expected ';' in struct {}", name));
            }
        }
        let size = if p.eat("@") { p.number().ok_or("expected a size after '@'")? as u64 } else { max.next_multiple_of(align) };
        if size < max {
            return Err(format!("struct {} is smaller than its fields", name));
        }
        fields.sort_by_key(|f| f.offset);
        self.define(name, TypeDef::Struct { fields, size, union });
        Ok(())
    }

    fn parse_enum_body(&mut self, p: &mut Parser, name: &str) -> Result<(), String> {
        let mut values = Vec::new();
        let mut next = 0i64;
        while !p.eat("}") {
            let n = p.ident().ok_or("expected an enumerator name")?;
            if p.eat("=") {
                next = p.number().ok_or("expected a number")?;
            }
            values.push((n, next));
            next = next.wrapping_add(1);
            if !p.eat(",") {
                if !p.eat("}") {
                    return Err("expected ',' or '}' in enum".into());
                }
                break;
            }
        }
        self.define(name, TypeDef::Enum { size: 4, values });
        Ok(())
    }
}

struct Parser {
    toks: Vec<String>,
    i: usize,
}

impl Parser {
    fn new(src: &str) -> Parser {
        let mut toks = Vec::new();
        let b: Vec<char> = src.chars().collect();
        let mut i = 0;
        while i < b.len() {
            let c = b[i];
            if c.is_whitespace() {
                i += 1;
            } else if c == '/' && b.get(i + 1) == Some(&'/') {
                while i < b.len() && b[i] != '\n' {
                    i += 1;
                }
            } else if c == '/' && b.get(i + 1) == Some(&'*') {
                i += 2;
                while i < b.len() && !(b[i] == '*' && b.get(i + 1) == Some(&'/')) {
                    i += 1;
                }
                i += 2;
            } else if c.is_alphanumeric() || c == '_' {
                let s = i;
                while i < b.len() && (b[i].is_alphanumeric() || b[i] == '_') {
                    i += 1;
                }
                toks.push(b[s..i].iter().collect());
            } else if c == '.' && b.get(i + 1) == Some(&'.') && b.get(i + 2) == Some(&'.') {
                toks.push("...".into());
                i += 3;
            } else {
                toks.push(c.to_string());
                i += 1;
            }
        }
        Parser { toks, i: 0 }
    }

    fn peek(&self) -> Option<&str> {
        self.toks.get(self.i).map(|s| s.as_str())
    }

    fn at_end(&self) -> bool {
        self.i >= self.toks.len()
    }

    fn eat(&mut self, t: &str) -> bool {
        if self.peek() == Some(t) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn expect_end(&self) -> Result<(), String> {
        match self.peek() {
            None => Ok(()),
            Some(t) => Err(format!("unexpected '{}'", t)),
        }
    }

    fn ident(&mut self) -> Option<String> {
        let t = self.peek()?;
        if t.chars().next().map(|c| c.is_alphabetic() || c == '_').unwrap_or(false) {
            let t = t.to_string();
            self.i += 1;
            Some(t)
        } else {
            None
        }
    }

    fn number(&mut self) -> Option<i64> {
        let neg = self.eat("-");
        let t = self.peek()?;
        let t = t.trim_end_matches(['u', 'U', 'l', 'L']);
        let v = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            u64::from_str_radix(h, 16).ok()? as i64
        } else {
            t.parse::<i64>().ok()?
        };
        self.i += 1;
        Some(if neg { v.wrapping_neg() } else { v })
    }

    fn base_type(&mut self, db: &TypeDb) -> Result<Type, String> {
        let mut signed: Option<bool> = None;
        let mut longs = 0;
        let mut short = false;
        let mut word: Option<String> = None;
        loop {
            match self.peek() {
                Some("const" | "volatile" | "restrict" | "extern" | "static" | "register") => self.i += 1,
                Some("unsigned") => {
                    signed = Some(false);
                    self.i += 1;
                }
                Some("signed") => {
                    signed = Some(true);
                    self.i += 1;
                }
                Some("long") => {
                    longs += 1;
                    self.i += 1;
                }
                Some("short") => {
                    short = true;
                    self.i += 1;
                }
                Some("struct" | "union" | "enum") => {
                    self.i += 1;
                    return Ok(Type::Named(self.ident().ok_or("expected a type name")?));
                }
                _ => break,
            }
        }
        let have = signed.is_some() || longs > 0 || short;
        if let Some(t) = self.peek() {
            let is_basic = matches!(t, "void" | "char" | "int" | "float" | "double" | "bool" | "_Bool");
            if is_basic || !have {
                word = self.ident();
            }
        }
        let s = signed.unwrap_or(true);
        let int = |size| Type::Int { size, signed: s };
        // `long` is 4 bytes on Windows and 32-bit targets, 8 on LP64
        let long_size = db.size_of(&Type::Named("off_t".into())).max(4) as u8;
        Ok(match word.as_deref() {
            None if short => int(2),
            None if longs >= 2 => int(8),
            None if longs == 1 => int(long_size),
            None if signed.is_some() => int(4),
            None => return Err("expected a type".into()),
            Some("void") => Type::Void,
            Some("bool" | "_Bool") => Type::Bool,
            Some("char") => match signed {
                Some(sg) => Type::Int { size: 1, signed: sg },
                None => Type::Char,
            },
            Some("int") if short => int(2),
            Some("int") if longs >= 2 => int(8),
            Some("int") if longs == 1 => int(long_size),
            Some("int") => int(4),
            Some("float") => Type::Float(4),
            Some("double") => Type::Float(8),
            Some("longlong") => int(8),
            Some("uint") => Type::Int { size: 4, signed: false },
            Some("byte") => Type::Int { size: 1, signed: false },
            Some("ushort") => Type::Int { size: 2, signed: false },
            Some("ulong") => Type::Int { size: long_size, signed: false },
            Some("ulonglong") => Type::Int { size: 8, signed: false },
            Some("code") => Type::Code,
            Some(w) if w.starts_with("undefined") => Type::Unknown(w[9..].parse().unwrap_or(1)),
            Some(w) => Type::Named(w.to_string()),
        })
    }

    /// `* * name [n][m]` or `(*name)(...)`.
    fn declarator(&mut self, base: Type) -> Result<(String, Type), String> {
        let mut t = base;
        while self.eat("*") {
            t = Type::ptr(t);
            while self.eat("const") || self.eat("volatile") || self.eat("restrict") {}
        }
        if self.eat("(") {
            // function pointer
            while self.eat("__stdcall") || self.eat("__cdecl") || self.eat("WINAPI") || self.eat("CALLBACK") {}
            if !self.eat("*") {
                return Err("expected '*' in a function pointer".into());
            }
            let name = self.ident().unwrap_or_default();
            if !self.eat(")") || !self.eat("(") {
                return Err("malformed function pointer".into());
            }
            let mut depth = 1;
            while depth > 0 {
                match self.peek() {
                    Some("(") => depth += 1,
                    Some(")") => depth -= 1,
                    Some(_) => {}
                    None => return Err("malformed function pointer".into()),
                }
                self.i += 1;
            }
            return Ok((name, Type::ptr(Type::Code)));
        }
        let name = self.ident().unwrap_or_default();
        let mut dims = Vec::new();
        while self.eat("[") {
            let n = if self.eat("]") {
                0
            } else {
                let n = self.number().ok_or("expected an array length")?;
                if !self.eat("]") {
                    return Err("expected ']'".into());
                }
                n.max(0) as u64
            };
            dims.push(n);
        }
        for n in dims.into_iter().rev() {
            t = Type::Array(Box::new(t), n);
        }
        Ok((name, t))
    }
}

impl TypeDb {
    /// Print a prototype as C.
    pub fn proto_to_c(&self, name: &str, p: &Proto) -> String {
        let ret = p.ret.clone().unwrap_or(Type::Void);
        let mut params: Vec<String> = p.params.iter().map(|(n, t)| self.declare(t, n)).collect();
        if p.variadic {
            params.push("...".into());
        }
        if params.is_empty() {
            params.push("void".into());
        }
        format!("{}{}({})", if p.stdcall { "stdcall " } else { "" }, self.declare(&ret, name), params.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_struct_and_members() {
        let mut db = TypeDb::new(8, 4);
        db.parse_decls("struct point { int x, y; };\ntypedef struct node { char tag[6]; struct node *next; struct point pos; } node_t;").unwrap();
        assert_eq!(db.size_of(&Type::Named("node_t".into())), 24);
        let t = Type::Named("node_t".into());
        assert_eq!(db.member_at(&t, 8, 8).unwrap().0, ".next");
        assert_eq!(db.member_at(&t, 20, 4).unwrap().0, ".pos.y");
        assert_eq!(db.member_at(&t, 2, 1).unwrap().0, ".tag[2]");
        let c = db.to_c("node");
        let mut db2 = TypeDb::new(8, 4);
        db2.parse_decls("struct point { int x, y; };").unwrap();
        db2.parse_decls(&c).unwrap();
        assert_eq!(db.get("node"), db2.get("node"));
    }

    #[test]
    fn parse_prototypes() {
        let db = TypeDb::new(8, 4);
        let (n, p) = db.parse_proto("int printf(const char *format, ...);").unwrap();
        assert_eq!(n, "printf");
        assert!(p.variadic);
        assert_eq!(p.params[0].1, Type::ptr(Type::Char));
        assert_eq!(db.proto_to_c(&n, &p), "int printf(char *format, ...)");
        assert!(db.parse_type("nope_t").is_err());
    }

    #[test]
    fn enums_and_gaps() {
        let mut db = TypeDb::new(4, 4);
        db.parse_decls("enum color { RED, GREEN = 5, BLUE };").unwrap();
        assert_eq!(db.enum_of(&Type::Named("color".into())).unwrap()[2], ("BLUE".to_string(), 6));
        db.parse_decls("struct s { int a; int b @ 0x10; } @ 0x20;").unwrap();
        assert_eq!(db.size_of(&Type::Named("s".into())), 0x20);
        let text = db.to_c("s");
        let mut db2 = TypeDb::new(4, 4);
        db2.parse_decls(&text).unwrap();
        assert_eq!(db.get("s"), db2.get("s"));
    }
}
