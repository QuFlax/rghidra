//! The loaded program: memory, symbols, imports/exports — the equivalent of a Ghidra "Program".

use crate::memory::{Addr, Memory};
use crate::protos::Protos;
use crate::types::{Proto, Type, TypeDb};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86,
    X86_64,
}

impl Arch {
    pub fn ptr_size(self) -> u8 {
        match self {
            Arch::X86 => 4,
            Arch::X86_64 => 8,
        }
    }
    pub fn is_64(self) -> bool {
        self == Arch::X86_64
    }
    pub fn name(self) -> &'static str {
        match self {
            Arch::X86 => "x86:LE:32:default",
            Arch::X86_64 => "x86:LE:64:default",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Elf,
    Pe,
    Raw,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Format::Elf => "Executable and Linking Format (ELF)",
            Format::Pe => "Portable Executable (PE)",
            Format::Raw => "Raw Binary",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallConv {
    /// System V AMD64: RDI, RSI, RDX, RCX, R8, R9
    SysV64,
    /// Microsoft x64: RCX, RDX, R8, R9 + 32-byte shadow space
    Win64,
    /// 32-bit stack based (cdecl/stdcall)
    Stack32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SymbolKind {
    Function,
    Import,
    Data,
    Label,
}

#[derive(Clone, Debug)]
pub struct Symbol {
    pub name: String,
    pub addr: Addr,
    pub kind: SymbolKind,
    pub size: u64,
    /// True if this came from the user (rename) rather than the file.
    pub user: bool,
    pub global: bool,
}

#[derive(Clone, Debug)]
pub struct Import {
    pub name: String,
    pub library: String,
    /// Address in the synthetic EXTERNAL block that represents this import.
    pub ext_addr: Addr,
    /// GOT/IAT slots that the loader filled with `ext_addr`.
    pub slots: Vec<Addr>,
}

#[derive(Clone, Debug)]
pub struct Export {
    pub name: String,
    pub addr: Addr,
    pub ordinal: Option<u32>,
}

/// A named, optionally typed, variable.
#[derive(Clone, Debug, PartialEq)]
pub struct VarInfo {
    pub name: String,
    pub ty: Option<Type>,
}

/// What debug information or the user says about one function.
#[derive(Clone, Debug, Default)]
pub struct FuncInfo {
    pub proto: Option<Proto>,
    /// Stack variables by offset from the stack pointer at entry.
    pub stack: BTreeMap<i64, VarInfo>,
    /// Stack variables by offset from the stack pointer after the prologue.
    pub frame_sp: BTreeMap<i64, VarInfo>,
    /// User overrides of decompiler variables, keyed by their automatic name.
    pub vars: BTreeMap<String, VarInfo>,
}

#[derive(Clone, Debug, Default)]
pub struct SymbolTable {
    by_addr: BTreeMap<Addr, Vec<Symbol>>,
    by_name: HashMap<String, Addr>,
}

impl SymbolTable {
    pub fn add(&mut self, sym: Symbol) {
        if sym.name.is_empty() {
            return;
        }
        let list = self.by_addr.entry(sym.addr).or_default();
        if let Some(existing) = list.iter_mut().find(|s| s.name == sym.name) {
            if sym.kind < existing.kind {
                existing.kind = sym.kind;
            }
            if existing.size == 0 {
                existing.size = sym.size;
            }
            return;
        }
        self.by_name.entry(sym.name.clone()).or_insert(sym.addr);
        list.push(sym);
    }

    /// Change the names `f` gives a replacement for.
    pub fn map_names(&mut self, f: impl Fn(&Symbol) -> Option<String>) {
        self.by_name.clear();
        for list in self.by_addr.values_mut() {
            for s in list.iter_mut() {
                if let Some(n) = f(s) {
                    s.name = n;
                }
                self.by_name.entry(s.name.clone()).or_insert(s.addr);
            }
        }
    }

    /// Replace the primary name at `addr` with a user-defined one.
    pub fn rename(&mut self, addr: Addr, name: &str, kind: SymbolKind) {
        let list = self.by_addr.entry(addr).or_default();
        list.retain(|s| !s.user);
        let size = list.first().map(|s| s.size).unwrap_or(0);
        list.insert(
            0,
            Symbol { name: name.to_string(), addr, kind, size, user: true, global: true },
        );
        self.by_name.insert(name.to_string(), addr);
    }

    /// The best symbol at an address: user names, then functions/imports, then globals.
    pub fn primary(&self, addr: Addr) -> Option<&Symbol> {
        let list = self.by_addr.get(&addr)?;
        list.iter().min_by_key(|s| (!s.user, s.kind, !s.global, s.name.starts_with('.'), s.name.len()))
    }

    pub fn name_at(&self, addr: Addr) -> Option<&str> {
        self.primary(addr).map(|s| s.name.as_str())
    }

    pub fn all_at(&self, addr: Addr) -> &[Symbol] {
        self.by_addr.get(&addr).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn lookup(&self, name: &str) -> Option<Addr> {
        self.by_name.get(name).copied()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Symbol> {
        self.by_addr.values().flat_map(|v| v.iter())
    }

    /// Closest symbol at or below `addr`.
    pub fn containing(&self, addr: Addr) -> Option<&Symbol> {
        let (_, list) = self.by_addr.range(..=addr).next_back()?;
        list.first()
    }

    pub fn len(&self) -> usize {
        self.by_addr.values().map(|v| v.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.by_addr.is_empty()
    }
}

#[derive(Clone, Debug)]
pub struct Program {
    pub name: String,
    pub format: Format,
    pub arch: Arch,
    pub cc: CallConv,
    pub image_base: Addr,
    pub entry: Option<Addr>,
    pub memory: Memory,
    pub symbols: SymbolTable,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    /// Extra function starts known from metadata (e.g. PE .pdata).
    pub function_hints: Vec<Addr>,
    /// Key/value facts for the "info" view.
    pub info: Vec<(String, String)>,
    /// External address -> index into `imports`.
    pub ext_map: HashMap<Addr, usize>,
    /// For ELF i386 PIC code: the address of _GLOBAL_OFFSET_TABLE_ (EBX base in PLT stubs).
    pub got_base: Option<Addr>,
    /// Data types (built-in, from debug information and from the user).
    pub types: TypeDb,
    pub funcs_info: BTreeMap<Addr, FuncInfo>,
    /// Types of global data.
    pub data_types: BTreeMap<Addr, Type>,
    /// Known library prototypes.
    pub protos: Arc<Protos>,
    /// Raw DWARF sections, consumed by the debug-info import.
    pub debug_sections: HashMap<String, Vec<u8>>,
    /// Value to add to DWARF addresses.
    pub debug_bias: u64,
    /// PDB path recorded in a PE file.
    pub pdb_hint: Option<String>,
    /// C++ classes found through their run-time type information.
    pub classes: Vec<crate::cpp::Class>,
    /// Where memory comes from in the file: (address, file offset, length).
    pub file_map: Vec<(Addr, u64, u64)>,
    /// PE: where a new section for the user's own code can go.
    pub hook_area: Option<Addr>,
    /// PE: addresses the Windows loader rewrites when it moves the image.
    pub relocs: std::collections::BTreeSet<Addr>,
}

impl Program {
    pub fn new(name: &str, format: Format, arch: Arch) -> Self {
        let cc = match (format, arch) {
            (_, Arch::X86) => CallConv::Stack32,
            (Format::Pe, Arch::X86_64) => CallConv::Win64,
            _ => CallConv::SysV64,
        };
        Program {
            name: name.to_string(),
            format,
            arch,
            cc,
            image_base: 0,
            entry: None,
            memory: Memory::new(),
            symbols: SymbolTable::default(),
            imports: Vec::new(),
            exports: Vec::new(),
            function_hints: Vec::new(),
            info: Vec::new(),
            ext_map: HashMap::new(),
            got_base: None,
            types: TypeDb::new(arch.ptr_size(), if format == Format::Pe { 4 } else { arch.ptr_size() }),
            funcs_info: BTreeMap::new(),
            data_types: BTreeMap::new(),
            protos: Arc::new(Protos::new(&TypeDb::new(arch.ptr_size(), if format == Format::Pe { 4 } else { arch.ptr_size() }))),
            debug_sections: HashMap::new(),
            debug_bias: 0,
            pdb_hint: None,
            classes: Vec::new(),
            file_map: Vec::new(),
            hook_area: None,
            relocs: Default::default(),
        }
    }

    /// File offset of the byte at `a`, if the file holds it.
    pub fn file_offset(&self, a: Addr) -> Option<u64> {
        self.file_map.iter().find(|m| a >= m.0 && a - m.0 < m.2).map(|m| m.1 + (a - m.0))
    }

    /// The prototype of the function at `a`: from debug information or the
    /// user, else from the library database for imports and known names.
    pub fn proto_at(&self, a: Addr) -> Option<&Proto> {
        let library = || {
            let name = match self.import_at(a) {
                Some(i) => Some(i.name.as_str()),
                None => self.symbols.name_at(a),
            };
            name.and_then(|n| self.protos.get(n))
        };
        if let Some(p) = self.funcs_info.get(&a).and_then(|f| f.proto.as_ref()) {
            // assembly routines come with an empty `void f()`: trust the library table there
            if p.params.is_empty() && p.ret.is_none() && !p.variadic {
                if let Some(l) = library() {
                    return Some(l);
                }
            }
            return Some(p);
        }
        library()
    }

    pub fn ptr_size(&self) -> u8 {
        self.arch.ptr_size()
    }

    pub fn read_ptr(&self, a: Addr) -> Option<Addr> {
        self.memory.read_uint(a, self.ptr_size() as usize)
    }

    /// The import that an address refers to — either its EXTERNAL address or a GOT/IAT slot.
    pub fn import_at(&self, a: Addr) -> Option<&Import> {
        self.ext_map.get(&a).map(|&i| &self.imports[i])
    }

    /// If `slot` holds a pointer to an import, return it (e.g. `call [__imp_printf]`).
    pub fn import_via_slot(&self, slot: Addr) -> Option<&Import> {
        let p = self.read_ptr(slot)?;
        self.import_at(p)
    }

    pub fn format_addr(&self, a: Addr) -> String {
        format!("{:08x}", a)
    }

    /// Display name for an address: symbol, else Ghidra-style default label.
    pub fn label_for(&self, a: Addr, default_prefix: &str) -> String {
        match self.symbols.name_at(a) {
            Some(n) => n.to_string(),
            None => format!("{}_{}", default_prefix, self.format_addr(a)),
        }
    }

    /// Create the synthetic EXTERNAL block holding one pointer-sized slot per import,
    /// and register the import symbols. Loaders call this after collecting imports.
    pub fn finalize_externals(&mut self) {
        if self.imports.is_empty() {
            return;
        }
        let psz = self.ptr_size() as u64;
        let top = self.memory.max_addr().unwrap_or(0x1000);
        let base = crate::util::align_up(top, 0x1000) + 0x1000;
        let size = psz * self.imports.len() as u64;
        self.memory.add_block(crate::memory::MemoryBlock {
            name: "EXTERNAL".into(),
            start: base,
            size,
            data: Vec::new(),
            read: true,
            write: false,
            exec: false,
            initialized: false,
        });
        for i in 0..self.imports.len() {
            let ext = base + psz * i as u64;
            self.imports[i].ext_addr = ext;
            self.ext_map.insert(ext, i);
            let slots = self.imports[i].slots.clone();
            for s in slots {
                self.memory.write_uint(s, ext, psz as usize);
            }
            let name = self.imports[i].name.clone();
            self.symbols.add(Symbol {
                name,
                addr: ext,
                kind: SymbolKind::Import,
                size: psz,
                user: false,
                global: true,
            });
        }
        self.info.push(("External Symbols".into(), self.imports.len().to_string()));
    }
}
