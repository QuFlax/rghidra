//! User annotations (renames, comments) persisted next to the binary in a
//! plain-text `.rgproj` file, so analysis stays reproducible and diffable.
//!
//! Format, one entry per line:
//! ```text
//! # rghidra project
//! rename 00101650 main_loop
//! comment 00101681 computes fib(10)
//! type 00000000 struct node { int value; struct node *next; };
//! data 00104010 struct node
//! proto 00101650 int main_loop(int argc, char **argv);
//! var 00101650 iVar1 count int
//! bp 00101681
//! patch 00101690 9090
//! ```

use crate::memory::Addr;
use crate::program::{Program, SymbolKind, VarInfo};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default)]
pub struct Project {
    pub path: Option<PathBuf>,
    pub renames: BTreeMap<Addr, String>,
    pub comments: BTreeMap<Addr, String>,
    /// User type declarations (C source), in definition order.
    pub types: Vec<(String, String)>,
    /// Types of global data.
    pub data: BTreeMap<Addr, String>,
    /// Function prototypes (C source).
    pub protos: BTreeMap<Addr, String>,
    /// Decompiler variable overrides: (function, automatic name) -> (name, type).
    pub vars: BTreeMap<(Addr, String), (String, String)>,
    /// Debugger breakpoints.
    pub breakpoints: BTreeSet<Addr>,
    /// Changed bytes of the program.
    pub patches: BTreeMap<Addr, u8>,
    /// Patched bytes that are only reverted together, under a label.
    pub groups: Vec<(String, BTreeSet<Addr>)>,
    pub dirty: bool,
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\n', "\\n")
}

fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('n') => out.push('\n'),
                Some(o) => out.push(o),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

impl Project {
    /// Default sidecar path for a binary: `<binary>.rgproj`.
    pub fn sidecar(binary: &Path) -> PathBuf {
        let mut p = binary.as_os_str().to_owned();
        p.push(".rgproj");
        PathBuf::from(p)
    }

    pub fn load(path: &Path) -> crate::Result<Project> {
        let mut p = Project { path: Some(path.to_path_buf()), ..Default::default() };
        if !path.exists() {
            return Ok(p);
        }
        let text = std::fs::read_to_string(path)?;
        for (ln, line) in text.lines().enumerate() {
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.splitn(3, ' ');
            let kind = parts.next().unwrap_or("");
            let addr = parts.next().and_then(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok());
            let rest = parts.next().unwrap_or("");
            let Some(addr) = addr else {
                return Err(crate::Error(format!("{}:{}: bad address", path.display(), ln + 1)));
            };
            match kind {
                "rename" => {
                    p.renames.insert(addr, rest.to_string());
                }
                "comment" => {
                    p.comments.insert(addr, unescape(rest));
                }
                "type" => {
                    let src = unescape(rest);
                    let name = type_name_of(&src);
                    p.types.retain(|t| t.0 != name);
                    p.types.push((name, src));
                }
                "bp" => {
                    p.breakpoints.insert(addr);
                }
                "patch" => {
                    let hex = rest.as_bytes();
                    let bytes: Option<Vec<u8>> = hex.chunks(2).map(|c| std::str::from_utf8(c).ok().filter(|c| c.len() == 2).and_then(|c| u8::from_str_radix(c, 16).ok())).collect();
                    let Some(bytes) = bytes else {
                        return Err(crate::Error(format!("{}:{}: bad patch bytes", path.display(), ln + 1)));
                    };
                    p.patches.extend(bytes.into_iter().enumerate().map(|(i, b)| (addr + i as u64, b)));
                }
                "group" => {
                    let mut words = rest.split(' ');
                    let label = words.next().unwrap_or("").to_string();
                    let mut set = BTreeSet::new();
                    for w in words {
                        let range = w.split_once(':').and_then(|(a, n)| Some((u64::from_str_radix(a, 16).ok()?, n.parse::<u64>().ok().filter(|&n| n <= 0x10000)?)));
                        let Some((start, n)) = range else {
                            return Err(crate::Error(format!("{}:{}: bad group", path.display(), ln + 1)));
                        };
                        set.extend(start..start.saturating_add(n));
                    }
                    p.groups.push((label, set));
                }
                "data" => {
                    p.data.insert(addr, rest.to_string());
                }
                "proto" => {
                    p.protos.insert(addr, rest.to_string());
                }
                "var" => {
                    let mut it = rest.splitn(3, ' ');
                    let (auto, name, ty) = (it.next().unwrap_or(""), it.next().unwrap_or("-"), it.next().unwrap_or("-"));
                    let dash = |s: &str| if s == "-" { String::new() } else { s.to_string() };
                    p.vars.insert((addr, auto.to_string()), (dash(name), dash(ty)));
                }
                other => return Err(crate::Error(format!("{}:{}: unknown entry '{}'", path.display(), ln + 1, other))),
            }
        }
        Ok(p)
    }

    pub fn save(&mut self) -> crate::Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        let mut s = String::from("# rghidra project\n");
        for (a, n) in &self.renames {
            s.push_str(&format!("rename {:08x} {}\n", a, n));
        }
        for (a, c) in &self.comments {
            s.push_str(&format!("comment {:08x} {}\n", a, escape(c)));
        }
        for (_, src) in &self.types {
            s.push_str(&format!("type 00000000 {}\n", escape(src)));
        }
        for (a, t) in &self.data {
            s.push_str(&format!("data {:08x} {}\n", a, t));
        }
        for (a, t) in &self.protos {
            s.push_str(&format!("proto {:08x} {}\n", a, escape(t)));
        }
        for ((a, auto), (name, ty)) in &self.vars {
            let dash = |s: &String| if s.is_empty() { "-".to_string() } else { s.clone() };
            s.push_str(&format!("var {:08x} {} {} {}\n", a, auto, dash(name), dash(ty)));
        }
        for a in &self.breakpoints {
            s.push_str(&format!("bp {:08x}\n", a));
        }
        for (a, bytes) in self.patch_runs() {
            let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
            s.push_str(&format!("patch {:08x} {}\n", a, hex));
        }
        for (label, set) in &self.groups {
            let mut ranges: Vec<(Addr, u64)> = Vec::new();
            for &a in set {
                match ranges.last_mut() {
                    Some((start, n)) if *start + *n == a => *n += 1,
                    _ => ranges.push((a, 1)),
                }
            }
            let ranges: Vec<String> = ranges.iter().map(|(a, n)| format!("{:x}:{}", a, n)).collect();
            s.push_str(&format!("group 00000000 {} {}\n", label, ranges.join(" ")));
        }
        std::fs::write(path, s)?;
        self.dirty = false;
        Ok(())
    }

    /// The patches as runs of consecutive bytes.
    pub fn patch_runs(&self) -> Vec<(Addr, Vec<u8>)> {
        let mut runs: Vec<(Addr, Vec<u8>)> = Vec::new();
        for (&a, &b) in &self.patches {
            match runs.last_mut() {
                Some((start, bytes)) if *start + bytes.len() as u64 == a => bytes.push(b),
                _ => runs.push((a, vec![b])),
            }
        }
        runs
    }

    pub fn set_patch(&mut self, addr: Addr, bytes: &[u8]) {
        self.patches.extend(bytes.iter().enumerate().map(|(i, &b)| (addr + i as u64, b)));
        self.dirty = true;
    }

    /// Keep these patches together. Groups that share a byte become one.
    pub fn add_group(&mut self, label: &str, writes: &[(Addr, Vec<u8>)]) {
        let mut set: BTreeSet<Addr> = writes.iter().flat_map(|(a, b)| *a..*a + b.len() as u64).collect();
        let mut labels = vec![label.to_string()];
        self.groups.retain(|(l, other)| {
            let apart = other.is_disjoint(&set);
            if !apart {
                set.extend(other.iter().copied());
                labels.extend(l.split(',').map(str::to_string));
            }
            apart
        });
        labels.sort();
        labels.dedup();
        self.groups.push((labels.join(","), set));
        self.dirty = true;
    }

    fn drop_group(&mut self, n: usize) {
        for a in self.groups.remove(n).1 {
            self.patches.remove(&a);
        }
        self.dirty = true;
    }

    /// Revert the group with this label; false if there is none.
    pub fn revert_group(&mut self, label: &str) -> bool {
        let Some(n) = self.groups.iter().position(|g| g.0.split(',').any(|l| l == label)) else { return false };
        self.drop_group(n);
        true
    }

    /// Drop the group or patched run that contains `addr`; false if there is none.
    pub fn revert_patch(&mut self, addr: Addr) -> bool {
        if let Some(n) = self.groups.iter().position(|g| g.1.contains(&addr)) {
            self.drop_group(n);
            return true;
        }
        let Some((start, bytes)) = self.patch_runs().into_iter().find(|r| addr >= r.0 && addr < r.0 + r.1.len() as u64) else { return false };
        for a in start..start + bytes.len() as u64 {
            self.patches.remove(&a);
        }
        self.dirty = true;
        true
    }

    /// Apply user renames, types and prototypes to the program. Returns
    /// a warning for every entry that no longer parses.
    pub fn apply(&self, prog: &mut Program) -> Vec<String> {
        let mut warnings = Vec::new();
        let in_area = prog.hook_area.is_some_and(|h| self.patches.range(h..h + crate::patch::HOOK_AREA_SIZE).next().is_some());
        if in_area {
            crate::patch::add_hook_area(prog);
        }
        for (a, bytes) in self.patch_runs() {
            if !prog.memory.write(a, &bytes) {
                warnings.push(format!("patch {:x}: no initialized bytes there", a));
            }
        }
        self.apply_names(prog);
        for (name, src) in &self.types {
            if let Err(e) = prog.types.parse_decls(src) {
                warnings.push(format!("type {}: {}", name, e));
            }
        }
        for (a, t) in &self.data {
            match prog.types.parse_type(t) {
                Ok(ty) => {
                    prog.data_types.insert(*a, ty);
                }
                Err(e) => warnings.push(format!("data {:x}: {}", a, e)),
            }
        }
        for (a, t) in &self.protos {
            match prog.types.parse_proto(t) {
                Ok((_, proto)) => prog.funcs_info.entry(*a).or_default().proto = Some(proto),
                Err(e) => warnings.push(format!("proto {:x}: {}", a, e)),
            }
        }
        for ((f, auto), (name, ty)) in &self.vars {
            let ty = if ty.is_empty() {
                None
            } else {
                match prog.types.parse_type(ty) {
                    Ok(t) => Some(t),
                    Err(e) => {
                        warnings.push(format!("var {:x} {}: {}", f, auto, e));
                        continue;
                    }
                }
            };
            prog.funcs_info.entry(*f).or_default().vars.insert(auto.clone(), VarInfo { name: name.clone(), ty });
        }
        warnings
    }

    fn apply_names(&self, prog: &mut Program) {
        for (a, n) in &self.renames {
            let kind = prog.symbols.primary(*a).map(|s| s.kind).unwrap_or(SymbolKind::Label);
            let kind = if prog.memory.is_exec(*a) && kind == SymbolKind::Label { SymbolKind::Function } else { kind };
            prog.symbols.rename(*a, n, kind);
        }
    }

    /// Add or replace a user type declaration (one or more C declarations).
    pub fn set_type(&mut self, name: &str, src: &str) {
        match self.types.iter_mut().find(|t| t.0 == name) {
            Some(t) => t.1 = src.to_string(),
            None => self.types.push((name.to_string(), src.to_string())),
        }
        self.dirty = true;
    }

    pub fn remove_type(&mut self, name: &str) {
        self.types.retain(|t| t.0 != name);
        self.dirty = true;
    }

    pub fn set_data(&mut self, a: Addr, ty: Option<&str>) {
        match ty {
            Some(t) => self.data.insert(a, t.to_string()),
            None => self.data.remove(&a),
        };
        self.dirty = true;
    }

    pub fn set_proto(&mut self, a: Addr, proto: Option<&str>) {
        match proto {
            Some(t) => self.protos.insert(a, t.to_string()),
            None => self.protos.remove(&a),
        };
        self.dirty = true;
    }

    pub fn set_var(&mut self, func: Addr, auto: &str, name: &str, ty: &str) {
        if name.is_empty() && ty.is_empty() {
            self.vars.remove(&(func, auto.to_string()));
        } else {
            self.vars.insert((func, auto.to_string()), (name.to_string(), ty.to_string()));
        }
        self.dirty = true;
    }

    pub fn rename(&mut self, a: Addr, name: &str) {
        self.renames.insert(a, name.to_string());
        self.dirty = true;
    }

    pub fn comment(&mut self, a: Addr, text: &str) {
        if text.is_empty() {
            self.comments.remove(&a);
        } else {
            self.comments.insert(a, text.to_string());
        }
        self.dirty = true;
    }
}

/// The tag or typedef name a declaration defines (`struct node {..}` -> `node`).
pub fn type_name_of(src: &str) -> String {
    let head = src.split(['{', ';']).next().unwrap_or("");
    let words: Vec<&str> = head.split_whitespace().filter(|w| !matches!(*w, "struct" | "union" | "enum" | "typedef")).collect();
    if src.trim_start().starts_with("typedef") {
        // name is the last identifier before the final `;`
        let t = src.trim_end().trim_end_matches(';');
        return t.rsplit(|c: char| !(c.is_alphanumeric() || c == '_')).next().unwrap_or("").to_string();
    }
    words.first().map(|w| w.trim_matches('*').to_string()).unwrap_or_default()
}
