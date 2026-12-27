//! String discovery (ASCII and UTF-16LE).

use super::Analysis;
use crate::memory::Addr;
use crate::program::{Format, Program};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub struct StringItem {
    pub addr: Addr,
    /// Length in bytes including the terminator.
    pub len: u64,
    pub value: String,
    pub wide: bool,
}

impl StringItem {
    /// Ghidra-style label: s_Hello_world_00102004 / u_Text_...
    pub fn label(&self, prog: &Program) -> String {
        let mut s = String::new();
        for c in self.value.chars() {
            if s.len() >= 20 {
                break;
            }
            if c.is_ascii_alphanumeric() {
                s.push(c);
            } else if c == ' ' || c == '_' {
                s.push('_');
            }
        }
        format!("{}_{}_{}", if self.wide { "u" } else { "s" }, s, prog.format_addr(self.addr))
    }

    /// C literal form.
    pub fn quoted(&self) -> String {
        let mut out = String::from("\"");
        for c in self.value.chars() {
            match c {
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
        if self.wide {
            format!("L{}", out)
        } else {
            out
        }
    }
}

fn printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t'
}

/// Try to read a NUL-terminated ASCII string at `a` with at least `min` chars.
pub fn ascii_at(prog: &Program, a: Addr, min: usize) -> Option<StringItem> {
    let data = prog.memory.bytes_from(a);
    let mut n = 0;
    while n < data.len() && n < 4096 && printable(data[n]) {
        n += 1;
    }
    if n < min || n >= data.len() || data[n] != 0 {
        return None;
    }
    Some(StringItem { addr: a, len: n as u64 + 1, value: String::from_utf8_lossy(&data[..n]).into_owned(), wide: false })
}

pub fn utf16_at(prog: &Program, a: Addr, min: usize) -> Option<StringItem> {
    let data = prog.memory.bytes_from(a);
    let mut n = 0;
    let mut s = String::new();
    while n + 1 < data.len() && n < 8192 {
        let c = data[n] as u16 | (data[n + 1] as u16) << 8;
        if c == 0 {
            break;
        }
        if c > 0xff || !printable(c as u8) {
            return None;
        }
        s.push(c as u8 as char);
        n += 2;
    }
    if s.len() < min || n + 1 >= data.len() {
        return None;
    }
    Some(StringItem { addr: a, len: n as u64 + 2, value: s, wide: true })
}

pub fn find_strings(prog: &Program, an: &Analysis) -> BTreeMap<Addr, StringItem> {
    let mut out = BTreeMap::new();
    // Referenced strings first (allow short ones).
    for (&to, _) in an.xrefs_to.iter() {
        if prog.memory.is_exec(to) && an.insns.contains_key(&to) {
            continue;
        }
        if let Some(s) = ascii_at(prog, to, 2) {
            out.insert(to, s);
        } else if prog.format == Format::Pe {
            if let Some(s) = utf16_at(prog, to, 2) {
                out.insert(to, s);
            }
        }
    }
    // Scan read-only/data blocks.
    for b in prog.memory.blocks() {
        if b.exec || !b.initialized || b.name == "Headers" || b.name.starts_with(".debug") || b.name == ".dynstr"
            || b.name == ".strtab" || b.name == ".shstrtab" || b.name == ".dynsym" || b.name == ".symtab"
        {
            continue;
        }
        let d = &b.data;
        let mut i = 0;
        while i < d.len() {
            if printable(d[i]) {
                let mut j = i;
                while j < d.len() && printable(d[j]) {
                    j += 1;
                }
                if j - i >= 4 && j < d.len() && d[j] == 0 {
                    let a = b.start + i as u64;
                    out.entry(a).or_insert(StringItem {
                        addr: a,
                        len: (j - i + 1) as u64,
                        value: String::from_utf8_lossy(&d[i..j]).into_owned(),
                        wide: false,
                    });
                }
                // UTF-16 check from i
                i = j.max(i + 1);
            } else {
                i += 1;
            }
        }
        if prog.format == Format::Pe {
            let mut i = 0;
            while i + 10 < d.len() {
                if printable(d[i]) && d[i + 1] == 0 && printable(d[i + 2]) && d[i + 3] == 0 {
                    let a = b.start + i as u64;
                    if let Some(s) = utf16_at(prog, a, 4) {
                        let l = s.len as usize;
                        out.entry(a).or_insert(s);
                        i += l;
                        continue;
                    }
                }
                i += 2;
            }
        }
    }
    out
}
