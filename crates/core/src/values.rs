//! Typed display of a variable's value from the memory of a stopped process.

use crate::types::{Type, TypeDb};

/// Reads run-time memory. `None` means the bytes are not here (yet); a shorter
/// result means the readable range ends there.
pub type ReadMem<'a> = dyn FnMut(u64, usize) -> Option<Vec<u8>> + 'a;

const MAX_BYTES: u64 = 256;
const MAX_ITEMS: usize = 8;
const TEXT_LEN: usize = 64;

/// The value of type `ty` stored at `addr`.
pub fn value_at(db: &TypeDb, ty: &Type, addr: u64, mem: &mut ReadMem) -> String {
    let size = db.size_of(ty).clamp(1, MAX_BYTES) as usize;
    match mem(addr, size) {
        None => "…".into(),
        Some(b) if b.is_empty() => "<unreadable>".into(),
        Some(b) => format_bytes(db, ty, &b, 0, mem),
    }
}

/// The value of type `ty` from its bytes (little endian), following pointers
/// one level.
pub fn format_bytes(db: &TypeDb, ty: &Type, bytes: &[u8], depth: u8, mem: &mut ReadMem) -> String {
    let resolved = db.resolve(ty);
    if let Some(values) = db.enum_of(&resolved) {
        let v = signed(bytes, db.size_of(&resolved) as usize);
        return match values.iter().find(|x| x.1 == v) {
            Some((name, _)) => format!("{} ({})", name, v),
            None => v.to_string(),
        };
    }
    if let Some((_, fields, _)) = db.struct_of(&resolved) {
        if depth > 2 {
            return "{…}".into();
        }
        let mut parts = Vec::new();
        for f in fields.iter().take(MAX_ITEMS) {
            let v = match bytes.get(f.offset as usize..).filter(|b| !b.is_empty()) {
                Some(b) => format_bytes(db, &f.ty, b, depth + 1, mem),
                None => "?".into(),
            };
            parts.push(format!("{}={}", f.name, v));
        }
        if fields.len() > MAX_ITEMS {
            parts.push("…".into());
        }
        return format!("{{{}}}", parts.join(", "));
    }
    match &resolved {
        Type::Bool => (if bytes.first().is_some_and(|&b| b != 0) { "true" } else { "false" }).into(),
        Type::Char => {
            let c = bytes.first().copied().unwrap_or(0);
            if c.is_ascii_graphic() || c == b' ' {
                format!("'{}' ({})", c as char, c)
            } else {
                (c as i8).to_string()
            }
        }
        Type::WChar => unsigned(bytes, 2).to_string(),
        Type::Int { size, signed: s } => {
            let n = *size as usize;
            let u = unsigned(bytes, n);
            let v = if *s { signed(bytes, n).to_string() } else { u.to_string() };
            if depth == 0 && u >= 10 && !v.starts_with('-') {
                format!("{} (0x{:x})", v, u)
            } else {
                v
            }
        }
        Type::Float(4) => f32::from_bits(unsigned(bytes, 4) as u32).to_string(),
        Type::Float(8) => f64::from_bits(unsigned(bytes, 8)).to_string(),
        Type::Ptr(to) => pointer(db, to, unsigned(bytes, db.ptr_size as usize), depth, mem),
        Type::Array(item, count) => {
            let item_size = db.size_of(item).max(1) as usize;
            if matches!(db.resolve(item), Type::Char) {
                return quoted(&bytes[..bytes.len().min(*count as usize)], 1);
            }
            let mut parts: Vec<String> = bytes
                .chunks_exact(item_size)
                .take((*count as usize).min(MAX_ITEMS))
                .map(|b| format_bytes(db, item, b, depth + 1, mem))
                .collect();
            if *count as usize > parts.len() {
                parts.push("…".into());
            }
            format!("{{{}}}", parts.join(", "))
        }
        _ => {
            let n = (db.size_of(&resolved) as usize).clamp(1, 8);
            format!("0x{:x}", unsigned(bytes, n))
        }
    }
}

fn pointer(db: &TypeDb, to: &Type, p: u64, depth: u8, mem: &mut ReadMem) -> String {
    if p == 0 {
        return "NULL".into();
    }
    let at = format!("0x{:x}", p);
    if depth > 0 {
        return at;
    }
    let target = db.resolve(to);
    match target {
        Type::Char | Type::WChar => {
            let width = if target == Type::Char { 1 } else { 2 };
            match mem(p, TEXT_LEN * width) {
                Some(b) if !b.is_empty() => format!("{} {}", at, quoted(&b, width)),
                _ => at,
            }
        }
        _ if db.struct_of(&target).is_some() || matches!(target, Type::Ptr(_) | Type::Int { .. } | Type::Float(_)) => {
            let size = db.size_of(&target).clamp(1, MAX_BYTES) as usize;
            match mem(p, size) {
                Some(b) if !b.is_empty() => format!("{} -> {}", at, format_bytes(db, &target, &b, depth + 1, mem)),
                _ => at,
            }
        }
        _ => at,
    }
}

/// A zero-terminated string of 1 or 2 byte characters, quoted.
fn quoted(bytes: &[u8], width: usize) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(width)
        .map(|c| c.iter().rev().fold(0u16, |v, &b| v << 8 | b as u16))
        .take_while(|&c| c != 0)
        .collect();
    let complete = units.len() * width < bytes.len();
    let text = if width == 1 {
        units.iter().map(|&c| c as u8 as char).collect()
    } else {
        String::from_utf16_lossy(&units)
    };
    format!("\"{}\"{}", text.escape_default(), if complete { "" } else { "…" })
}

fn unsigned(bytes: &[u8], n: usize) -> u64 {
    bytes.iter().take(n.min(8)).rev().fold(0u64, |v, &b| v << 8 | b as u64)
}

fn signed(bytes: &[u8], n: usize) -> i64 {
    let n = n.clamp(1, 8);
    crate::util::sext(unsigned(bytes, n), n as u8) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_follow_their_types() {
        let mut db = TypeDb::new(8, 4);
        db.parse_decls("struct node { int value; char tag; struct node *next; }; enum color { RED, GREEN = 5 };").unwrap();
        let mut memory = vec![0u8; 0x200];
        let mut put = |at: usize, b: &[u8]| memory[at..at + b.len()].copy_from_slice(b);
        put(0x00, &(-3i32).to_le_bytes());
        put(0x08, &0x1100u64.to_le_bytes()); // char * -> text
        put(0x10, &0x1120u64.to_le_bytes()); // struct node * -> node
        put(0x18, &5u32.to_le_bytes());
        put(0x100, b"hi\0");
        put(0x120, &7i32.to_le_bytes());
        put(0x124, b"x");
        let mut read = |a: u64, n: usize| {
            let off = a.checked_sub(0x1000)? as usize;
            Some(memory.get(off..(off + n).min(memory.len())).unwrap_or(&[]).to_vec())
        };
        let mut at = |t: &str, a: u64| {
            let t = db.parse_type(t).unwrap();
            value_at(&db, &t, a, &mut read)
        };
        assert_eq!(at("int", 0x1000), "-3");
        assert_eq!(at("unsigned int", 0x1000), "4294967293 (0xfffffffd)");
        assert_eq!(at("char *", 0x1008), "0x1100 \"hi\"");
        assert_eq!(at("struct node *", 0x1010), "0x1120 -> {value=7, tag='x' (120), next=NULL}");
        assert_eq!(at("enum color", 0x1018), "GREEN (5)");
        assert_eq!(at("int[2]", 0x1000), "{-3, 0}");
        assert_eq!(at("int", 0x5000), "<unreadable>");
    }
}
