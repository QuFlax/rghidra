//! Little-endian byte reading helpers used by the loaders.

#[derive(Clone, Copy)]
pub struct Reader<'a> {
    pub data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data }
    }
    pub fn len(&self) -> usize {
        self.data.len()
    }
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
    pub fn u8(&self, off: usize) -> Option<u8> {
        self.data.get(off).copied()
    }
    pub fn u16(&self, off: usize) -> Option<u16> {
        let b = self.data.get(off..off.checked_add(2)?)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }
    pub fn u32(&self, off: usize) -> Option<u32> {
        let b = self.data.get(off..off.checked_add(4)?)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn u64(&self, off: usize) -> Option<u64> {
        let b = self.data.get(off..off.checked_add(8)?)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Some(u64::from_le_bytes(a))
    }
    /// Pointer-sized read (4 or 8 bytes).
    pub fn ptr(&self, off: usize, size: usize) -> Option<u64> {
        if size == 8 {
            self.u64(off)
        } else {
            self.u32(off).map(|v| v as u64)
        }
    }
    pub fn bytes(&self, off: usize, len: usize) -> Option<&'a [u8]> {
        self.data.get(off..off.checked_add(len)?)
    }
    /// NUL-terminated string starting at `off` (lossy UTF-8).
    pub fn cstr(&self, off: usize) -> Option<String> {
        let rest = self.data.get(off..)?;
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    }
}

pub fn align_up(v: u64, a: u64) -> u64 {
    if a == 0 {
        v
    } else {
        v.div_ceil(a) * a
    }
}

/// Mask with the low `size` bytes set.
pub fn mask(size: u8) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (size as u32 * 8)) - 1
    }
}

/// Sign-extend the low `size` bytes of `v`.
pub fn sext(v: u64, size: u8) -> i64 {
    if size >= 8 {
        v as i64
    } else {
        let bits = size as u32 * 8;
        ((v << (64 - bits)) as i64) >> (64 - bits)
    }
}

pub fn hex_dump_line(addr: u64, bytes: &[u8]) -> String {
    let mut s = format!("{:08x}  ", addr);
    for i in 0..16 {
        if i < bytes.len() {
            s.push_str(&format!("{:02x} ", bytes[i]));
        } else {
            s.push_str("   ");
        }
        if i == 7 {
            s.push(' ');
        }
    }
    s.push_str(" |");
    for &b in bytes {
        s.push(if (0x20..0x7f).contains(&b) { b as char } else { '.' });
    }
    s.push('|');
    s
}
