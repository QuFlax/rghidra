//! Program memory model: a set of non-overlapping blocks, like Ghidra's memory map.

pub type Addr = u64;

#[derive(Clone, Debug)]
pub struct MemoryBlock {
    pub name: String,
    pub start: Addr,
    pub size: u64,
    /// Initialized bytes. May be shorter than `size`; the rest reads as zero (e.g. .bss).
    pub data: Vec<u8>,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    /// False for blocks with no file-backed contents (.bss, EXTERNAL).
    pub initialized: bool,
}

impl MemoryBlock {
    pub fn end(&self) -> Addr {
        self.start + self.size
    }
    pub fn contains(&self, a: Addr) -> bool {
        a >= self.start && a < self.end()
    }
    pub fn perms(&self) -> String {
        format!(
            "{}{}{}",
            if self.read { 'r' } else { '-' },
            if self.write { 'w' } else { '-' },
            if self.exec { 'x' } else { '-' }
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct Memory {
    blocks: Vec<MemoryBlock>,
}

impl Memory {
    pub fn new() -> Self {
        Memory { blocks: Vec::new() }
    }

    pub fn blocks(&self) -> &[MemoryBlock] {
        &self.blocks
    }

    /// Insert a block, keeping the list sorted. Zero-sized blocks are ignored.
    pub fn add_block(&mut self, b: MemoryBlock) {
        if b.size == 0 {
            return;
        }
        let pos = self.blocks.partition_point(|x| x.start < b.start);
        self.blocks.insert(pos, b);
    }

    pub fn block_at(&self, a: Addr) -> Option<&MemoryBlock> {
        let idx = self.blocks.partition_point(|b| b.start <= a);
        // Blocks may overlap in odd files; search backwards a little.
        for b in self.blocks[..idx].iter().rev().take(4) {
            if b.contains(a) {
                return Some(b);
            }
        }
        None
    }

    /// Overwrite initialized bytes; false (and nothing written) otherwise.
    pub fn write(&mut self, a: Addr, bytes: &[u8]) -> bool {
        let Some(b) = self.block_at_mut(a) else { return false };
        let off = (a - b.start) as usize;
        match b.data.get_mut(off..off + bytes.len()) {
            Some(dst) => {
                dst.copy_from_slice(bytes);
                true
            }
            None => false,
        }
    }

    fn block_at_mut(&mut self, a: Addr) -> Option<&mut MemoryBlock> {
        let idx = self.blocks.partition_point(|b| b.start <= a);
        self.blocks[..idx].iter_mut().rev().take(4).find(|b| b.contains(a))
    }

    pub fn is_mapped(&self, a: Addr) -> bool {
        self.block_at(a).is_some()
    }

    pub fn is_exec(&self, a: Addr) -> bool {
        self.block_at(a).map(|b| b.exec).unwrap_or(false)
    }

    pub fn is_writable(&self, a: Addr) -> bool {
        self.block_at(a).map(|b| b.write).unwrap_or(false)
    }

    pub fn min_addr(&self) -> Option<Addr> {
        self.blocks.first().map(|b| b.start)
    }

    pub fn max_addr(&self) -> Option<Addr> {
        self.blocks.iter().map(|b| b.end()).max()
    }

    /// Initialized bytes from `a` to the end of its block (empty if unmapped/uninitialized).
    pub fn bytes_from(&self, a: Addr) -> &[u8] {
        match self.block_at(a) {
            Some(b) => {
                let off = (a - b.start) as usize;
                if off < b.data.len() {
                    &b.data[off..]
                } else {
                    &[]
                }
            }
            None => &[],
        }
    }

    pub fn read_u8(&self, a: Addr) -> Option<u8> {
        let b = self.block_at(a)?;
        let off = (a - b.start) as usize;
        Some(b.data.get(off).copied().unwrap_or(0))
    }

    /// Read `len` bytes; fails if any byte is unmapped.
    pub fn read_bytes(&self, a: Addr, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        for i in 0..len as u64 {
            out.push(self.read_u8(a.checked_add(i)?)?);
        }
        Some(out)
    }

    pub fn read_uint(&self, a: Addr, size: usize) -> Option<u64> {
        let b = self.read_bytes(a, size)?;
        let mut v = 0u64;
        for (i, x) in b.iter().enumerate() {
            v |= (*x as u64) << (8 * i);
        }
        Some(v)
    }

    pub fn read_u16(&self, a: Addr) -> Option<u16> {
        self.read_uint(a, 2).map(|v| v as u16)
    }
    pub fn read_u32(&self, a: Addr) -> Option<u32> {
        self.read_uint(a, 4).map(|v| v as u32)
    }
    pub fn read_u64(&self, a: Addr) -> Option<u64> {
        self.read_uint(a, 8)
    }

    /// Write bytes (used by loaders to apply relocations). Grows initialized data if needed.
    pub fn write_bytes(&mut self, a: Addr, bytes: &[u8]) -> bool {
        for (i, &x) in bytes.iter().enumerate() {
            let addr = a + i as u64;
            let Some(b) = self.block_at_mut(addr) else { return false };
            let off = (addr - b.start) as usize;
            if off >= b.data.len() {
                b.data.resize(off + 1, 0);
            }
            b.data[off] = x;
        }
        true
    }

    pub fn write_uint(&mut self, a: Addr, v: u64, size: usize) -> bool {
        let bytes = v.to_le_bytes();
        self.write_bytes(a, &bytes[..size])
    }

    /// Read a NUL-terminated ASCII/UTF-8 string, up to `max` bytes.
    pub fn read_cstring(&self, a: Addr, max: usize) -> Option<String> {
        let data = self.bytes_from(a);
        if data.is_empty() {
            return None;
        }
        let lim = data.len().min(max);
        let end = data[..lim].iter().position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&data[..end]).into_owned())
    }

    /// Find all occurrences of a byte pattern (`None` = wildcard).
    pub fn search(&self, pat: &[Option<u8>]) -> Vec<Addr> {
        let mut hits = Vec::new();
        if pat.is_empty() {
            return hits;
        }
        for b in &self.blocks {
            if b.data.len() < pat.len() {
                continue;
            }
            'outer: for i in 0..=b.data.len() - pat.len() {
                for (j, p) in pat.iter().enumerate() {
                    if let Some(v) = p {
                        if b.data[i + j] != *v {
                            continue 'outer;
                        }
                    }
                }
                hits.push(b.start + i as u64);
            }
        }
        hits
    }
}
