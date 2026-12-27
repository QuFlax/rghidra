//! Jump-table (switch) recovery for indirect jumps.

use crate::arch::x86::{Insn, Operand, Reg};
use crate::memory::Addr;
use crate::program::Program;

#[derive(Clone, Debug)]
pub struct SwitchTable {
    /// The indirect JMP instruction.
    pub jump: Addr,
    pub table: Addr,
    /// Target for case value i.
    pub targets: Vec<Addr>,
    /// Instruction that loads from the table, and the index register it uses.
    pub load_addr: Addr,
    pub index: Reg,
}

fn same_reg(a: Reg, b: Reg) -> bool {
    a.class == b.class && a.num == b.num
}

/// Find the most recent instruction in `prev` (oldest first) that writes register `r`.
fn last_def<'a>(prev: &[&'a Insn], r: Reg) -> Option<(usize, &'a Insn)> {
    for (i, ins) in prev.iter().enumerate().rev() {
        if let Some(Operand::Reg(d)) = ins.ops.first() {
            if same_reg(*d, r) && !matches!(ins.mn, "CMP" | "TEST" | "PUSH") {
                return Some((i, ins));
            }
        }
    }
    None
}

/// Look for `CMP idx, N ; JA/JAE` before the jump to bound the table.
fn find_bound(prev: &[&Insn]) -> Option<usize> {
    for i in (0..prev.len()).rev() {
        let ins = prev[i];
        if ins.mn == "JA" || ins.mn == "JNC" || ins.mn == "JBE" || ins.mn == "JC" {
            // search the compare that feeds it
            for j in (0..i).rev().take(3) {
                let c = prev[j];
                if c.mn == "CMP" {
                    if let Some(n) = c.ops.get(1).and_then(|o| o.imm()) {
                        let n = n as u64 & 0xffff_ffff;
                        return Some(match ins.mn {
                            "JA" | "JBE" => n as usize + 1,
                            _ => n as usize,
                        });
                    }
                }
            }
        }
    }
    None
}

pub fn recover(prog: &Program, jmp: &Insn, prev: &[&Insn]) -> Option<SwitchTable> {
    let psz = prog.ptr_size() as u64;
    let bound = find_bound(prev).filter(|&n| n > 0 && n <= 4096);
    let in_code = |a: Addr| prog.memory.is_exec(a);
    let near = |a: Addr| a.abs_diff(jmp.addr) < 0x100_0000;

    let finish = |table: Addr, load_addr: Addr, index: Reg, read: &dyn Fn(u64) -> Option<Addr>| {
        let max = bound.unwrap_or(256);
        let mut targets = Vec::new();
        for i in 0..max as u64 {
            match read(i) {
                Some(t) if in_code(t) && near(t) => targets.push(t),
                _ => break,
            }
            // Without a bound, stop when the table runs into something referenced as code.
            if bound.is_none() && i > 0 && prog.memory.is_exec(table) && targets.len() > 64 {
                break;
            }
        }
        if targets.is_empty() || (bound.is_some() && targets.len() < bound.unwrap()) {
            if targets.len() < 2 {
                return None;
            }
        }
        Some(SwitchTable { jump: jmp.addr, table, targets, load_addr, index })
    };

    match jmp.ops.first()? {
        // jmp [table + idx*psz]
        Operand::Mem(m) if m.index.is_some() && m.scale as u64 == psz && m.base.is_none() => {
            let table = (m.disp as u64) & if psz == 8 { u64::MAX } else { 0xffff_ffff };
            let idx = m.index?;
            finish(table, jmp.addr, idx, &|i| prog.read_ptr(table + i * psz))
        }
        Operand::Reg(r) => {
            let (k, def) = last_def(prev, *r)?;
            match def.mn {
                // mov r, [table + idx*psz]
                "MOV" => {
                    let m = def.ops.get(1)?.mem()?;
                    let idx = m.index?;
                    if m.base.is_none() && m.scale as u64 == psz {
                        let table = m.disp as u64;
                        return finish(table, def.addr, idx, &|i| prog.read_ptr(table + i * psz));
                    }
                    None
                }
                // add r, base  (PIC relative tables)
                "ADD" => {
                    let base_reg = def.ops.get(1)?.reg()?;
                    let before = &prev[..k];
                    let (_, load) = last_def(before, *r)?;
                    let m = load.ops.get(1)?.mem()?;
                    let idx = m.index?;
                    if m.scale != 4 {
                        return None;
                    }
                    let signed = load.mn == "MOVSXD" || (load.mn == "MOV" && false);
                    // value of the base register: LEA base, [abs]
                    let (_, lea) = last_def(before, base_reg)?;
                    let base_val = match lea.mn {
                        "LEA" => lea.mem_abs(lea.ops.get(1)?.mem()?)?,
                        "MOV" => lea.ops.get(1)?.imm()? as u64,
                        _ => return None,
                    };
                    let table_base = match m.base {
                        Some(b) if same_reg(b, base_reg) => base_val.wrapping_add(m.disp as u64),
                        None => m.disp as u64,
                        Some(b) => {
                            let (_, l2) = last_def(before, b)?;
                            if l2.mn != "LEA" {
                                return None;
                            }
                            l2.mem_abs(l2.ops.get(1)?.mem()?)?.wrapping_add(m.disp as u64)
                        }
                    };
                    finish(table_base, load.addr, idx, &|i| {
                        let e = prog.memory.read_u32(table_base + i * 4)?;
                        let off = if signed || load.mn == "MOVSXD" { e as i32 as i64 as u64 } else { e as u64 };
                        Some(base_val.wrapping_add(off))
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}
