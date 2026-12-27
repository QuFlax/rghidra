//! The built-in debugger in the window: commands, events and the Debug panel.
//! Process access itself is in `crate::live`.

use super::*;
use crate::gdb;
use crate::live::{self, Cmd, Event, Snapshot};
use rghidra::decompiler::{Loc, Place};
use rghidra::values;
use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::sync::mpsc::TryRecvError;

#[derive(Default)]
pub(super) struct DebugState {
    live: Option<Live>,
    log: Vec<String>,
}

struct Live {
    h: live::Handle,
    /// run-time address - static address
    delta: u64,
    pid: u32,
    running: bool,
    snap: Option<Snapshot>,
    /// Registers of the stop before, to mark what changed.
    prev: Vec<(&'static str, u64)>,
    run_to: Option<Addr>,
    modules: Vec<Module>,
    /// Memory read since the last stop, by (address, length asked for).
    memory: HashMap<(u64, usize), Vec<u8>>,
    asked: HashSet<(u64, usize)>,
    /// Register arguments seen on function entry, by (function, stack pointer there).
    arguments: HashMap<(Addr, u64), Vec<u64>>,
    /// Variables of the function in the decompiler.
    values: Vec<Value>,
    /// The values shown at the stop before, to mark what changed.
    old_values: HashMap<(Addr, String), String>,
}

pub(super) struct Value {
    pub name: String,
    pub text: String,
    pub changed: bool,
}

/// A DLL of the debugged process; its exports are read when first needed.
struct Module {
    base: u64,
    path: PathBuf,
    exports: OnceCell<Option<(u64, BTreeMap<u64, String>)>>,
}

impl Module {
    /// `dll!export+offset` for a run-time address inside this module.
    fn symbol(&self, rt: u64) -> Option<String> {
        let (size, names) = self
            .exports
            .get_or_init(|| {
                let p = rghidra::loader::load_file(&self.path, &LoadOptions::default()).ok()?;
                let end = p.memory.blocks().iter().filter(|b| b.name != "EXTERNAL").map(|b| b.end()).max()?;
                let names = p.exports.iter().filter(|e| e.addr >= p.image_base).map(|e| (e.addr - p.image_base, e.name.clone())).collect();
                Some((end.saturating_sub(p.image_base), names))
            })
            .as_ref()?;
        let rva = rt.checked_sub(self.base)?;
        if rva >= *size {
            return None;
        }
        let dll = self.path.file_stem()?.to_string_lossy().to_lowercase();
        Some(match names.range(..=rva).next_back() {
            Some((&at, name)) if rva - at < 0x4000 && rva == at => format!("{}!{}", dll, name),
            Some((&at, name)) if rva - at < 0x4000 => format!("{}!{}+{:#x}", dll, name, rva - at),
            _ => format!("{}+{:#x}", dll, rva),
        })
    }
}

impl Live {
    fn who(&self) -> String {
        if self.pid == 0 {
            "remote".into()
        } else {
            format!("pid {}", self.pid)
        }
    }
}

impl DebugState {
    fn log(&mut self, line: String) {
        self.log.push(line);
        if self.log.len() > 500 {
            self.log.drain(..100);
        }
    }
}

impl App {
    pub(super) fn debugging(&self) -> bool {
        self.dbg.live.is_some()
    }

    pub(super) fn debug_paused(&self) -> bool {
        self.dbg.live.as_ref().is_some_and(|l| !l.running && l.snap.is_some())
    }

    /// Static address of the instruction about to run, while stopped.
    pub(super) fn current_pc(&self) -> Option<Addr> {
        let l = self.dbg.live.as_ref()?;
        if l.running {
            return None;
        }
        Some(l.snap.as_ref()?.pc.wrapping_sub(l.delta))
    }

    fn debug_launch(&mut self, stop_at_entry: bool) -> bool {
        if self.s.prog.format != rghidra::program::Format::Pe || !self.s.prog.arch.is_64() {
            self.set_status("the built-in debugger runs 64-bit PE programs only; use an external debugger (F9)", true);
            return false;
        }
        let breakpoints: Vec<Addr> = self.s.project.breakpoints.iter().copied().collect();
        // without breakpoints the program would run off unseen
        let entry = if stop_at_entry || breakpoints.is_empty() { self.s.prog.entry } else { None };
        let cfg = live::Config {
            path: self.s.path.clone(),
            args: self.settings.dbg_args.clone(),
            preferred_base: self.s.prog.image_base,
            entry,
            breakpoints,
        };
        self.debug_session(live::start(cfg), format!("starting {} under the debugger", self.s.prog.name));
        true
    }

    /// Attach to a gdbserver (or QEMU) that already runs this program.
    pub(super) fn debug_connect(&mut self) {
        if self.debugging() {
            return;
        }
        let target = self.settings.dbg_remote.clone();
        let cfg = gdb::Config {
            target: target.clone(),
            is_64: self.s.prog.arch.is_64(),
            entry: self.s.prog.entry,
            breakpoints: self.s.project.breakpoints.iter().copied().collect(),
        };
        self.debug_session(gdb::connect(cfg), format!("connecting to gdb server {}", target));
    }

    fn debug_session(&mut self, h: live::Handle, status: String) {
        self.dbg.log.clear();
        self.dbg.live = Some(Live {
            h,
            delta: 0,
            pid: 0,
            running: true,
            snap: None,
            prev: Vec::new(),
            run_to: None,
            modules: Vec::new(),
            memory: HashMap::new(),
            asked: HashSet::new(),
            arguments: HashMap::new(),
            values: Vec::new(),
            old_values: HashMap::new(),
        });
        self.dock.show(dock::Pane::Bottom(BottomTab::Debug));
        self.set_status(status, false);
    }

    fn debug_send(&mut self, c: Cmd) {
        if let Some(l) = &self.dbg.live {
            l.h.send(c);
        }
    }

    /// Commands that only make sense while the program is stopped.
    fn debug_resume(&mut self, c: Cmd) {
        if self.debug_paused() {
            self.debug_send(c);
            if let Some(l) = &mut self.dbg.live {
                // the worker confirms with `Running`; do not accept a second command before that
                l.running = true;
            }
        }
    }

    pub(super) fn debug_continue(&mut self) {
        if self.debugging() {
            self.debug_resume(Cmd::Continue);
        } else {
            self.debug_launch(false);
        }
    }

    pub(super) fn debug_step(&mut self, over: bool) {
        if self.debugging() {
            self.debug_resume(if over { Cmd::StepOver } else { Cmd::StepInto });
        } else {
            self.debug_launch(true);
        }
    }

    pub(super) fn debug_run_to(&mut self, a: Addr) {
        if !self.s.an.insns.contains_key(&a) {
            self.set_status(format!("{} is not an instruction", self.s.prog.format_addr(a)), true);
            return;
        }
        if self.debugging() {
            self.debug_resume(Cmd::RunTo(a));
        } else if self.debug_launch(true) {
            // the first stop (entry point) sends the command
            if let Some(l) = &mut self.dbg.live {
                l.run_to = Some(a);
            }
        }
    }

    pub(super) fn debug_pause(&mut self) {
        self.debug_send(Cmd::Pause);
    }

    pub(super) fn debug_stop(&mut self) {
        self.debug_send(Cmd::Stop);
    }

    pub(super) fn toggle_breakpoint(&mut self, a: Addr) {
        if self.s.project.breakpoints.remove(&a) {
            self.debug_send(Cmd::ClearBp(a));
            self.set_status(format!("breakpoint removed at {}", self.s.prog.format_addr(a)), false);
        } else {
            // an int3 written over data or into the middle of an instruction would corrupt the program
            if !self.s.an.insns.contains_key(&a) {
                self.set_status(format!("{} is not an instruction", self.s.prog.format_addr(a)), true);
                return;
            }
            self.s.project.breakpoints.insert(a);
            self.debug_send(Cmd::SetBp(a));
            self.set_status(format!("breakpoint at {}", self.s.prog.format_addr(a)), false);
        }
        if self.s.use_project {
            if let Err(e) = self.s.project.save() {
                self.set_status(format!("cannot save the project: {}", e), true);
            }
        }
    }

    /// Take the debugger's events; called once per frame.
    pub(super) fn debug_poll(&mut self, ctx: &egui::Context) {
        let mut events = Vec::new();
        let mut gone = false;
        if let Some(l) = &self.dbg.live {
            loop {
                match l.h.rx.try_recv() {
                    Ok(e) => events.push(e),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        gone = true;
                        break;
                    }
                }
            }
        }
        for e in events {
            match e {
                Event::Started { pid, delta } => {
                    if let Some(l) = &mut self.dbg.live {
                        (l.pid, l.delta) = (pid, delta);
                    }
                    let base = self.s.prog.format_addr(self.s.prog.image_base.wrapping_add(delta));
                    let who = if pid == 0 { "remote target".to_string() } else { format!("process {} started", pid) };
                    self.dbg.log(format!("{}, image at {}", who, base));
                }
                Event::Running => {
                    if let Some(l) = &mut self.dbg.live {
                        l.running = true;
                    }
                }
                Event::Stopped(snap) => self.debug_stopped(snap),
                Event::Memory(a, n, data) => {
                    if let Some(l) = &mut self.dbg.live {
                        l.memory.insert((a, n), data);
                    }
                }
                Event::Module { base, path } => {
                    if let Some(l) = &mut self.dbg.live {
                        l.modules.retain(|m| m.base != base);
                        l.modules.push(Module { base, path, exports: OnceCell::new() });
                        l.modules.sort_by_key(|m| m.base);
                    }
                }
                Event::Output(t) => self.dbg.log(t),
                Event::Exited(code) => {
                    let m = format!("process exited with code {} ({:#x})", code, code);
                    self.dbg.log(m.clone());
                    self.set_status(m, false);
                    self.dbg.live = None;
                }
                Event::Failed(m) => {
                    self.dbg.log(m.clone());
                    self.set_status(m, true);
                    self.dbg.live = None;
                }
            }
        }
        if gone && self.dbg.live.is_some() {
            self.dbg.live = None;
            self.set_status("the debugger stopped unexpectedly", true);
        }
        self.debug_values();
        if self.debugging() {
            ctx.request_repaint_after(std::time::Duration::from_millis(40));
        }
    }

    fn debug_stopped(&mut self, snap: Snapshot) {
        let Some(l) = &mut self.dbg.live else { return };
        let at = snap.pc.wrapping_sub(l.delta);
        l.running = false;
        // what was on screen becomes the base for "changed"
        if let Some(Ok(d)) = &self.decomp {
            for v in l.values.drain(..).filter(|v| v.text != "…") {
                l.old_values.insert((d.entry, v.name), v.text);
            }
        }
        l.memory.clear();
        l.asked.clear();
        l.prev = l.snap.take().map(|s| s.regs).unwrap_or_default();
        let reason = snap.reason.clone();
        let pc = snap.pc;
        l.snap = Some(snap);
        if let Some(a) = l.run_to.take() {
            self.debug_resume(Cmd::RunTo(a));
            return;
        }
        self.debug_note_arguments();
        let inside = self.s.prog.memory.is_mapped(at);
        if inside {
            self.go(at, false);
        }
        let place = if inside {
            self.describe(pc)
        } else {
            let name = self.symbol_of(pc);
            if name.is_empty() { format!("{:x}, outside the program", pc) } else { format!("{} ({:x})", name, pc) }
        };
        let msg = format!("{}: {}", reason, place);
        if reason != "step" {
            self.dbg.log(msg.clone());
        }
        let bad = reason.starts_with("unhandled");
        self.set_status(msg, bad);
    }

    /// `name+offset` of a run-time address inside the program, else "".
    fn symbol_of(&self, rt: u64) -> String {
        let Some(l) = &self.dbg.live else { return String::new() };
        let a = rt.wrapping_sub(l.delta);
        if !self.s.prog.memory.is_mapped(a) {
            let module = l.modules.iter().rev().find(|m| m.base <= rt);
            return module.and_then(|m| m.symbol(rt)).unwrap_or_default();
        }
        if let Some(n) = self.s.an.name_for(&self.s.prog, a) {
            return n;
        }
        match self.function_at(a) {
            Some(entry) => format!("{}+{:#x}", self.s.an.functions[&entry].name, a - entry),
            None => String::new(),
        }
    }

    /// The function whose body holds the instruction at `a`.
    fn function_at(&self, a: Addr) -> Option<Addr> {
        let (&entry, f) = self.s.an.functions.range(..=a).next_back()?;
        f.blocks.values().any(|b| b.insns.contains(&a)).then_some(entry)
    }

    /// Remember register arguments when stopped on a function's first instruction:
    /// they are overwritten soon after.
    fn debug_note_arguments(&mut self) {
        let Some(pc) = self.current_pc() else { return };
        if !self.s.an.functions.contains_key(&pc) {
            return;
        }
        let regs: &[&str] = match self.s.prog.cc {
            rghidra::program::CallConv::Win64 => &["RCX", "RDX", "R8", "R9"],
            rghidra::program::CallConv::SysV64 => &["RDI", "RSI", "RDX", "RCX", "R8", "R9"],
            rghidra::program::CallConv::Stack32 => &["ECX", "EDX"],
        };
        let Some(l) = &mut self.dbg.live else { return };
        let Some(s) = &l.snap else { return };
        let sp = s.reg(if s.ptr == 8 { "RSP" } else { "ESP" });
        let values = regs.iter().map(|r| s.reg(r)).collect();
        l.arguments.insert((pc, sp), values);
    }

    /// Stack pointer at entry of the innermost activation of `func`.
    fn entry_sp(&self, func: Addr) -> Option<u64> {
        let l = self.dbg.live.as_ref()?;
        let s = l.snap.as_ref()?;
        for (i, f) in s.frames.iter().enumerate() {
            // a return address points after the call, possibly past the function's end
            let at = f.pc.wrapping_sub(l.delta).wrapping_sub(u64::from(i > 0));
            if self.function_at(at) == Some(func) || (i > 0 && self.function_at(at.wrapping_sub(4)) == Some(func)) {
                return f.entry_sp;
            }
        }
        if !s.frames.is_empty() {
            return None;
        }
        // no unwinder (gdb remote): the innermost function, by its frame pointer
        let pc = s.pc.wrapping_sub(l.delta);
        if self.function_at(pc) != Some(func) {
            return None;
        }
        let (sp, bp) = if s.ptr == 8 { ("RSP", "RBP") } else { ("ESP", "EBP") };
        if pc == func {
            return Some(s.reg(sp));
        }
        let push = self.s.an.insns.get(&func)?;
        let mov = self.s.an.insns.get(&(func + push.len as u64))?;
        let framed = push.mn == "PUSH" && mov.mn == "MOV" && pc >= func + (push.len + mov.len) as u64;
        framed.then(|| s.reg(bp) + s.ptr as u64)
    }

    /// Read the variables of the function shown in the decompiler. Memory that
    /// has not arrived yet is asked for and shows up a frame or two later.
    fn debug_values(&mut self) {
        if !self.debug_paused() {
            return;
        }
        let Some(Ok(d)) = &self.decomp else { return };
        let (func, places): (Addr, &[Place]) = (d.entry, &d.places);
        let entry_sp = self.entry_sp(func);
        let Some(l) = &self.dbg.live else { return };
        let db = &self.s.prog.types;
        let mut wanted = Vec::new();
        let mut read = |a: u64, n: usize| {
            let got = l.memory.get(&(a, n));
            if got.is_none() {
                wanted.push((a, n));
            }
            got.cloned()
        };
        let mut out = Vec::new();
        let at_entry = l.snap.as_ref().is_some_and(|s| s.pc.wrapping_sub(l.delta) == func);
        for p in places {
            let saved = p.reg.and_then(|i| entry_sp.and_then(|sp| l.arguments.get(&(func, sp))).and_then(|r| r.get(i)));
            let from_register = |v: &u64, read: &mut values::ReadMem| values::format_bytes(db, &p.ty, &v.to_le_bytes(), 0, read);
            let text = match (p.loc, saved) {
                // on the first instruction nothing has been stored yet
                (_, Some(v)) if at_entry => from_register(v, &mut read),
                (Loc::Stack(off), _) => match entry_sp {
                    Some(sp) => values::value_at(db, &p.ty, sp.wrapping_add(off as u64), &mut read),
                    None => continue,
                },
                (Loc::Global(a), _) => values::value_at(db, &p.ty, a.wrapping_add(l.delta), &mut read),
                (Loc::ParamReg(_), Some(v)) => format!("{}  (on entry)", from_register(v, &mut read)),
                (Loc::ParamReg(_), None) => "? (stop on the function's first instruction to see it)".into(),
            };
            let changed = l.old_values.get(&(func, p.name.clone())).is_some_and(|old| *old != text && text != "…");
            out.push(Value { name: p.name.clone(), text, changed });
        }
        let Some(l) = &mut self.dbg.live else { return };
        for (a, n) in wanted {
            if l.asked.insert((a, n)) {
                l.h.send(Cmd::Read(a, n));
            }
        }
        l.values = out;
    }

    /// Variable name -> value, for the decompiler view.
    pub(super) fn shown_values(&self) -> HashMap<String, String> {
        match &self.dbg.live {
            Some(l) if !l.running => l.values.iter().map(|v| (v.name.clone(), v.text.clone())).collect(),
            _ => HashMap::new(),
        }
    }

    fn describe(&self, rt: u64) -> String {
        let a = self.dbg.live.as_ref().map(|l| rt.wrapping_sub(l.delta)).unwrap_or(rt);
        let name = self.symbol_of(rt);
        if name.is_empty() {
            self.s.prog.format_addr(a)
        } else {
            format!("{} ({})", name, self.s.prog.format_addr(a))
        }
    }

    pub(super) fn debug_panel(&mut self, ui: &mut egui::Ui) {
        let paused = self.debug_paused();
        let debugging = self.debugging();
        let mut nav = None;
        let mut remove = None;
        ui.horizontal(|ui| {
            let run = if debugging { "Continue (F5)" } else { "Run (F5)" };
            if ui.add_enabled(!debugging || paused, egui::Button::new(run)).clicked() {
                self.debug_continue();
            }
            if ui.add_enabled(!debugging || paused, egui::Button::new("Step into (F7)")).clicked() {
                self.debug_step(false);
            }
            if ui.add_enabled(!debugging || paused, egui::Button::new("Step over (F8)")).clicked() {
                self.debug_step(true);
            }
            if ui.add_enabled(debugging && !paused, egui::Button::new("Pause (F6)")).clicked() {
                self.debug_pause();
            }
            if ui.add_enabled(debugging, egui::Button::new("Stop (Shift+F5)")).clicked() {
                self.debug_stop();
            }
            if !debugging && ui.button("Connect to gdbserver").on_hover_text(&self.settings.dbg_remote).clicked() {
                self.debug_connect();
            }
            let state = match &self.dbg.live {
                Some(l) if l.running => format!("running, {}", l.who()),
                Some(l) => format!("stopped ({}), {}", l.snap.as_ref().map(|s| s.reason.as_str()).unwrap_or(""), l.who()),
                None => "not running - Run executes the program on this computer".into(),
            };
            ui.label(RichText::new(state).color(C_DIM()).small());
        });
        ui.separator();
        ui.columns(4, |col| {
            let ui = &mut col[0];
            ui.label(RichText::new("Variables").strong());
            egui::ScrollArea::vertical().id_salt("dbg_vars").auto_shrink([false, false]).show(ui, |ui| {
                let Some(l) = self.dbg.live.as_ref().filter(|l| !l.running) else { return };
                if l.values.is_empty() {
                    ui.label(RichText::new("None known for the function in the decompiler.").color(C_DIM()).small());
                }
                for v in &l.values {
                    ui.horizontal_top(|ui| {
                        ui.label(mono(format!("{} =", v.name), C_VAR()));
                        let value = mono(&v.text, if v.changed { C_ERR() } else { C_TEXT() });
                        ui.add(egui::Label::new(value).wrap());
                    });
                }
            });
            let ui = &mut col[1];
            ui.label(RichText::new("Call stack").strong());
            let top = ui.available_height() / 2.0;
            egui::ScrollArea::both().id_salt("dbg_calls").max_height(top).auto_shrink([false, true]).show(ui, |ui| {
                let Some(l) = self.dbg.live.as_ref().filter(|l| !l.running) else { return };
                let Some(s) = &l.snap else { return };
                if s.frames.is_empty() {
                    ui.label(RichText::new("Not available over gdb remote.").color(C_DIM()).small());
                }
                for (i, f) in s.frames.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(mono(format!("#{:<2}", i), C_DIM()));
                        let mut name = self.symbol_of(f.pc);
                        if name.is_empty() {
                            name = format!("{:x}", f.pc);
                        }
                        if let Some(a) = symbol_link(ui, &self.s.prog, &name, f.pc.wrapping_sub(l.delta)) {
                            nav = Some(a);
                        }
                    });
                }
            });
            ui.separator();
            ui.label(RichText::new(format!("Breakpoints ({})", self.s.project.breakpoints.len())).strong());
            let half = ui.available_height() / 2.0;
            egui::ScrollArea::vertical().id_salt("dbg_bps").max_height(half).auto_shrink([false, true]).show(ui, |ui| {
                if self.s.project.breakpoints.is_empty() {
                    ui.label(RichText::new("F2 on an instruction sets one.").color(C_DIM()).small());
                }
                for &a in &self.s.project.breakpoints {
                    ui.horizontal(|ui| {
                        if ui.small_button("x").on_hover_text("Remove").clicked() {
                            remove = Some(a);
                        }
                        if link(ui, &self.s.prog.format_addr(a)).clicked() {
                            nav = Some(a);
                        }
                        let func = self.s.an.functions.range(..=a).next_back().map(|(e, f)| format!("  {}+{:#x}", f.name, a - e));
                        ui.label(mono(func.unwrap_or_default(), C_DIM()));
                    });
                }
            });
            ui.separator();
            ui.label(RichText::new("Log").strong());
            egui::ScrollArea::vertical().id_salt("dbg_log").stick_to_bottom(true).auto_shrink([false, false]).show(ui, |ui| {
                for line in &self.dbg.log {
                    // a column justifies wrapped text; a row of its own does not
                    ui.horizontal_wrapped(|ui| ui.label(mono(line, C_DIM())));
                }
            });
            let ui = &mut col[2];
            ui.label(RichText::new("Registers").strong());
            egui::ScrollArea::both().id_salt("dbg_regs").auto_shrink([false, false]).show(ui, |ui| {
                let Some(l) = &self.dbg.live else { return };
                let Some(s) = &l.snap else { return };
                egui::Grid::new("regs").num_columns(3).show(ui, |ui| {
                    for &(name, v) in &s.regs {
                        let changed = l.prev.iter().any(|p| p.0 == name && p.1 != v);
                        ui.label(mono(name, C_DIM()));
                        ui.label(mono(format!("{:0w$x}", v, w = s.ptr.max(4) * 2), if changed { C_ERR() } else { C_TEXT() }));
                        let sym = self.symbol_of(v);
                        if let Some(a) = symbol_link(ui, &self.s.prog, &sym, v.wrapping_sub(l.delta)) {
                            nav = Some(a);
                        }
                        ui.end_row();
                    }
                });
            });
            let ui = &mut col[3];
            ui.label(RichText::new("Stack").strong());
            egui::ScrollArea::both().id_salt("dbg_stack").auto_shrink([false, false]).show(ui, |ui| {
                let Some(l) = &self.dbg.live else { return };
                let Some(s) = &l.snap else { return };
                let size = s.ptr.max(4);
                let sp = if size == 8 { "rsp" } else { "esp" };
                for (i, w) in s.stack.chunks_exact(size).enumerate() {
                    let v = w.iter().rev().fold(0u64, |v, &b| v << 8 | b as u64);
                    ui.horizontal(|ui| {
                        ui.label(mono(format!("{}+{:<4x} {:0w$x} ", sp, i * size, v, w = size * 2), C_TEXT()));
                        let sym = self.symbol_of(v);
                        if let Some(a) = symbol_link(ui, &self.s.prog, &sym, v.wrapping_sub(l.delta)) {
                            nav = Some(a);
                        }
                    });
                }
            });
        });
        if let Some(a) = nav {
            self.go(a, true);
        }
        if let Some(a) = remove {
            self.toggle_breakpoint(a);
        }
    }
}

/// A symbol, clickable when it is in the program being analyzed. Returns the
/// address clicked.
fn symbol_link(ui: &mut egui::Ui, prog: &rghidra::Program, name: &str, a: Addr) -> Option<Addr> {
    if name.is_empty() {
        return None;
    }
    if !prog.memory.is_mapped(a) {
        ui.label(mono(name, C_DIM()));
        return None;
    }
    link(ui, name).clicked().then_some(a)
}
