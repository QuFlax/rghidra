//! Patching, saving the patched file and running scripts from the window.

use super::*;

/// Scripts run on the UI thread, so a loop that never ends must be stopped.
const SCRIPT_LIMIT: u64 = 50_000_000;

#[derive(Default)]
pub(super) struct ScriptState {
    pub path: Option<PathBuf>,
    pub output: String,
    pub error: Option<String>,
}

impl App {
    /// The one-line text of the instruction at `a`, as the assembler reads it.
    pub(super) fn asm_text(&self, a: Addr) -> String {
        let text = self.s.fmt_insn(a).unwrap_or_default();
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn insn_bytes(&self, a: Addr) -> Vec<u8> {
        let p = &self.s.prog;
        let len = rghidra::arch::x86::decode(p.memory.bytes_from(a), a, p.arch.is_64()).map_or(1, |i| i.len as usize);
        p.memory.read_bytes(a, len).unwrap_or_default()
    }

    pub(super) fn open_assemble(&mut self, a: Option<Addr>) {
        match a.or(self.sel) {
            Some(a) => self.dialog = Some(Dialog { kind: DialogKind::Assemble(a), text: self.asm_text(a), first: true, err: String::new() }),
            None => self.set_status("select an instruction first", true),
        }
    }

    pub(super) fn open_patch_bytes(&mut self, a: Option<Addr>) {
        match a.or(self.sel) {
            Some(a) => {
                let text = self.insn_bytes(a).iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
                self.dialog = Some(Dialog { kind: DialogKind::PatchBytes(a), text, first: true, err: String::new() });
            }
            None => self.set_status("select an address first", true),
        }
    }

    pub(super) fn open_hook(&mut self, a: Option<Addr>) {
        match a.or(self.sel) {
            Some(a) => self.dialog = Some(Dialog { kind: DialogKind::Hook(a), text: String::new(), first: true, err: String::new() }),
            None => self.set_status("select an instruction first", true),
        }
    }

    pub(super) fn apply_hook(&mut self, a: Addr, code: &str) {
        match self.s.hook(a, code) {
            Ok(h) => {
                self.refresh_after_edit();
                self.go(h.cave, true);
                let notes: String = h.notes.iter().map(|n| format!("; {}", n)).collect();
                self.set_status(format!("{} jumps here and back; Revert patch on the jump removes both{}", self.s.prog.format_addr(a), notes), false);
            }
            Err(e) => self.set_status(e, true),
        }
    }

    pub(super) fn open_import(&mut self, kind: DialogKind) {
        self.dialog = Some(Dialog { kind, text: String::new(), first: true, err: String::new() });
    }

    pub(super) fn apply_redirect(&mut self, name: &str, code: &str) {
        match self.s.redirect(name, code) {
            Ok(h) => {
                self.refresh_after_edit();
                self.go(h.cave, true);
                let notes: String = h.notes.iter().map(|n| format!("; {}", n)).collect();
                self.set_status(format!("{} place(s) now call this code instead of {}{}", h.replaced, name, notes), false);
            }
            Err(e) => self.set_status(e, true),
        }
    }

    pub(super) fn apply_reimport(&mut self, name: &str, text: &str) {
        let mut words = text.split_whitespace();
        let dll = words.next().unwrap_or("");
        match self.s.reimport(name, dll, words.next()) {
            Ok(_) => {
                self.refresh_after_edit();
                self.set_status(format!("{} now comes from {} - save the patched binary and put the DLL next to it", name, dll), false);
            }
            Err(e) => self.set_status(e, true),
        }
    }

    pub(super) fn restore_import(&mut self, name: &str) {
        match self.s.restore_import(name) {
            Ok(()) => {
                self.refresh_after_edit();
                self.set_status(format!("{} is imported as before", name), false);
            }
            Err(e) => self.set_status(e, true),
        }
    }

    pub(super) fn parse_bytes(text: &str) -> Result<Vec<u8>, String> {
        rghidra::arch::x86::asm::assemble(&format!("DB {}", text), 0, true, &|_| None)
    }

    pub(super) fn patched(&mut self, a: Addr, done: Result<usize, String>) {
        match done {
            Ok(n) => {
                self.refresh_after_edit();
                self.select(a);
                self.set_status(format!("patched {} byte(s) at {} - File > Save Patched Binary writes them to a new file", n, self.s.prog.format_addr(a)), false);
            }
            Err(e) => self.set_status(e, true),
        }
    }

    pub(super) fn nop_out(&mut self, a: Addr) {
        let n = self.insn_bytes(a).len();
        let done = self.s.patch_bytes(a, &vec![0x90; n]).map(|_| n);
        self.patched(a, done);
    }

    pub(super) fn revert_patch(&mut self, a: Addr) {
        match self.s.unpatch(a) {
            Ok(()) => {
                self.refresh_after_edit();
                self.set_status("patch reverted", false);
            }
            Err(e) => self.set_status(e, true),
        }
    }

    pub(super) fn save_patched(&mut self) {
        let stem = self.s.path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "program".into());
        let ext = self.s.path.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
        let mut d = rfd::FileDialog::new().set_title("Save patched binary as a new file").set_file_name(format!("{}_patched{}", stem, ext));
        if let Some(dir) = self.s.path.parent() {
            d = d.set_directory(dir);
        }
        let Some(out) = d.save_file() else { return };
        match self.s.export_patched(&out) {
            Ok(()) => self.set_status(format!("wrote {}", out.display()), false),
            Err(e) => self.set_status(e, true),
        }
    }

    pub(super) fn choose_script(&mut self) {
        let d = rfd::FileDialog::new().set_title("Run script").add_filter("Rhai scripts", &["rhai"]).add_filter("All files", &["*"]);
        if let Some(path) = d.pick_file() {
            self.run_script_file(path);
        }
    }

    pub(super) fn run_script_file(&mut self, path: PathBuf) {
        self.dock.show(dock::Pane::Bottom(BottomTab::Script));
        self.script.output.clear();
        self.script.path = Some(path.clone());
        let source = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                self.script.error = Some(format!("cannot read {}: {}", path.display(), e));
                return;
            }
        };
        let done = crate::script::run(&mut self.s, &source, &[], SCRIPT_LIMIT);
        self.script.output = done.output;
        self.script.error = done.error;
        if done.changed {
            match self.s.commit() {
                Ok(()) => self.refresh_after_edit(),
                Err(e) => self.script.error = Some(e.0),
            }
        }
        match &self.script.error {
            Some(_) => self.set_status("the script failed", true),
            None => self.set_status("script finished", false),
        }
    }

    pub(super) fn script_panel(&mut self, ui: &mut egui::Ui) {
        let mut run = None;
        let mut choose = false;
        ui.horizontal(|ui| {
            choose = ui.button("Run script…").clicked();
            if let Some(p) = &self.script.path {
                if ui.button("Run again").clicked() {
                    run = Some(p.clone());
                }
                ui.label(RichText::new(p.display().to_string()).color(C_DIM()).small());
            }
        });
        egui::ScrollArea::both().auto_shrink([false, false]).id_salt("scriptout").show(ui, |ui| {
            if self.script.path.is_none() {
                ui.label(RichText::new("Run a .rhai file; its print() output appears here. The script functions are listed in the README.").italics().color(C_DIM()));
            }
            if !self.script.output.is_empty() {
                ui.label(mono(&self.script.output, C_TEXT()));
            }
            if let Some(e) = &self.script.error {
                ui.label(mono(e, C_ERR()));
            }
        });
        if choose {
            self.choose_script();
        }
        if let Some(p) = run {
            self.run_script_file(p);
        }
    }
}
