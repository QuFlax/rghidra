//! The Analyzers panel: static findings and runs under the debugger.

use super::*;
use crate::trace::{self, Kind as Trace};
use rghidra::analyzers::{Finding, Severity, ANALYZERS};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;

const RUN_LIMIT: std::time::Duration = std::time::Duration::from_secs(120);

pub(super) struct AnalyzersState {
    findings: Vec<Finding>,
    ran_static: bool,
    /// Show findings at least this severe.
    min: Severity,
    report: Option<trace::Report>,
    running: Option<(Receiver<Result<trace::Report, String>>, Arc<AtomicBool>)>,
}

impl Default for AnalyzersState {
    fn default() -> Self {
        AnalyzersState { findings: Vec::new(), ran_static: false, min: Severity::Info, report: None, running: None }
    }
}

impl AnalyzersState {
    /// The program changed: what was found may no longer be true.
    pub fn outdated(&mut self) {
        self.findings.clear();
        self.ran_static = false;
        self.report = None;
    }

    pub fn covered(&self, a: Addr) -> bool {
        self.report.as_ref().is_some_and(|r| r.covered.contains(&a))
    }
}

enum Row {
    Heading(String),
    Item(Option<Addr>, String, fn() -> Color32),
}

impl App {
    pub(super) fn run_static(&mut self) {
        self.dock.show(dock::Pane::Bottom(BottomTab::Analyzers));
        match self.s.findings(None) {
            Ok(found) => {
                self.set_status(format!("{} finding(s)", found.len()), false);
                self.analyzers.findings = found;
                self.analyzers.ran_static = true;
                self.analyzers.report = None;
            }
            Err(e) => self.set_status(e, true),
        }
    }

    pub(super) fn run_dynamic(&mut self, kind: Trace) {
        self.dock.show(dock::Pane::Bottom(BottomTab::Analyzers));
        if self.analyzers.running.is_some() {
            return;
        }
        let plan = match trace::plan(kind, &self.s.path, &self.s.prog, &self.s.an, &self.settings.dbg_args) {
            Ok(p) => p,
            Err(e) => return self.set_status(e, true),
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = channel();
        let flag = cancel.clone();
        std::thread::spawn(move || {
            let _ = tx.send(trace::run(plan, RUN_LIMIT, &flag));
        });
        self.analyzers.report = None;
        self.analyzers.findings.clear();
        self.analyzers.ran_static = false;
        self.analyzers.running = Some((rx, cancel));
        self.set_status("running the program…", false);
    }

    /// Take the result of a finished run.
    pub(super) fn analyzers_poll(&mut self, ctx: &egui::Context) {
        let Some((rx, _)) = &self.analyzers.running else { return };
        let done = match rx.try_recv() {
            Ok(done) => done,
            Err(TryRecvError::Empty) => {
                ctx.request_repaint_after(std::time::Duration::from_millis(100));
                return;
            }
            Err(TryRecvError::Disconnected) => Err("the run failed".into()),
        };
        self.analyzers.running = None;
        match done {
            Ok(r) => {
                self.set_status(r.summary(), false);
                self.analyzers.report = Some(r);
            }
            Err(e) => self.set_status(e, true),
        }
    }

    fn analyzer_rows(&self) -> Vec<Row> {
        let fmt = |a: Addr| self.s.prog.format_addr(a);
        let mut rows = Vec::new();
        if let Some(r) = &self.analyzers.report {
            rows.push(Row::Heading(r.summary()));
            for c in &r.calls {
                rows.push(Row::Item(Some(c.site), c.text.clone(), C_TEXT));
            }
            let mut functions: Vec<_> = r.functions.iter().collect();
            // what ran comes first
            functions.sort_by_key(|f| (f.2 == 0, f.0));
            for (a, name, run, all) in functions {
                let color: fn() -> Color32 = if *run == 0 { C_DIM } else if run == all { C_COMMENT } else { C_TEXT };
                rows.push(Row::Item(Some(*a), format!("{:>4}/{:<4} blocks  {}", run, all, name), color));
            }
        }
        for a in ANALYZERS {
            let mine: Vec<&Finding> = self.analyzers.findings.iter().filter(|f| f.analyzer == a.name && f.severity >= self.analyzers.min).collect();
            if mine.is_empty() {
                continue;
            }
            rows.push(Row::Heading(format!("{} ({})", a.title, mine.len())));
            for f in mine {
                let color: fn() -> Color32 = match f.severity {
                    Severity::Warning => C_ERR,
                    Severity::Notice => C_LABEL,
                    Severity::Info => C_TEXT,
                };
                rows.push(Row::Item(f.addr, f.text.clone(), color));
            }
        }
        // the address column, where there is one
        for row in &mut rows {
            if let Row::Item(a, text, _) = row {
                let at = a.map(fmt).unwrap_or_default();
                *text = format!("{:<12} {}", at, text);
            }
        }
        rows
    }

    pub(super) fn analyzers_panel(&mut self, ui: &mut egui::Ui) {
        let running = self.analyzers.running.is_some();
        let mut dynamic = None;
        let mut static_run = false;
        ui.horizontal_wrapped(|ui| {
            static_run = ui.add_enabled(!running, egui::Button::new("Static analysis")).clicked();
            if ui.add_enabled(!running, egui::Button::new("Code coverage")).on_hover_text("Runs the program and marks the code that executed").clicked() {
                dynamic = Some(Trace::Coverage);
            }
            if ui.add_enabled(!running, egui::Button::new("Trace library calls")).on_hover_text("Runs the program and logs library calls with their arguments").clicked() {
                dynamic = Some(Trace::Calls);
            }
            if let Some((_, cancel)) = &self.analyzers.running {
                if ui.button("Stop").clicked() {
                    cancel.store(true, Ordering::Relaxed);
                }
                ui.spinner();
            }
            if self.analyzers.ran_static {
                ui.separator();
                for (s, name) in [(Severity::Info, "All"), (Severity::Notice, "Notices and warnings"), (Severity::Warning, "Warnings")] {
                    ui.selectable_value(&mut self.analyzers.min, s, name);
                }
            }
        });
        ui.label(RichText::new("Coverage and tracing really run this program on your computer: do not use them on a file you do not trust.").color(C_DIM()).small());
        ui.separator();
        let rows = self.analyzer_rows();
        let h = ui.text_style_height(&egui::TextStyle::Monospace);
        let mut go = None;
        egui::ScrollArea::both().auto_shrink([false, false]).id_salt("findings").show_rows(ui, h, rows.len(), |ui, range| {
            for row in &rows[range] {
                match row {
                    Row::Heading(t) => {
                        ui.label(RichText::new(t).strong());
                    }
                    Row::Item(a, text, color) => {
                        let r = ui.add(egui::Label::new(mono(text, color())).wrap_mode(egui::TextWrapMode::Extend).sense(Sense::click()).selectable(false));
                        if r.clicked() {
                            go = *a;
                        }
                    }
                }
            }
        });
        if static_run {
            self.run_static();
        }
        if let Some(kind) = dynamic {
            self.run_dynamic(kind);
        }
        // imports live outside the program's memory
        if let Some(a) = go.filter(|a| self.s.prog.memory.is_mapped(*a)) {
            self.go(a, true);
        }
    }
}
