//! Editing the decompiled C, compiling it and deciding what to do with the bytes.

use super::*;
use rghidra::recompile::{self, Compiled};

pub(super) struct Edit {
    entry: Addr,
    name: String,
    text: String,
    error: String,
    /// The code and its listing as it would look over the old function.
    built: Option<(Compiled, String)>,
}

enum Todo {
    Compile,
    SaveFile,
    SaveC,
    Close,
    Place(bool),
    CopyHex,
    SaveBytes,
}

/// A list row that is one click target from edge to edge.
pub(super) fn click_row(ui: &mut egui::Ui, striped: bool, cells: &[(String, Color32, f32)]) -> egui::Response {
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    let h = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
    let wanted: f32 = cells.iter().map(|c| c.2.max(c.0.chars().count() as f32 * ui.fonts_mut(|f| f.glyph_width(&font, 'm')))).sum();
    let (rect, r) = ui.allocate_exact_size(egui::vec2(wanted.max(ui.available_width()), h), Sense::click());
    if r.hovered() {
        ui.painter().rect_filled(rect, 2.0, ui.visuals().widgets.hovered.weak_bg_fill);
    } else if striped {
        ui.painter().rect_filled(rect, 0.0, ui.visuals().faint_bg_color);
    }
    let mut x = rect.left() + 4.0;
    for (text, color, width) in cells {
        let end = ui.painter().text(egui::pos2(x, rect.center().y), egui::Align2::LEFT_CENTER, text, font.clone(), *color);
        x += width.max(end.width() + 16.0);
    }
    r.on_hover_cursor(CursorIcon::PointingHand)
}

impl App {
    fn start_edit(&mut self, entry: Addr) {
        match recompile::source(&self.s.prog, &self.s.an, entry) {
            Ok(text) => {
                let name = self.s.an.functions.get(&entry).map(|f| f.name.clone()).unwrap_or_default();
                self.edit = Some(Edit { entry, name, text, error: String::new(), built: None });
            }
            Err(e) => self.set_status(e, true),
        }
    }

    /// The decompiler panel: the C text, or the editor over it.
    pub(super) fn decompiler_pane(&mut self, ui: &mut egui::Ui) {
        if self.edit.is_some() {
            self.editor(ui);
            return;
        }
        if let Some(Ok(d)) = &self.decomp {
            let entry = d.entry;
            if ui.button("Edit C…").clicked() {
                self.start_edit(entry);
                return;
            }
        }
        self.decompiler(ui);
    }

    fn editor(&mut self, ui: &mut egui::Ui) {
        let Some(mut e) = self.edit.take() else { return };
        let mut todo = None;
        let room = recompile::room(&self.s.prog, &self.s.an, e.entry);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("Editing {}", e.name)).strong());
            if ui.button("Save to file…").on_hover_text("Compile, put the code into the program and save it as a new file").clicked() {
                todo = Some(Todo::SaveFile);
            }
            if ui.button("Save C…").on_hover_text("Save the text of the editor").clicked() {
                todo = Some(Todo::SaveC);
            }
            if ui.button("Show bytes").on_hover_text("Compile only, then choose what to do with the bytes").clicked() {
                todo = Some(Todo::Compile);
            }
            if ui.button("Close").clicked() {
                todo = Some(Todo::Close);
            }
        });
        if !e.error.is_empty() {
            egui::ScrollArea::vertical().id_salt("ccerr").max_height(120.0).show(ui, |ui| {
                ui.label(mono(&e.error, C_ERR()));
            });
        }
        if let Some((c, listing)) = &e.built {
            let fits = c.len() as u64 <= room;
            ui.label(format!("Compiled: {} bytes; the function has {}. What should happen to them?", c.len(), room));
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(fits, egui::Button::new("Replace in place")).on_disabled_hover_text("The new code is longer than the function").clicked() {
                    todo = Some(Todo::Place(false));
                }
                if ui.button("New section + jump").clicked() {
                    todo = Some(Todo::Place(true));
                }
                if ui.button("Copy hex").clicked() {
                    todo = Some(Todo::CopyHex);
                }
                if ui.button("Save bytes…").clicked() {
                    todo = Some(Todo::SaveBytes);
                }
            });
            egui::ScrollArea::vertical().id_salt("cclisting").max_height(140.0).auto_shrink([false, true]).show(ui, |ui| {
                ui.label(mono(listing, C_TEXT()));
            });
            ui.separator();
        }
        egui::ScrollArea::both().id_salt("ccedit").auto_shrink([false, false]).show(ui, |ui| {
            let r = ui.add(egui::TextEdit::multiline(&mut e.text).code_editor().desired_width(f32::INFINITY).desired_rows(24));
            if r.changed() {
                e.built = None;
            }
        });
        match todo {
            Some(Todo::Close) => return,
            Some(Todo::Compile) => self.build(&mut e),
            Some(Todo::SaveC) => {
                if let Some(out) = rfd::FileDialog::new().set_title("Save the C text").set_file_name(format!("{}.c", e.name)).save_file() {
                    match std::fs::write(&out, &e.text) {
                        Ok(()) => self.set_status(format!("wrote {}", out.display()), false),
                        Err(err) => e.error = format!("cannot write {}: {}", out.display(), err),
                    }
                }
            }
            Some(Todo::SaveFile) => {
                self.build(&mut e);
                if let Some((c, _)) = &e.built {
                    // over the old function where it fits, else in a new section
                    match self.s.place(c, c.len() as u64 > room) {
                        Ok(h) => {
                            self.refresh_after_edit();
                            self.go(h.cave, true);
                            self.save_patched();
                            return;
                        }
                        Err(err) => e.error = err,
                    }
                }
            }
            Some(Todo::Place(apart)) => {
                if let Some((c, _)) = &e.built {
                    match self.s.place(c, apart) {
                        Ok(h) => {
                            let notes: String = h.notes.iter().map(|n| format!("; {}", n)).collect();
                            self.refresh_after_edit();
                            self.go(h.cave, true);
                            self.set_status(format!("compiled code is at {}; Revert patch there undoes it{}", self.s.prog.format_addr(h.cave), notes), false);
                            return;
                        }
                        Err(err) => e.error = err,
                    }
                }
            }
            Some(Todo::CopyHex) | Some(Todo::SaveBytes) => {
                if let Some((c, _)) = &e.built {
                    match c.link(&self.s.prog, &self.s.an, e.entry) {
                        Ok(bytes) => {
                            if matches!(todo, Some(Todo::CopyHex)) {
                                ui.ctx().copy_text(bytes.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" "));
                                self.set_status("bytes copied", false);
                            } else if let Some(out) = rfd::FileDialog::new().set_title("Save compiled bytes").set_file_name(format!("{}.bin", e.name)).save_file() {
                                match std::fs::write(&out, bytes) {
                                    Ok(()) => self.set_status(format!("wrote {}", out.display()), false),
                                    Err(err) => e.error = format!("cannot write {}: {}", out.display(), err),
                                }
                            }
                        }
                        Err(err) => e.error = err,
                    }
                }
            }
            None => {}
        }
        self.edit = Some(e);
    }

    fn build(&mut self, e: &mut Edit) {
        e.error.clear();
        e.built = None;
        let (prog, an) = (&self.s.prog, &self.s.an);
        let done = recompile::compile(prog, an, e.entry, &e.text).and_then(|c| c.link(prog, an, e.entry).map(|b| (c, b)));
        match done {
            Ok((c, bytes)) => {
                let mut listing = String::new();
                let mut at = 0;
                while at < bytes.len() {
                    let addr = e.entry + at as u64;
                    let insn = rghidra::arch::x86::decode(&bytes[at..], addr, prog.arch.is_64());
                    let len = insn.as_ref().map_or(1, |i| i.len as usize);
                    let hex: Vec<String> = bytes[at..at + len].iter().map(|b| format!("{:02x}", b)).collect();
                    listing.push_str(&format!("{}  {:<24} {}\n", prog.format_addr(addr), hex.join(" "), insn.map_or("??", |i| i.mn)));
                    at += len;
                }
                e.built = Some((c, listing));
            }
            Err(err) => e.error = err,
        }
    }
}
