//! Moving through the Listing, Bytes and Decompile panels with the keyboard.

use super::*;

/// Where to scroll so that the row at `y` can be seen. A key press scrolls no
/// further than it has to; a jump puts the row near the middle.
pub(super) fn scroll_for(seen: (f32, f32), y: f32, h: f32, available: f32, keyed: bool) -> f32 {
    let (offset, height) = seen;
    if keyed && height > h * 2.0 {
        offset.clamp((y + h * 2.0 - height).max(0.0), (y - h).max(0.0))
    } else {
        (y - available / 2.5).max(0.0)
    }
}

impl App {
    /// The panel that was clicked last gets the arrow keys.
    pub(super) fn pane_keys(&mut self, ui: &egui::Ui, pane: dock::Pane) {
        if ui.input(|i| i.pointer.any_pressed()) && ui.rect_contains_pointer(ui.max_rect()) {
            self.focus_pane = Some(pane);
        }
        if self.focus_pane != Some(pane) || self.dialog.is_some() || self.popup.is_some() || ui.ctx().egui_wants_keyboard_input() {
            return;
        }
        let pressed = ui.input_mut(|i| {
            if i.modifiers.command || i.modifiers.alt {
                return None;
            }
            let shift = i.modifiers.shift;
            [Key::ArrowUp, Key::ArrowDown, Key::ArrowLeft, Key::ArrowRight, Key::PageUp, Key::PageDown]
                .into_iter()
                .find(|k| i.consume_key(i.modifiers, *k))
                .map(|k| (k, shift))
        });
        let Some((key, shift)) = pressed else { return };
        let rows: isize = match key {
            Key::ArrowUp => -1,
            Key::ArrowDown => 1,
            Key::PageUp => -20,
            Key::PageDown => 20,
            _ => 0,
        };
        let side: isize = match key {
            Key::ArrowLeft => -1,
            Key::ArrowRight => 1,
            _ => 0,
        };
        match pane {
            dock::Pane::Code(CenterTab::Listing) => self.listing_key(rows, shift),
            dock::Pane::Code(CenterTab::Bytes) => self.hex_key(rows * 16 + side),
            dock::Pane::Decompiler if self.edit.is_none() => self.decomp_key(rows, side),
            _ => return,
        }
        ui.ctx().request_repaint();
    }

    fn listing_key(&mut self, rows: isize, shift: bool) {
        let addrs = self.view_addrs();
        if rows == 0 || addrs.is_empty() {
            return;
        }
        let Some(sel) = self.sel else { return self.click_select(addrs[0], false) };
        let at = addrs.partition_point(|a| *a <= sel).saturating_sub(1);
        let to = at as isize + rows;
        self.keyed = true;
        if to >= addrs.len() as isize && at + 1 == addrs.len() {
            // past the end of what is shown: go on with what follows
            let next = self.item_end(sel);
            if self.s.prog.memory.is_mapped(next) {
                self.go(next, false);
            }
            return;
        }
        self.click_select(addrs[to.clamp(0, addrs.len() as isize - 1) as usize], shift);
        self.scroll_listing = true;
        self.scroll_hex = true;
    }

    fn hex_key(&mut self, bytes: isize) {
        let Some(a) = self.sel.or(self.cur) else { return };
        let to = a.wrapping_add_signed(bytes as i64);
        if bytes != 0 && self.s.prog.memory.is_mapped(to) {
            self.keyed = true;
            self.select(to);
            self.scroll_hex = true;
            self.scroll_listing = true;
        }
    }

    /// Up and down walk the lines, left and right the names on a line.
    fn decomp_key(&mut self, rows: isize, side: isize) {
        let Some(Ok(d)) = &self.decomp else { return };
        if d.lines.is_empty() {
            return;
        }
        let last = d.lines.len() as isize - 1;
        let line = match self.dline {
            Some(i) => (i as isize + rows).clamp(0, last) as usize,
            None => 0,
        };
        if side != 0 {
            let names: Vec<&String> = d.lines[line].iter().filter(|(_, k)| matches!(k, CK::Var | CK::Fn(_) | CK::Glob(_))).map(|t| &t.0).collect();
            if !names.is_empty() {
                let n = names.len() as isize;
                let at = self.hl.as_ref().and_then(|h| names.iter().position(|t| *t == h));
                let to = match at {
                    Some(i) => (i as isize + side).rem_euclid(n),
                    None if side > 0 => 0,
                    None => n - 1,
                };
                self.hl = Some(names[to as usize].clone());
            }
        }
        let addr = d.addrs[line].first().copied();
        self.keyed = true;
        self.dline = Some(line);
        self.scroll_decomp = true;
        if let Some(a) = addr {
            self.sel = Some(a);
            self.range = None;
            self.load_refs(a);
            self.scroll_listing = true;
            self.scroll_hex = true;
        }
    }
}
