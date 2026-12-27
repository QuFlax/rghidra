//! The panels as in Dear ImGui: tabs that can be dragged, split and stacked,
//! and torn off into windows of their own.

use super::*;
use egui_dock::{DockArea, DockState, Node, NodeIndex, Split, SurfaceIndex, TabViewer};
use serde::{Deserialize, Serialize};

#[derive(PartialEq, Eq, Hash, Clone, Copy, Debug, Serialize, Deserialize)]
pub(super) enum Pane {
    List(LeftTab),
    Code(CenterTab),
    Decompiler,
    Bottom(BottomTab),
}

const LISTS_TOP: [LeftTab; 4] = [LeftTab::Functions, LeftTab::Classes, LeftTab::Types, LeftTab::Memory];
const LISTS_BOTTOM: [LeftTab; 4] = [LeftTab::Strings, LeftTab::Imports, LeftTab::Exports, LeftTab::Symbols];
const CODE: [CenterTab; 4] = [CenterTab::Listing, CenterTab::Graph, CenterTab::Pcode, CenterTab::Bytes];
const BOTTOM: [BottomTab; 6] = [BottomTab::Refs, BottomTab::Search, BottomTab::Info, BottomTab::Debug, BottomTab::Script, BottomTab::Analyzers];

pub(super) fn all_panes() -> Vec<Pane> {
    let lists = LISTS_TOP.iter().chain(&LISTS_BOTTOM).map(|&t| Pane::List(t));
    let code = CODE.iter().map(|&t| Pane::Code(t)).chain([Pane::Decompiler]);
    lists.chain(code).chain(BOTTOM.iter().map(|&t| Pane::Bottom(t))).collect()
}

pub(super) fn pane_name(p: Pane) -> &'static str {
    match p {
        Pane::List(LeftTab::Functions) => "Functions",
        Pane::List(LeftTab::Strings) => "Strings",
        Pane::List(LeftTab::Imports) => "Imports",
        Pane::List(LeftTab::Exports) => "Exports",
        Pane::List(LeftTab::Symbols) => "Symbols",
        Pane::List(LeftTab::Memory) => "Memory",
        Pane::List(LeftTab::Types) => "Types",
        Pane::List(LeftTab::Classes) => "Classes",
        Pane::Code(CenterTab::Listing) => "Listing",
        Pane::Code(CenterTab::Graph) => "Function Graph",
        Pane::Code(CenterTab::Pcode) => "P-code",
        Pane::Code(CenterTab::Bytes) => "Bytes",
        Pane::Decompiler => "Decompile",
        Pane::Bottom(BottomTab::Refs) => "References",
        Pane::Bottom(BottomTab::Search) => "Search Results",
        Pane::Bottom(BottomTab::Info) => "Program Info",
        Pane::Bottom(BottomTab::Debug) => "Debugger",
        Pane::Bottom(BottomTab::Script) => "Script",
        Pane::Bottom(BottomTab::Analyzers) => "Analyzers",
    }
}

/// A panel shown in a window of its own.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Detached {
    pane: Pane,
    /// Where the window opens (screen points).
    pos: Option<[f32; 2]>,
    size: [f32; 2],
    /// Where it is now.
    #[serde(skip)]
    now: Option<([f32; 2], [f32; 2])>,
}

#[derive(Serialize, Deserialize)]
struct Layout {
    state: DockState<Pane>,
    detached: Vec<Detached>,
}

pub(super) struct Docking {
    state: DockState<Pane>,
    detached: Vec<Detached>,
    /// Panels to bring to the front once drawing is over.
    wanted: Vec<Pane>,
    /// Panels drawn in the last frame and in this one.
    seen: HashSet<Pane>,
    seeing: HashSet<Pane>,
    /// The tab being dragged in the main window.
    dragged: Option<Pane>,
    /// The pointer in the main window, also while it is outside, and whether
    /// its button went up.
    pub pointer: Option<Pos2>,
    pub released: bool,
    /// A detached window being dragged back: the panel and the screen position.
    drag_back: Option<(Pane, Pos2)>,
    /// A detached window has the keyboard, so dialogs open there.
    pub focus_elsewhere: bool,
}

impl Default for Docking {
    fn default() -> Self {
        Docking {
            state: default_layout(),
            detached: Vec::new(),
            wanted: Vec::new(),
            seen: HashSet::new(),
            seeing: HashSet::new(),
            dragged: None,
            pointer: None,
            released: false,
            drag_back: None,
            focus_elsewhere: false,
        }
    }
}

/// Lists on the left, the listing in the middle, C on the right, results below.
fn default_layout() -> DockState<Pane> {
    let lists = |t: &[LeftTab]| t.iter().map(|&t| Pane::List(t)).collect::<Vec<_>>();
    let mut state = DockState::new(CODE.iter().map(|&t| Pane::Code(t)).collect());
    let tree = state.main_surface_mut();
    let [top, _] = tree.split_below(NodeIndex::root(), 0.74, BOTTOM.iter().map(|&t| Pane::Bottom(t)).collect());
    let [center, left] = tree.split_left(top, 0.23, lists(&LISTS_TOP));
    tree.split_below(left, 0.55, lists(&LISTS_BOTTOM));
    tree.split_right(center, 0.56, vec![Pane::Decompiler]);
    state
}

fn layout_path() -> Option<PathBuf> {
    match std::env::var_os("RG_LAYOUT") {
        Some(p) => Some(p.into()),
        // the self-test starts from the default arrangement
        None if std::env::var_os("RG_SCREENSHOT").is_some() => None,
        None => settings_path().map(|p| p.with_file_name("layout.ron")),
    }
}

impl Docking {
    pub fn load() -> Docking {
        let mut d = Docking::default();
        if let Some(l) = layout_path().and_then(|p| std::fs::read_to_string(p).ok()).and_then(|t| ron::from_str::<Layout>(&t).ok()) {
            d.state = l.state;
            d.detached = l.detached;
        }
        d
    }

    pub fn save(&self) {
        let Some(path) = layout_path() else { return };
        let mut detached = self.detached.clone();
        for w in &mut detached {
            if let Some((pos, size)) = w.now {
                w.pos = Some(pos);
                w.size = size;
            }
        }
        if let Ok(text) = ron::to_string(&Layout { state: self.state.clone(), detached }) {
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(path, text);
        }
    }

    pub fn reset(&mut self) {
        self.state = default_layout();
        self.detached.clear();
    }

    pub fn is_open(&self, p: Pane) -> bool {
        self.state.find_tab(&p).is_some() || self.is_detached(p)
    }

    pub fn is_detached(&self, p: Pane) -> bool {
        self.detached.iter().any(|w| w.pane == p)
    }

    /// Bring a panel to the front, opening it if it was closed.
    pub fn show(&mut self, p: Pane) {
        self.wanted.push(p);
    }

    pub fn close(&mut self, p: Pane) {
        self.detached.retain(|w| w.pane != p);
        if let Some(path) = self.state.find_tab(&p) {
            self.state.remove_tab(path);
        }
    }

    /// Put a panel back among the tabs, next to its own kind if any is open.
    pub fn dock(&mut self, p: Pane) {
        if self.state.find_tab(&p).is_some() {
            return;
        }
        self.detached.retain(|w| w.pane != p);
        let kin = |q: &Pane| std::mem::discriminant(q) == std::mem::discriminant(&p);
        let near = self.state.iter_all_tabs().find(|(_, q)| kin(q)).map(|(path, _)| path.node_path());
        match near {
            Some(path) => {
                if let Ok(leaf) = self.state.leaf_mut(path) {
                    leaf.tabs.push(p);
                }
            }
            None => self.state.push_to_first_leaf(p),
        }
    }

    pub fn detach(&mut self, p: Pane, pos: Option<Pos2>) {
        if self.is_detached(p) {
            return;
        }
        let mut size = [560.0, 480.0];
        if let Some(path) = self.state.find_tab(&p) {
            if let Ok(leaf) = self.state.leaf(path.node_path()) {
                let r = leaf.rect();
                if r.is_finite() && r.width() > 1.0 {
                    size = [r.width().max(320.0), r.height().max(240.0)];
                }
            }
            self.state.remove_tab(path);
        }
        self.detached.push(Detached { pane: p, pos: pos.map(|p| [p.x, p.y]), size, now: None });
    }

    fn apply_wanted(&mut self, ctx: &egui::Context) {
        for p in std::mem::take(&mut self.wanted) {
            if self.is_detached(p) {
                ctx.send_viewport_cmd_to(viewport_of(p), egui::ViewportCommand::Focus);
                continue;
            }
            self.dock(p);
            if let Some(path) = self.state.find_tab(&p) {
                let _ = self.state.set_active_tab(path);
                self.state.set_focused_node_and_surface(path.node_path());
            }
        }
    }

    /// Where a panel dropped at `at` (main window points) would go: the leaf,
    /// the side to split off (or none: another tab) and the area to highlight.
    fn drop_target(&self, at: Pos2) -> Option<(egui_dock::NodePath, Option<Split>, Rect)> {
        let (path, leaf) = self.state.iter_leaves().find(|(path, leaf)| path.surface == SurfaceIndex::main() && leaf.rect().contains(at))?;
        let r = leaf.rect();
        let (x, y) = ((at.x - r.left()) / r.width(), (at.y - r.top()) / r.height());
        let (split, area) = if x < 0.25 {
            (Some(Split::Left), r.with_max_x(r.center().x))
        } else if x > 0.75 {
            (Some(Split::Right), r.with_min_x(r.center().x))
        } else if y > 0.75 {
            (Some(Split::Below), r.with_min_y(r.center().y))
        } else if y < 0.25 && at.y - r.top() > 30.0 {
            (Some(Split::Above), r.with_max_y(r.center().y))
        } else {
            (None, r)
        };
        Some((path, split, area))
    }

    fn drop_at(&mut self, p: Pane, at: Pos2) {
        let Some((path, split, _)) = self.drop_target(at) else { return };
        self.detached.retain(|w| w.pane != p);
        match split {
            Some(split) => {
                self.state.split(path, split, 0.5, Node::leaf(p));
            }
            None => {
                if let Ok(leaf) = self.state.leaf_mut(path) {
                    leaf.tabs.push(p);
                }
                self.wanted.push(p);
            }
        }
    }
}

fn viewport_of(p: Pane) -> egui::ViewportId {
    egui::ViewportId::from_hash_of(("pane", p))
}

struct Viewer<'a> {
    app: &'a mut App,
    detach: Option<Pane>,
}

impl TabViewer for Viewer<'_> {
    type Tab = Pane;

    fn id(&mut self, tab: &mut Pane) -> egui::Id {
        egui::Id::unique(("pane", *tab))
    }

    fn title(&mut self, tab: &mut Pane) -> egui::WidgetText {
        match *tab {
            Pane::Bottom(BottomTab::Refs) => format!("References ({})", self.app.refs.2.len()).into(),
            p => pane_name(p).into(),
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, tab: &mut Pane) {
        self.app.pane_ui(ui, *tab);
    }

    fn context_menu(&mut self, ui: &mut egui::Ui, tab: &mut Pane, _: egui_dock::NodePath) {
        if ui.button("Open in Separate Window").clicked() {
            self.detach = Some(*tab);
            ui.close();
        }
    }

    fn on_tab_button(&mut self, tab: &mut Pane, response: &egui::Response) {
        // noted at the press: the widget that stands in during the drag never reports it
        if response.is_pointer_button_down_on() {
            self.app.dock.dragged = Some(*tab);
        }
    }

    // every panel does its own scrolling
    fn scroll_bars(&self, _: &Pane) -> [bool; 2] {
        [false, false]
    }
}

impl App {
    fn pane_ui(&mut self, ui: &mut egui::Ui, pane: Pane) {
        let shown_before = self.dock.seen.contains(&pane);
        self.dock.seeing.insert(pane);
        self.pane_keys(ui, pane);
        match pane {
            Pane::List(t) => self.list_panel(ui, t),
            Pane::Code(t) => {
                if let Some(v) = &self.view {
                    ui.label(RichText::new(format!("{} @ {}", v.name, self.s.prog.format_addr(v.entry))).color(C_DIM()).small());
                }
                match t {
                    CenterTab::Listing => self.listing(ui),
                    CenterTab::Graph => self.graph_view(ui),
                    CenterTab::Pcode => self.pcode_view(ui),
                    CenterTab::Bytes => {
                        // jump to the selection when the panel comes up
                        self.scroll_hex |= !shown_before;
                        self.hex_view(ui)
                    }
                }
            }
            Pane::Decompiler => {
                if let Some(Ok(d)) = &self.decomp {
                    ui.label(RichText::new(format!("{}  ·  {:.2} ms", d.name, d.ms)).color(C_DIM()).small());
                }
                self.decompiler_pane(ui);
            }
            Pane::Bottom(t) => self.bottom_body(ui, t),
        }
    }

    /// The dockable area of the main window, then the detached windows.
    pub(super) fn dock_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let mut state = std::mem::replace(&mut self.dock.state, DockState::new(Vec::new()));
        let mut viewer = Viewer { app: self, detach: None };
        egui::CentralPanel::default().frame(egui::Frame::NONE).show(ui, |ui| {
            let style = egui_dock::Style::from_egui(ui.style());
            DockArea::new(&mut state).style(style).show_close_buttons(false).show_leaf_collapse_buttons(false).show_leaf_close_all_buttons(false).show_inside(ui, &mut viewer);
        });
        let detach = viewer.detach.take();
        self.dock.state = state;
        if let Some(p) = detach {
            self.dock.detach(p, None);
        }

        // a tab let go outside the window becomes a window there
        if std::mem::take(&mut self.dock.released) {
            if let (Some(p), Some(at)) = (self.dock.dragged.take(), self.dock.pointer) {
                if !ctx.content_rect().contains(at) {
                    let origin = ctx.input(|i| i.viewport().inner_rect).map(|r| r.min.to_vec2()).unwrap_or_default();
                    self.dock.detach(p, Some(at + origin - Vec2::new(60.0, 10.0)));
                }
            }
        }

        self.detached_windows(&ctx);
        self.dock.apply_wanted(&ctx);
        self.dock.seen = std::mem::take(&mut self.dock.seeing);
    }

    fn detached_windows(&mut self, ctx: &egui::Context) {
        let main = ctx.input(|i| i.viewport().inner_rect);
        let mut focus_elsewhere = false;
        for w in self.dock.detached.clone() {
            let p = w.pane;
            let mut builder = egui::ViewportBuilder::default()
                .with_title(format!("{} - {}", pane_name(p), self.s.prog.name))
                .with_inner_size(w.size)
                .with_min_inner_size([240.0, 160.0]);
            if let Some(pos) = w.pos {
                builder = builder.with_position(pos);
            }
            let mut back = false;
            ctx.show_viewport_immediate(viewport_of(p), builder, |ui, _| {
                let ctx = ui.ctx().clone();
                let (inner, outer, focused, closed, down) = ctx.input(|i| {
                    let v = i.viewport();
                    (v.inner_rect, v.outer_rect, v.focused == Some(true), v.close_requested(), i.pointer.primary_down())
                });
                back = closed;
                focus_elsewhere |= focused;
                if let (Some(i), Some(o)) = (inner, outer) {
                    if let Some(d) = self.dock.detached.iter_mut().find(|d| d.pane == p) {
                        d.now = Some((o.min.into(), i.size().into()));
                    }
                }
                egui::CentralPanel::default().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let handle = ui
                            .add(egui::Label::new(RichText::new(format!("≡  {}", pane_name(p))).strong()).sense(Sense::drag()).selectable(false))
                            .on_hover_cursor(egui::CursorIcon::Grab)
                            .on_hover_text("Drag over the main window to dock the panel there");
                        if handle.dragged() {
                            if let (Some(at), Some(inner)) = (ctx.input(|i| i.pointer.latest_pos()), inner) {
                                self.dock.drag_back = Some((p, at + inner.min.to_vec2()));
                            }
                            ctx.set_cursor_icon(egui::CursorIcon::Grabbing);
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            back |= ui.button("Dock back").clicked();
                        });
                    });
                    ui.separator();
                    self.pane_ui(ui, p);
                });
                if let (Some((q, at)), false) = (self.dock.drag_back, down) {
                    if q == p {
                        self.dock.drag_back = None;
                        if let Some(main) = main.filter(|m| m.contains(at)) {
                            self.dock.drop_at(p, at - main.min.to_vec2());
                        }
                    }
                }
                if focused {
                    self.shortcuts(&ctx);
                    self.dialog_ui(&ctx);
                    self.popup_ui(&ctx);
                }
            });
            if back {
                self.dock.dock(p);
                self.dock.show(p);
            }
        }
        self.dock.focus_elsewhere = focus_elsewhere;

        // show in the main window where a dragged-back panel would land
        if let (Some((_, at)), Some(main)) = (self.dock.drag_back, main) {
            if main.contains(at) {
                if let Some((_, _, area)) = self.dock.drop_target(at - main.min.to_vec2()) {
                    let paint = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::unique("drop_here")));
                    paint.rect_filled(area, 4.0, C_SEL().gamma_multiply(0.6));
                }
            }
            ctx.request_repaint();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_arrangement_survives_saving() {
        let mut d = Docking::default();
        d.detach(Pane::Decompiler, Some(Pos2::new(100.0, 50.0)));
        d.close(Pane::Bottom(BottomTab::Script));
        let text = ron::to_string(&Layout { state: d.state.clone(), detached: d.detached.clone() }).unwrap();
        let back: Layout = ron::from_str(&text).unwrap();
        assert_eq!(back.detached.len(), 1);
        assert_eq!(back.detached[0].pos, Some([100.0, 50.0]));
        let open = all_panes().into_iter().filter(|p| back.state.find_tab(p).is_some()).count();
        assert_eq!(open, all_panes().len() - 2);
        // a closed panel comes back, a detached one returns to the tabs
        let mut d = Docking { state: back.state, detached: back.detached, ..Docking::default() };
        for p in [Pane::Decompiler, Pane::Bottom(BottomTab::Script)] {
            d.dock(p);
            assert!(d.state.find_tab(&p).is_some() && !d.is_detached(p));
        }
    }
}
