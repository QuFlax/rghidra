//! Native desktop GUI (egui / eframe): a Ghidra-style code browser.

mod analyzers_ui;
mod debug_ui;
mod dock;
mod edit_ui;
mod keys;
mod tools_ui;

use crate::{debugger, Session};
use eframe::egui::{
    self, Align2, Color32, CornerRadius, CursorIcon, FontId, Key, Pos2, Rect, RichText, Sense, Shape, Stroke, StrokeKind, Vec2,
};
use eframe::epaint::CubicBezierShape;
use rghidra::analysis::{BlockEnd, XrefKind};
use rghidra::decompiler::Decompiler;
use rghidra::Addr;
use rghidra::loader::LoadOptions;
use rghidra::types::TypeDef;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

// ------------------------------------------------------------------ colours

/// Set every frame from the active egui theme; picks the light or dark palette.
static LIGHT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

const fn hex(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

macro_rules! palette {
    ($($name:ident = $dark:expr, $light:expr;)*) => {$(
        #[allow(non_snake_case)]
        fn $name() -> Color32 {
            if LIGHT.load(std::sync::atomic::Ordering::Relaxed) { hex($light) } else { hex($dark) }
        }
    )*};
}

palette! {
    C_TEXT = 0xd4d4d4, 0x1f2328;
    C_DIM = 0x8a8f98, 0x6a737d;
    C_ADDR = 0x7f848e, 0x6e7781;
    C_BYTES = 0x5c6370, 0x9ca3ab;
    C_MN = 0x61afef, 0x0550ae;
    C_LABEL = 0xe5c07b, 0x9a4f00;
    C_LINK = 0x56b6c2, 0x0a7c86;
    C_COMMENT = 0x7fa86a, 0x3a7d1f;
    C_STR = 0xce9178, 0xa31515;
    C_NUM = 0xb5cea8, 0x0b7a55;
    C_KW = 0xc678dd, 0x8250df;
    C_TYPE = 0x4ec9b0, 0x1b7f8c;
    C_VAR = 0x9cdcfe, 0x0b3d91;
    C_FN = 0xdcdcaa, 0x795e26;
    C_SEL = 0x2f3d52, 0xcfe0f7;
    C_HL = 0x4b4420, 0xfbeaa0;
    C_ERR = 0xe06c75, 0xcf222e;
    C_TRUE = 0x4caf50, 0x1a7f37;
    C_SWITCH = 0xc678dd, 0x8250df;
    C_RANGE = 0x263345, 0xe6eef9;
    C_PC = 0x4d3b14, 0xffd873;
    C_BP = 0x8b2c34, 0xf4a5ab;
    G_CANVAS = 0x1b1c1f, 0xf3f4f6;
    G_NODE = 0x26292e, 0xffffff;
    G_BORDER = 0x4a4f57, 0xc4c9d0;
    G_BAR = 0x3a3e46, 0xd8dce2;
}

fn mono(s: impl Into<String>, c: Color32) -> RichText {
    RichText::new(s).monospace().color(c)
}

// ------------------------------------------------------------------ models

#[derive(Clone)]
enum Tok {
    Mn(String),
    Text(String),
    Link(String, Addr),
}

enum Row {
    Header(String),
    Label { addr: Addr, name: String, xrefs: Vec<(Addr, String)>, nx: usize },
    Insn { addr: Addr, bytes: String, toks: Vec<Tok>, comment: Option<String>, note: Option<String> },
    Sep,
}

#[derive(PartialEq, Clone, Copy)]
enum Kind {
    Function,
    Code,
    Data,
}

struct View {
    kind: Kind,
    entry: Addr,
    name: String,
    rows: Vec<Row>,
}

#[derive(Clone, Copy, PartialEq)]
enum CK {
    Kw,
    Ty,
    Num,
    Str,
    Com,
    Var,
    Fn(Addr),
    Glob(Addr),
    Punct,
}

struct Decomp {
    entry: Addr,
    name: String,
    lines: Vec<Vec<(String, CK)>>,
    /// Instructions behind each line.
    addrs: Vec<Vec<Addr>>,
    /// Parameters and locals: name and C type.
    vars: Vec<(String, String)>,
    /// Displayed name -> automatic name, for variables the user renamed.
    autos: HashMap<String, String>,
    places: Vec<rghidra::decompiler::Place>,
    ms: f64,
}

/// What a context menu asked for; applied once the UI pass is over.
enum Act {
    Go(Addr),
    Rename(Addr),
    Comment(Addr),
    Xrefs(Addr),
    CopyText(String),
    CopyInsn(Addr),
    EditProto(Addr),
    ClearProto(Addr),
    SetData(Addr),
    RenameVar(String),
    RetypeVar(String),
    Breakpoint(Addr),
    RunTo(Addr),
    DecompLine(usize),
    NewType,
    EditType(String),
    DeleteType(String),
    Assemble(Addr),
    PatchBytes(Addr),
    Nop(Addr),
    Revert(Addr),
    Hook(Addr),
    Redirect(String),
    Reimport(String),
    Restore(String),
}

struct GNode {
    label: String,
    lines: Vec<(Addr, String)>,
    pos: Pos2,
    size: Vec2,
}

struct GEdge {
    from: usize,
    to: usize,
    color: fn() -> Color32,
    back: bool,
    k: usize,
    n: usize,
}

struct Graph {
    entry: Addr,
    nodes: Vec<GNode>,
    edges: Vec<GEdge>,
    bounds: Rect,
    entry_idx: usize,
}

struct RefRow {
    from: Addr,
    kind: &'static str,
    func: String,
    text: String,
}

#[derive(PartialEq, Eq, Hash, Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
enum LeftTab {
    Functions,
    Strings,
    Imports,
    Exports,
    Symbols,
    Memory,
    Types,
    Classes,
}

#[derive(PartialEq, Eq, Hash, Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
enum CenterTab {
    Listing,
    Graph,
    Pcode,
    Bytes,
}

#[derive(PartialEq, Eq, Hash, Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
enum BottomTab {
    Refs,
    Search,
    Info,
    Debug,
    Script,
    Analyzers,
}

enum DialogKind {
    Rename(Addr),
    Comment(Addr),
    Search,
    SearchText,
    RenameVar { func: Addr, auto: String },
    RetypeVar { func: Addr, auto: String, name: String },
    EditProto(Addr),
    SetData(Addr),
    Assemble(Addr),
    PatchBytes(Addr),
    /// Own code to run at an address.
    Hook(Addr),
    /// Own code, or another DLL, for an import.
    Redirect(String),
    Reimport(String),
    /// A type declaration; `Some` when an existing type is edited.
    EditType(Option<String>),
}

struct Dialog {
    kind: DialogKind,
    text: String,
    first: bool,
    err: String,
}

struct ListItem {
    addr: Addr,
    name: String,
    meta: String,
    color: fn() -> Color32,
}

// ------------------------------------------------------------------ settings, menus

#[derive(Clone)]
struct Settings {
    font_size: f32,
    ui_scale: f32,
    show_bytes: bool,
    show_xrefs: bool,
    graph_lines: usize,
    recent: Vec<String>,
    /// "dark", "light" or "system"
    theme: String,
    dbg_kind: String,
    dbg_path: String,
    dbg_start: String,
    dbg_bp: String,
    dbg_args: String,
    dbg_remote: String,
}

impl Default for Settings {
    fn default() -> Self {
        let k = debugger::Kind::default_kind();
        let (exe, start, bp) = k.preset();
        Settings {
            font_size: 13.0,
            ui_scale: 1.0,
            show_bytes: true,
            show_xrefs: true,
            graph_lines: 60,
            recent: Vec::new(),
            theme: "dark".into(),
            dbg_kind: k.key().into(),
            dbg_path: exe.into(),
            dbg_start: start.into(),
            dbg_bp: bp.into(),
            dbg_args: String::new(),
            dbg_remote: "localhost:1234".into(),
        }
    }
}

fn settings_path() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("rghidra").join("settings.txt"))
}

impl Settings {
    fn load() -> Settings {
        let mut s = Settings::default();
        let Some(text) = settings_path().and_then(|p| std::fs::read_to_string(p).ok()) else { return s };
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim();
            match k.trim() {
                "font_size" => s.font_size = v.parse().unwrap_or(s.font_size).clamp(8.0, 28.0),
                "ui_scale" => s.ui_scale = v.parse().unwrap_or(s.ui_scale).clamp(0.5, 3.0),
                "show_bytes" => s.show_bytes = v == "true",
                "show_xrefs" => s.show_xrefs = v == "true",
                "graph_lines" => s.graph_lines = v.parse().unwrap_or(s.graph_lines).clamp(5, 1000),
                "recent" if !v.is_empty() => s.recent.push(v.to_string()),
                "theme" if matches!(v, "dark" | "light" | "system") => s.theme = v.into(),
                "dbg_kind" => s.dbg_kind = debugger::Kind::from_key(v).key().into(),
                "dbg_path" => s.dbg_path = v.into(),
                "dbg_start" => s.dbg_start = v.into(),
                "dbg_bp" => s.dbg_bp = v.into(),
                "dbg_args" => s.dbg_args = v.into(),
                "dbg_remote" => s.dbg_remote = v.into(),
                _ => {}
            }
        }
        s
    }

    fn save(&self) {
        if std::env::var_os("RG_SCREENSHOT").is_some() {
            return; // self-test runs leave the user's settings alone
        }
        let Some(p) = settings_path() else { return };
        let mut out = format!(
            "font_size={}\nui_scale={}\nshow_bytes={}\nshow_xrefs={}\ngraph_lines={}\n",
            self.font_size, self.ui_scale, self.show_bytes, self.show_xrefs, self.graph_lines
        );
        for (k, v) in [
            ("theme", &self.theme),
            ("dbg_kind", &self.dbg_kind),
            ("dbg_path", &self.dbg_path),
            ("dbg_start", &self.dbg_start),
            ("dbg_bp", &self.dbg_bp),
            ("dbg_args", &self.dbg_args),
            ("dbg_remote", &self.dbg_remote),
        ] {
            out += &format!("{}={}\n", k, v.replace('\n', " "));
        }
        for r in &self.recent {
            out += &format!("recent={}\n", r);
        }
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let _ = std::fs::write(p, out);
    }

    fn theme_pref(&self) -> egui::ThemePreference {
        match self.theme.as_str() {
            "light" => egui::ThemePreference::Light,
            "system" => egui::ThemePreference::System,
            _ => egui::ThemePreference::Dark,
        }
    }

    fn add_recent(&mut self, p: &Path) {
        let s = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf()).display().to_string();
        self.recent.retain(|r| r != &s);
        self.recent.insert(0, s);
        self.recent.truncate(10);
    }
}

/// File chooser for `rghidra gui` started without a file.
pub fn choose_file() -> Option<PathBuf> {
    let mut d = rfd::FileDialog::new().set_title("rghidra - open a binary");
    if let Some(dir) = Settings::load().recent.first().and_then(|r| Path::new(r).parent().map(|p| p.to_path_buf())) {
        d = d.set_directory(dir);
    }
    d.pick_file()
}

#[derive(Clone, Copy, PartialEq)]
enum Popup {
    Shortcuts,
    Usage,
    About,
    Settings,
}

struct SearchRes {
    title: String,
    total: usize,
    cols: [&'static str; 3],
    rows: Vec<(Addr, String, String)>,
    pos: Option<usize>,
}

#[derive(Clone, Copy)]
enum Export {
    FuncC,
    AllC,
    Listing,
    Dot,
    Bytes,
    FuncsCsv,
    StringsCsv,
}

struct ExportJob {
    path: PathBuf,
    queue: Vec<Addr>,
    idx: usize,
    out: String,
    failed: usize,
    t0: Instant,
}

const SHORTCUTS: &[(&str, &str)] = &[
    ("Ctrl+O", "Open a binary"),
    ("Ctrl+Q", "Exit"),
    ("Ctrl+Shift+G", "Assemble over the selected instruction"),
    ("G", "Go to an address or name"),
    ("L / N", "Rename (a name highlighted in the decompiler first)"),
    (";", "Comment on the selected instruction"),
    ("X", "References to the selection"),
    ("S", "Search memory for bytes or \"text\""),
    ("Ctrl+F", "Search instruction text"),
    ("F3 / Shift+F3", "Next / previous search result"),
    ("Shift+click", "Extend the selection in the listing"),
    ("Ctrl+A", "Select the whole function"),
    ("Esc", "Clear the selection and highlight"),
    ("Ctrl+C", "Copy the selection as text"),
    ("Ctrl+Shift+C", "Copy the selected bytes as hex"),
    ("Ctrl+Down / Ctrl+Up", "Next / previous function"),
    ("Alt+Left / Alt+Right", "Back / forward (also mouse buttons 4 and 5)"),
    ("Ctrl+= / Ctrl+- / Ctrl+0", "Zoom in / out / reset"),
    ("F11", "Full screen"),
    ("F5 / Shift+F5", "Debugger: run or continue / stop"),
    ("F6", "Debugger: pause"),
    ("F7 / F8", "Debugger: step into / step over"),
    ("F2", "Toggle a breakpoint on the selected instruction"),
    ("F4", "Debugger: run to the selected instruction"),
    ("F9", "Open the program in the external debugger"),
    ("Ctrl+F9", "External debugger with a breakpoint at the selection"),
    ("F1", "This list"),
    ("Graph", "Drag to pan, wheel to zoom, double-click a line to open it"),
];

fn menu_item(ui: &mut egui::Ui, text: &str, shortcut: &str, enabled: bool) -> bool {
    let mut b = egui::Button::new(text);
    if !shortcut.is_empty() {
        b = b.shortcut_text(shortcut);
    }
    if ui.add_enabled(enabled, b).clicked() {
        ui.close();
        true
    } else {
        false
    }
}

fn focus_goto(ctx: &egui::Context) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::unique("focus_goto"), true));
}

/// One listing row as plain text (copy and export).
fn row_text(s: &Session, r: &Row, bytes_col: bool) -> String {
    let indent = if bytes_col { 34 } else { 12 };
    match r {
        Row::Header(t) => format!("{:indent$}{}", "", t),
        Row::Sep => String::new(),
        Row::Label { name, xrefs, nx, .. } => {
            let mut t = format!("{:indent$}{}:", "", name);
            if *nx > 0 {
                t += &format!("     XREF[{}]: {}", nx, xrefs.iter().map(|x| x.1.as_str()).collect::<Vec<_>>().join(", "));
                if *nx > xrefs.len() {
                    t += ", ...";
                }
            }
            t
        }
        Row::Insn { addr, bytes, toks, comment, note } => {
            let mut t = format!("{}  ", s.prog.format_addr(*addr));
            if bytes_col {
                t += &format!("{:<22}", bytes);
            }
            for k in toks {
                match k {
                    Tok::Mn(m) => t += &format!("{:<8}", m),
                    Tok::Text(x) => t += x,
                    Tok::Link(n, _) => t += n,
                }
            }
            if let Some(c) = comment {
                t += &format!("   ; {}", c);
            }
            if let Some(n) = note {
                t += &format!("   ; {}", n);
            }
            t
        }
    }
}

fn dot_graph(s: &Session, entry: Addr) -> String {
    let p = &s.prog;
    let f = &s.an.functions[&entry];
    let esc = |t: &str| t.replace('\\', "\\\\").replace('"', "\\\"");
    let mut o = format!("digraph \"{}\" {{\n  node [shape=box fontname=\"Courier\" fontsize=10];\n", esc(&f.name));
    for b in f.blocks.values() {
        let name = if b.start == f.entry { f.name.clone() } else { s.name(b.start).unwrap_or_else(|| format!("LAB_{}", p.format_addr(b.start))) };
        let mut lbl = format!("{}:\\l", esc(&name));
        for ia in &b.insns {
            lbl += &format!("{}  {}\\l", p.format_addr(*ia), esc(&s.fmt_insn(*ia).unwrap_or_default()));
        }
        o += &format!("  \"{:x}\" [label=\"{}\"];\n", b.start, lbl);
        for (i, t) in b.succs.iter().enumerate() {
            if !f.blocks.contains_key(t) {
                continue;
            }
            let c = match b.kind {
                BlockEnd::CondJump if b.succs.len() == 2 => {
                    if i == 0 {
                        "red"
                    } else {
                        "green"
                    }
                }
                BlockEnd::Switch => "purple",
                _ => "blue",
            };
            o += &format!("  \"{:x}\" -> \"{:x}\" [color={}];\n", b.start, t, c);
        }
    }
    o + "}\n"
}

fn csv(t: &str) -> String {
    format!("\"{}\"", t.replace('"', "\"\""))
}

pub struct App {
    edit: Option<edit_ui::Edit>,
    /// The panel the arrow keys move in.
    focus_pane: Option<dock::Pane>,
    /// The last move came from the keyboard: scroll no more than needed.
    keyed: bool,
    /// Scroll position and height of the listing, bytes and decompiler.
    seen_at: [(f32, f32); 3],
    analyzers: analyzers_ui::AnalyzersState,
    script: tools_ui::ScriptState,
    s: Session,
    view: Option<View>,
    cur: Option<Addr>,
    sel: Option<Addr>,
    history: Vec<Addr>,
    hpos: usize,
    decomp: Option<Result<Decomp, String>>,
    graph: Option<Graph>,
    g_pan: Vec2,
    g_zoom: f32,
    g_reset: bool,
    pcode: Option<(Addr, Vec<String>)>,
    refs: (Option<Addr>, String, Vec<RefRow>),
    search: Option<SearchRes>,
    hl: Option<String>,
    scroll_listing: bool,
    scroll_hex: bool,
    status: (String, bool),
    goto_text: String,
    dialog: Option<Dialog>,
    generation: u64,
    last_search: String,
    /// Self-test: save a screenshot of the window to this BMP file, then exit.
    shot: Option<(String, u32)>,
    settings: Settings,
    applied: bool,
    show_status: bool,
    range: Option<(Addr, Addr)>,
    anchor: Option<Addr>,
    popup: Option<Popup>,
    fullscreen: bool,
    export_job: Option<ExportJob>,
    pending_title: Option<String>,
    last_text: String,
    settings_tab: u8,
    pending_copy: Option<String>,
    /// Decompiler line that is linked to the listing selection.
    dline: Option<usize>,
    scroll_decomp: bool,
    /// Graph address under the last right click.
    g_ctx: Option<Addr>,
    dbg: debug_ui::DebugState,
    dock: dock::Docking,
    filters: std::collections::HashMap<LeftTab, String>,
    /// The filter box to focus.
    focus_filter: Option<LeftTab>,
    /// The entries of each list panel and what they were built from.
    lists: std::collections::HashMap<LeftTab, (String, u64, Vec<ListItem>)>,
}

fn save_bmp(path: &str, img: &egui::ColorImage) -> std::io::Result<()> {
    let (w, h) = (img.width(), img.height());
    let row = (w * 3 + 3) & !3;
    let size = 54 + row * h;
    let mut b = Vec::with_capacity(size);
    b.extend_from_slice(b"BM");
    b.extend_from_slice(&(size as u32).to_le_bytes());
    b.extend_from_slice(&[0, 0, 0, 0]);
    b.extend_from_slice(&54u32.to_le_bytes());
    b.extend_from_slice(&40u32.to_le_bytes());
    b.extend_from_slice(&(w as i32).to_le_bytes());
    b.extend_from_slice(&(h as i32).to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&24u16.to_le_bytes());
    b.extend_from_slice(&[0u8; 24]);
    let px = img.pixels();
    for y in (0..h).rev() {
        let start = b.len();
        for x in 0..w {
            let c = px[y * w + x];
            b.extend_from_slice(&[c.b(), c.g(), c.r()]);
        }
        b.resize(start + row, 0);
    }
    std::fs::write(path, b)
}

pub fn run(s: Session) -> rghidra::Result<()> {
    let mut settings = Settings::load();
    settings.add_recent(&s.path);
    settings.save();
    let title = format!("rghidra - {}", s.prog.name);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1400.0, 860.0]).with_min_inner_size([700.0, 400.0]).with_title(&title),
        ..Default::default()
    };
    eframe::run_native(
        &title,
        options,
        Box::new(move |cc| {
            setup_style(&cc.egui_ctx);
            Ok(Box::new(App::new(s, settings)))
        }),
    )
    .map_err(|e| rghidra::Error(format!("GUI error: {}", e)))
}

fn setup_style(ctx: &egui::Context) {
    ctx.all_styles_mut(|st| {
        st.text_styles.insert(egui::TextStyle::Monospace, FontId::monospace(13.0));
        st.text_styles.insert(egui::TextStyle::Body, FontId::proportional(13.5));
        st.text_styles.insert(egui::TextStyle::Button, FontId::proportional(13.5));
        st.spacing.item_spacing = Vec2::new(6.0, 2.0);
    });
    ctx.style_mut_of(egui::Theme::Dark, |st| {
        st.visuals.panel_fill = Color32::from_rgb(0x25, 0x27, 0x2a);
        st.visuals.extreme_bg_color = Color32::from_rgb(0x1e, 0x1f, 0x22);
    });
}

// ------------------------------------------------------------------ model builders

fn tokens(s: &Session, a: Addr) -> Option<(Vec<Tok>, String, u64)> {
    let p = &s.prog;
    let insn = s.an.insns.get(&a).cloned().or_else(|| rghidra::arch::x86::decode(p.memory.bytes_from(a), a, p.arch.is_64()))?;
    let text = insn.format(&|t| s.name(t).map(|n| format!("\u{1}{:x}\u{2}{}\u{3}", t, n)));
    let mut toks = Vec::new();
    let mut rest = text.as_str();
    let mut first = true;
    let push_text = |t: &str, toks: &mut Vec<Tok>, first: &mut bool| {
        if t.is_empty() {
            return;
        }
        if *first {
            *first = false;
            let (m, r) = t.split_at(t.find(' ').unwrap_or(t.len()));
            toks.push(Tok::Mn(m.to_string()));
            let r = r.trim_start();
            if !r.is_empty() {
                toks.push(Tok::Text(r.to_string()));
            }
        } else {
            toks.push(Tok::Text(t.to_string()));
        }
    };
    while let Some(i) = rest.find('\u{1}') {
        push_text(&rest[..i], &mut toks, &mut first);
        let after = &rest[i + 1..];
        let j = after.find('\u{2}').unwrap_or(0);
        let k = after.find('\u{3}').unwrap_or(after.len());
        let target = u64::from_str_radix(&after[..j], 16).unwrap_or(0);
        toks.push(Tok::Link(after[j + 1..k].to_string(), target));
        first = false;
        rest = after.get(k + 1..).unwrap_or("");
    }
    push_text(rest, &mut toks, &mut first);
    let bytes = p.memory.read_bytes(a, insn.len as usize).unwrap_or_default();
    let mut hx: Vec<String> = bytes.iter().take(6).map(|b| format!("{:02x}", b)).collect();
    if bytes.len() > 6 {
        hx.push("..".into());
    }
    Some((toks, hx.join(" "), insn.len as u64))
}

fn xref_short(s: &Session, a: Addr, max: usize) -> (Vec<(Addr, String)>, usize) {
    let Some(xs) = s.an.xrefs_to.get(&a) else { return (vec![], 0) };
    let v = xs
        .iter()
        .take(max)
        .map(|x| {
            let f = s.an.function_containing(x.from).map(|f| format!("{}:", f.name)).unwrap_or_default();
            (x.from, format!("{}{}({})", f, s.prog.format_addr(x.from), x.kind.tag()))
        })
        .collect();
    (v, xs.len())
}

fn insn_row(s: &Session, a: Addr) -> (Row, u64) {
    let (toks, bytes, len) = tokens(s, a).unwrap_or_else(|| {
        let b = s.prog.memory.read_u8(a).unwrap_or(0);
        (vec![Tok::Mn("??".into()), Tok::Text(format!("{:02X}h", b))], format!("{:02x}", b), 1)
    });
    (Row::Insn { addr: a, bytes, toks, comment: s.project.comments.get(&a).cloned(), note: None }, len)
}

fn label_row(s: &Session, a: Addr, name: String) -> Row {
    let (xrefs, nx) = xref_short(s, a, 6);
    Row::Label { addr: a, name, xrefs, nx }
}

fn build_view(s: &Session, a: Addr) -> View {
    let p = &s.prog;
    if let Some(f) = s.an.functions.get(&a).or_else(|| s.an.function_containing(a)) {
        let d = Decompiler::new(&s.prog, &s.an);
        let sig = d.sig_of(f.entry, 0);
        let mut rows = vec![
            Row::Header(";**************************************************************".into()),
            Row::Header(format!(";  FUNCTION  {}", f.name)),
            Row::Header(format!(
                ";  {} param(s), returns {}{}{}",
                sig.nregs + sig.nstack,
                if sig.ret_size == 0 { "void".to_string() } else { format!("{}-byte result", sig.ret_size) },
                if f.thunk.is_some() { ", thunk" } else { "" },
                if f.no_return { ", does not return" } else { "" }
            )),
            Row::Header(";**************************************************************".into()),
        ];
        for b in f.blocks.values() {
            for (i, &ia) in b.insns.iter().enumerate() {
                if i == 0 {
                    if ia == f.entry {
                        rows.push(label_row(s, ia, f.name.clone()));
                    } else if s.an.xrefs_to.contains_key(&ia) || p.symbols.name_at(ia).is_some() {
                        rows.push(label_row(s, ia, s.name(ia).unwrap_or_else(|| format!("LAB_{}", p.format_addr(ia)))));
                    }
                }
                let (mut r, _) = insn_row(s, ia);
                if let (Row::Insn { note, .. }, Some(sw)) = (&mut r, f.switches.get(&ia)) {
                    *note = Some(format!("switch table at {} ({} cases)", p.format_addr(sw.table), sw.targets.len()));
                }
                rows.push(r);
            }
            if matches!(b.kind, BlockEnd::Return | BlockEnd::TailCall(_) | BlockEnd::Halt | BlockEnd::Jump | BlockEnd::Switch | BlockEnd::IndirectJump) {
                rows.push(Row::Sep);
            }
        }
        return View { kind: Kind::Function, entry: f.entry, name: f.name.clone(), rows };
    }
    if p.memory.is_exec(a) {
        let mut rows = vec![Row::Header(format!(";  code at {} (not part of a discovered function)", p.format_addr(a)))];
        let mut cur = a;
        for i in 0..400 {
            if !p.memory.is_mapped(cur) {
                break;
            }
            if i == 0 || s.an.xrefs_to.contains_key(&cur) || p.symbols.name_at(cur).is_some() {
                rows.push(label_row(s, cur, s.name(cur).unwrap_or_else(|| format!("LAB_{}", p.format_addr(cur)))));
            }
            let (r, len) = insn_row(s, cur);
            rows.push(r);
            cur += len;
        }
        return View { kind: Kind::Code, entry: a, name: format!("LAB_{}", p.format_addr(a)), rows };
    }
    // data
    let name = s.name(a).unwrap_or_else(|| format!("DAT_{}", p.format_addr(a)));
    let blk = p.memory.block_at(a).map(|b| b.name.clone()).unwrap_or_else(|| "unmapped".into());
    let mut rows = vec![Row::Header(format!(";  {}   ({})", name, blk))];
    let psz = p.ptr_size() as u64;
    let mut cur = a;
    for _ in 0..400 {
        if !p.memory.is_mapped(cur) {
            break;
        }
        if cur == a {
            rows.push(label_row(s, cur, name.clone()));
        } else if s.an.xrefs_to.contains_key(&cur) || p.symbols.name_at(cur).is_some() {
            rows.push(label_row(s, cur, s.name(cur).unwrap_or_else(|| format!("DAT_{}", p.format_addr(cur)))));
        }
        let ptr = if cur % psz == 0 { p.memory.read_uint(cur, psz as usize) } else { None };
        let (len, toks) = if let Some(st) = s.an.strings.get(&cur) {
            (st.len.max(1), vec![Tok::Mn("ds".into()), Tok::Text(st.quoted())])
        } else if let Some(v) = ptr.filter(|v| *v != 0 && p.memory.is_mapped(*v)) {
            (psz, vec![Tok::Mn("addr".into()), Tok::Link(s.name(v).unwrap_or_else(|| p.format_addr(v)), v)])
        } else if let Some(v) = ptr {
            (psz, vec![Tok::Mn(if psz == 8 { "dq" } else { "dd" }.into()), Tok::Text(format!("0x{:x}", v))])
        } else {
            (1, vec![Tok::Mn("db".into()), Tok::Text(format!("0x{:02x}", p.memory.read_u8(cur).unwrap_or(0)))])
        };
        let bytes = p.memory.read_bytes(cur, len.min(6) as usize).unwrap_or_default();
        let mut hx: Vec<String> = bytes.iter().map(|b| format!("{:02x}", b)).collect();
        if len > 6 {
            hx.push("..".into());
        }
        rows.push(Row::Insn { addr: cur, bytes: hx.join(" "), toks, comment: s.project.comments.get(&cur).cloned(), note: None });
        cur += len;
    }
    View { kind: Kind::Data, entry: a, name, rows }
}

const KEYWORDS: &[&str] = &["if", "else", "while", "do", "for", "return", "switch", "case", "break", "continue", "goto", "default", "sizeof", "true", "false"];

fn is_type(w: &str) -> bool {
    matches!(w, "void" | "char" | "short" | "int" | "long" | "longlong" | "bool" | "float" | "double" | "code" | "unsigned" | "signed")
        || (w.starts_with("undefined") && w[9..].chars().all(|c| c.is_ascii_digit()))
}

fn tokenize_c(s: &Session, code: &str) -> Vec<Vec<(String, CK)>> {
    let mut names: HashMap<String, Option<Addr>> = HashMap::new();
    let mut lines = Vec::new();
    for line in code.lines() {
        let b = line.as_bytes();
        let mut toks: Vec<(String, CK)> = Vec::new();
        let mut i = 0;
        while i < b.len() {
            let c = b[i];
            let start = i;
            let kind;
            if c == b'/' && b.get(i + 1) == Some(&b'*') {
                i = line[i + 2..].find("*/").map(|j| i + 2 + j + 2).unwrap_or(b.len());
                kind = CK::Com;
            } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
                i = b.len();
                kind = CK::Com;
            } else if c == b'"' || c == b'\'' {
                i += 1;
                while i < b.len() && b[i] != c {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i = (i + 1).min(b.len());
                kind = CK::Str;
            } else if c.is_ascii_digit() {
                while i < b.len() && (b[i].is_ascii_alphanumeric()) {
                    i += 1;
                }
                kind = CK::Num;
            } else if c.is_ascii_alphabetic() || c == b'_' {
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                let w = &line[start..i];
                kind = if KEYWORDS.contains(&w) {
                    CK::Kw
                } else if is_type(w) || s.prog.types.contains(w) {
                    CK::Ty
                } else {
                    let a = *names.entry(w.to_string()).or_insert_with(|| s.resolve_name(w));
                    match a {
                        Some(a) if s.an.functions.contains_key(&a) || s.prog.import_at(a).is_some() || w.starts_with("FUN_") => CK::Fn(a),
                        Some(a) => CK::Glob(a),
                        None => CK::Var,
                    }
                };
            } else {
                while i < b.len() && !(b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'"' || b[i] == b'\'' || b[i] == b'/') {
                    i += 1;
                }
                if i == start {
                    i += 1;
                }
                kind = CK::Punct;
            }
            // utf-8 safety: extend to a char boundary
            while i < b.len() && !line.is_char_boundary(i) {
                i += 1;
            }
            toks.push((line[start..i].to_string(), kind));
        }
        lines.push(toks);
    }
    lines
}

fn build_graph(s: &Session, entry: Addr, max_lines: usize) -> Option<Graph> {
    let max_lines = max_lines.max(4);
    let f = s.an.functions.get(&entry)?;
    let p = &s.prog;
    const CW: f32 = 6.6;
    const LH: f32 = 14.0;
    const PAD: f32 = 7.0;
    let addrs: Vec<Addr> = f.blocks.keys().copied().collect();
    let idx: HashMap<Addr, usize> = addrs.iter().enumerate().map(|(i, a)| (*a, i)).collect();
    let mut nodes = Vec::new();
    for b in f.blocks.values() {
        let mut lines: Vec<(Addr, String)> = b.insns.iter().map(|ia| (*ia, format!("{}  {}", p.format_addr(*ia), s.fmt_insn(*ia).unwrap_or_default()))).collect();
        if lines.len() > max_lines {
            let last = lines.pop().unwrap();
            lines.truncate(max_lines - 2);
            lines.push((0, "...".into()));
            lines.push(last);
        }
        let label = if b.start == f.entry { f.name.clone() } else { s.name(b.start).unwrap_or_else(|| format!("LAB_{}", p.format_addr(b.start))) };
        let chars = lines.iter().map(|l| l.1.chars().count()).max().unwrap_or(0).max(label.len() + 1).min(90);
        let size = Vec2::new(chars as f32 * CW + PAD * 2.0, (lines.len() + 1) as f32 * LH + PAD * 2.0);
        nodes.push(GNode { label, lines, pos: Pos2::ZERO, size });
    }
    let succs: Vec<Vec<(usize, fn() -> Color32)>> = f
        .blocks
        .values()
        .map(|b| {
            b.succs
                .iter()
                .enumerate()
                .filter_map(|(i, t)| {
                    let c = match b.kind {
                        BlockEnd::CondJump if b.succs.len() == 2 => {
                            if i == 0 {
                                C_ERR
                            } else {
                                C_TRUE
                            }
                        }
                        BlockEnd::Switch => C_SWITCH,
                        _ => C_MN,
                    };
                    idx.get(t).map(|j| (*j, c))
                })
                .collect()
        })
        .collect();
    let n = nodes.len();
    let mut preds: Vec<Vec<usize>> = vec![vec![]; n];
    for (i, ss) in succs.iter().enumerate() {
        for (j, _) in ss {
            preds[*j].push(i);
        }
    }
    // DFS: back edges + reverse postorder
    let mut state = vec![0u8; n];
    let mut post = Vec::new();
    let mut back: HashSet<(usize, usize)> = HashSet::new();
    let entry_idx = idx[&f.entry];
    let mut roots = vec![entry_idx];
    roots.extend(0..n);
    for r in roots {
        if state[r] != 0 {
            continue;
        }
        let mut st = vec![(r, 0usize)];
        state[r] = 1;
        while let Some(&mut (v, ref mut k)) = st.last_mut() {
            if *k < succs[v].len() {
                let t = succs[v][*k].0;
                *k += 1;
                if state[t] == 0 {
                    state[t] = 1;
                    st.push((t, 0));
                } else if state[t] == 1 {
                    back.insert((v, t));
                }
            } else {
                state[v] = 2;
                post.push(v);
                st.pop();
            }
        }
    }
    post.reverse();
    let mut layer = vec![0usize; n];
    for &v in &post {
        for &pr in &preds[v] {
            if !back.contains(&(pr, v)) {
                layer[v] = layer[v].max(layer[pr] + 1);
            }
        }
    }
    let nl = layer.iter().max().map(|m| m + 1).unwrap_or(0);
    let mut rows: Vec<Vec<usize>> = vec![vec![]; nl];
    for &v in &post {
        rows[layer[v]].push(v);
    }
    let (gx, gy) = (40.0f32, 56.0f32);
    let mut cx = vec![0f32; n];
    let mut y = 20.0;
    for (li, row) in rows.iter_mut().enumerate() {
        if li > 0 {
            let bc = |v: usize| {
                let ps: Vec<f32> = preds[v].iter().filter(|p| layer[**p] < li).map(|p| cx[*p]).collect();
                if ps.is_empty() {
                    0.0
                } else {
                    ps.iter().sum::<f32>() / ps.len() as f32
                }
            };
            row.sort_by(|a, b| bc(*a).partial_cmp(&bc(*b)).unwrap_or(std::cmp::Ordering::Equal));
        }
        let total: f32 = row.iter().map(|v| nodes[*v].size.x).sum::<f32>() + gx * (row.len().saturating_sub(1)) as f32;
        let mut x = -total / 2.0;
        if li > 0 && row.len() == 1 {
            let v = row[0];
            let ps: Vec<f32> = preds[v].iter().filter(|p| layer[**p] < li).map(|p| cx[*p]).collect();
            if !ps.is_empty() {
                x = ps.iter().sum::<f32>() / ps.len() as f32 - nodes[v].size.x / 2.0;
            }
        }
        let mut hmax = 0f32;
        for &v in row.iter() {
            nodes[v].pos = Pos2::new(x, y);
            cx[v] = x + nodes[v].size.x / 2.0;
            x += nodes[v].size.x + gx;
            hmax = hmax.max(nodes[v].size.y);
        }
        y += hmax + gy;
    }
    let mut edges = Vec::new();
    for (i, ss) in succs.iter().enumerate() {
        for (k, (j, c)) in ss.iter().enumerate() {
            edges.push(GEdge { from: i, to: *j, color: *c, back: back.contains(&(i, *j)) || nodes[*j].pos.y <= nodes[i].pos.y, k, n: ss.len() });
        }
    }
    let mut bounds = Rect::NOTHING;
    for nd in &nodes {
        bounds = bounds.union(Rect::from_min_size(nd.pos, nd.size));
    }
    Some(Graph { entry: f.entry, nodes, edges, bounds: bounds.expand(60.0), entry_idx })
}

// ------------------------------------------------------------------ app

impl App {
    fn new(s: Session, settings: Settings) -> Self {
        let mut app = App {
            s,
            script: Default::default(),
            edit: None,
            focus_pane: None,
            keyed: false,
            seen_at: [(0.0, 0.0); 3],
            analyzers: Default::default(),
            dock: dock::Docking::load(),
            filters: Default::default(),
            focus_filter: None,
            lists: Default::default(),
            view: None,
            cur: None,
            sel: None,
            history: Vec::new(),
            hpos: 0,
            decomp: None,
            graph: None,
            g_pan: Vec2::ZERO,
            g_zoom: 1.0,
            g_reset: true,
            pcode: None,
            refs: (None, String::new(), Vec::new()),
            search: None,
            hl: None,
            scroll_listing: false,
            scroll_hex: false,
            status: ("ready".into(), false),
            goto_text: String::new(),
            dialog: None,
            generation: 0,
            last_search: String::new(),
            shot: std::env::var("RG_SCREENSHOT").ok().map(|p| (p, 0)),
            settings,
            applied: false,
            show_status: true,
            range: None,
            anchor: None,
            popup: None,
            fullscreen: false,
            export_job: None,
            pending_title: None,
            last_text: String::new(),
            settings_tab: 0,
            pending_copy: None,
            dline: None,
            scroll_decomp: false,
            g_ctx: None,
            dbg: Default::default(),
        };
        match std::env::var("RG_TAB").as_deref() {
            Ok("classes") => app.dock.show(dock::Pane::List(LeftTab::Classes)),
            Ok("graph") => app.dock.show(dock::Pane::Code(CenterTab::Graph)),
            Ok("pcode") => app.dock.show(dock::Pane::Code(CenterTab::Pcode)),
            Ok("bytes") => app.dock.show(dock::Pane::Code(CenterTab::Bytes)),
            _ => {}
        }
        let start = app.s.prog.entry.or_else(|| app.s.an.functions.keys().next().copied());
        if let Some(a) = start {
            app.go(a, true);
        }
        if let Ok(g) = std::env::var("RG_GOTO") {
            app.go_str(&g);
        }
        app
    }

    fn set_status(&mut self, m: impl Into<String>, err: bool) {
        self.status = (m.into(), err);
    }

    fn go(&mut self, a: Addr, push: bool) {
        // a jump centres its target; only a move by key keeps the view still
        if push {
            self.keyed = false;
        }
        if !self.s.prog.memory.is_mapped(a) {
            self.set_status(format!("{} is not mapped", self.s.prog.format_addr(a)), true);
            return;
        }
        let v = build_view(&self.s, a);
        if push {
            self.history.truncate(if self.history.is_empty() { 0 } else { self.hpos + 1 });
            if self.history.last() != Some(&a) {
                self.history.push(a);
            }
            self.hpos = self.history.len() - 1;
        }
        let same_func = self.view.as_ref().map(|o| o.kind == Kind::Function && v.kind == Kind::Function && o.entry == v.entry).unwrap_or(false);
        if v.kind == Kind::Function {
            if !same_func {
                self.decompile(v.entry);
                self.graph = None;
                self.pcode = None;
                self.g_reset = true;
            }
        } else {
            self.decomp = None;
            self.graph = None;
            self.pcode = None;
        }
        self.set_status(
            match v.kind {
                Kind::Function => format!("{} @ {}", v.name, self.s.prog.format_addr(v.entry)),
                Kind::Code => format!("code at {}", self.s.prog.format_addr(a)),
                Kind::Data => format!("data at {}", self.s.prog.format_addr(a)),
            },
            false,
        );
        self.view = Some(v);
        self.cur = Some(a);
        self.select(a);
        self.scroll_listing = true;
        self.scroll_hex = true;
    }

    fn go_str(&mut self, t: &str) {
        match self.s.resolve(t) {
            Some(a) => self.go(a, true),
            None => self.set_status(format!("unknown address or name: {}", t), true),
        }
    }

    fn select(&mut self, a: Addr) {
        self.sel = Some(a);
        self.load_refs(a);
        self.sync_decomp();
    }

    /// Link the listing selection to the decompiler line it came from.
    fn sync_decomp(&mut self) {
        self.dline = None;
        let (Some(sel), Some(Ok(d))) = (self.sel, &self.decomp) else { return };
        if let Some(i) = d.addrs.iter().position(|a| a.contains(&sel)) {
            self.dline = Some(i);
            self.scroll_decomp = true;
        }
    }

    /// Instructions behind the linked decompiler line.
    fn linked(&self) -> Vec<Addr> {
        match (self.dline, &self.decomp) {
            (Some(i), Some(Ok(d))) => d.addrs.get(i).cloned().unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    fn decompile(&mut self, entry: Addr) {
        let d = Decompiler::new(&self.s.prog, &self.s.an);
        let t = std::time::Instant::now();
        self.decomp = Some(match d.decompile_full(entry) {
            Ok(out) => {
                let ms = t.elapsed().as_secs_f64() * 1000.0;
                let lines = tokenize_c(&self.s, &out.code);
                let mut addrs = out.lines;
                addrs.resize(lines.len(), Vec::new());
                Ok(Decomp { entry, name: self.s.an.functions[&entry].name.clone(), lines, addrs, vars: out.vars, autos: out.autos, places: out.places, ms })
            }
            Err(e) => Err(e.0),
        });
        self.dline = None;
    }

    fn load_refs(&mut self, a: Addr) {
        let s = &self.s;
        let rows = s
            .an
            .xrefs_to
            .get(&a)
            .map(|xs| {
                xs.iter()
                    .map(|x| RefRow {
                        from: x.from,
                        kind: match x.kind {
                            XrefKind::Call => "CALL",
                            XrefKind::Jump => "JUMP",
                            XrefKind::CondJump => "COND",
                            XrefKind::Read => "READ",
                            XrefKind::Write => "WRITE",
                            XrefKind::Data => "DATA",
                        },
                        func: s.an.function_containing(x.from).map(|f| f.name.clone()).unwrap_or_default(),
                        text: s.fmt_insn(x.from).unwrap_or_default(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let name = s.name(a).unwrap_or_else(|| s.prog.format_addr(a));
        self.refs = (Some(a), name, rows);
    }

    fn back(&mut self) {
        if self.hpos > 0 {
            self.hpos -= 1;
            let a = self.history[self.hpos];
            self.go(a, false);
        }
    }

    fn fwd(&mut self) {
        if self.hpos + 1 < self.history.len() {
            self.hpos += 1;
            let a = self.history[self.hpos];
            self.go(a, false);
        }
    }

    fn refresh_after_edit(&mut self) {
        self.generation += 1;
        self.lists.clear();
        self.analyzers.outdated();
        let cur = self.cur;
        let sel = self.sel;
        self.view = None;
        self.decomp = None;
        if let Some(c) = cur {
            self.go(c, false);
        }
        if let Some(s) = sel {
            self.select(s);
        }
    }

    fn current_name(&self, a: Addr) -> String {
        if let Some(f) = self.s.an.functions.get(&a) {
            return f.name.clone();
        }
        self.s.name(a).unwrap_or_default()
    }

    fn open_rename(&mut self, a: Option<Addr>) {
        match a.or(self.sel) {
            Some(a) => self.dialog = Some(Dialog { kind: DialogKind::Rename(a), text: self.current_name(a), first: true, err: String::new() }),
            None => self.set_status("select an address first", true),
        }
    }

    fn open_comment(&mut self) {
        match self.sel {
            Some(a) => {
                let t = self.s.project.comments.get(&a).cloned().unwrap_or_default();
                self.dialog = Some(Dialog { kind: DialogKind::Comment(a), text: t, first: true, err: String::new() });
            }
            None => self.set_status("select an instruction first", true),
        }
    }

    fn proto_text(&self, a: Addr) -> String {
        let name = self.current_name(a);
        let p = &self.s.prog;
        if let Some(pr) = p.proto_at(a) {
            return p.types.proto_to_c(&name, pr);
        }
        let sig = Decompiler::new(p, &self.s.an).sig_of(a, 0);
        let ty = |n: u8| match n {
            1 => "char",
            2 => "short",
            4 => "int",
            _ => "long long",
        };
        let params: Vec<String> = (0..sig.nregs + sig.nstack).map(|i| format!("{} param_{}", ty(p.ptr_size()), i + 1)).collect();
        let ret = if sig.ret_size == 0 { "void" } else { ty(sig.ret_size) };
        format!("{} {}({});", ret, name, if params.is_empty() { "void".to_string() } else { params.join(", ") })
    }

    fn type_text(&self, name: &str) -> String {
        self.s.prog.types.to_c(name)
    }

    fn apply_act(&mut self, act: Act) {
        match act {
            Act::Go(a) => self.go(a, true),
            Act::Rename(a) => self.open_rename(Some(a)),
            Act::Comment(a) => {
                self.select(a);
                self.open_comment();
            }
            Act::Xrefs(a) => {
                self.select(a);
                self.dock.show(dock::Pane::Bottom(BottomTab::Refs));
            }
            Act::CopyText(t) => {
                self.pending_copy = Some(t);
                self.set_status("copied", false);
            }
            Act::CopyInsn(a) => {
                let t = self.s.fmt_insn(a).unwrap_or_default();
                self.pending_copy = Some(t);
                self.set_status("copied", false);
            }
            Act::EditProto(a) => {
                let text = self.proto_text(a);
                self.dialog = Some(Dialog { kind: DialogKind::EditProto(a), text, first: true, err: String::new() });
            }
            Act::ClearProto(a) => {
                self.s.project.set_proto(a, None);
                self.commit_edit("signature reset");
            }
            Act::SetData(a) => {
                let text = self.s.project.data.get(&a).cloned().unwrap_or_else(|| self.s.prog.data_types.get(&a).map(|t| self.s.prog.types.type_name(t)).unwrap_or_default());
                self.dialog = Some(Dialog { kind: DialogKind::SetData(a), text, first: true, err: String::new() });
            }
            Act::RenameVar(shown) => {
                let Some(Ok(d)) = &self.decomp else { return };
                let auto = d.autos.get(&shown).cloned().unwrap_or_else(|| shown.clone());
                self.dialog = Some(Dialog { kind: DialogKind::RenameVar { func: d.entry, auto }, text: shown, first: true, err: String::new() });
            }
            Act::RetypeVar(shown) => {
                let Some(Ok(d)) = &self.decomp else { return };
                let auto = d.autos.get(&shown).cloned().unwrap_or_else(|| shown.clone());
                let text = d.vars.iter().find(|v| v.0 == shown).map(|v| v.1.clone()).unwrap_or_default();
                self.dialog = Some(Dialog { kind: DialogKind::RetypeVar { func: d.entry, auto, name: shown }, text, first: true, err: String::new() });
            }
            Act::Breakpoint(a) => self.toggle_breakpoint(a),
            Act::Assemble(a) => self.open_assemble(Some(a)),
            Act::PatchBytes(a) => self.open_patch_bytes(Some(a)),
            Act::Nop(a) => self.nop_out(a),
            Act::Revert(a) => self.revert_patch(a),
            Act::Hook(a) => self.open_hook(Some(a)),
            Act::Redirect(name) => self.open_import(DialogKind::Redirect(name)),
            Act::Reimport(name) => self.open_import(DialogKind::Reimport(name)),
            Act::Restore(name) => self.restore_import(&name),
            Act::RunTo(a) => self.debug_run_to(a),
            Act::DecompLine(i) => {
                let first = match &self.decomp {
                    Some(Ok(d)) => d.addrs.get(i).and_then(|a| a.first().copied()),
                    _ => None,
                };
                if let Some(a) = first {
                    self.anchor = Some(a);
                    self.range = None;
                    self.select(a);
                    self.scroll_listing = true;
                }
                self.dline = Some(i);
                self.scroll_decomp = false;
            }
            Act::NewType => {
                let text = "struct new_type {\n    int field_0;\n    int field_4;\n};".to_string();
                self.dialog = Some(Dialog { kind: DialogKind::EditType(None), text, first: true, err: String::new() });
            }
            Act::EditType(n) => {
                let text = self.type_text(&n);
                self.dialog = Some(Dialog { kind: DialogKind::EditType(Some(n)), text, first: true, err: String::new() });
            }
            Act::DeleteType(n) => {
                self.s.project.remove_type(&n);
                self.commit_edit("type removed");
            }
        }
    }

    /// Save the project, re-apply it to the program and redraw.
    fn commit_edit(&mut self, msg: &str) {
        match self.s.commit() {
            Ok(()) => {
                self.refresh_after_edit();
                let w = self.s.warnings.first().cloned();
                match w {
                    Some(w) => self.set_status(format!("{} (warning: {})", msg, w), true),
                    None => self.set_status(msg.to_string(), false),
                }
            }
            Err(e) => self.set_status(e.0, true),
        }
    }

    fn validate_dialog(&self, d: &Dialog) -> Result<(), String> {
        let db = &self.s.prog.types;
        let t = d.text.trim();
        match &d.kind {
            DialogKind::RetypeVar { .. } | DialogKind::SetData(_) => {
                if !t.is_empty() {
                    db.parse_type(t)?;
                }
                Ok(())
            }
            DialogKind::EditProto(_) => {
                if !t.is_empty() {
                    db.parse_proto(t)?;
                }
                Ok(())
            }
            DialogKind::EditType(_) => {
                let mut scratch = db.clone();
                if scratch.parse_decls(t)?.is_empty() {
                    return Err("no type is declared".into());
                }
                Ok(())
            }
            DialogKind::RenameVar { .. } => {
                if t.is_empty() || !t.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    return Err("a variable name is a single identifier".into());
                }
                Ok(())
            }
            DialogKind::Assemble(a) => rghidra::patch::assemble(&self.s.prog, &self.s.an, *a, t).map(|_| ()),
            DialogKind::PatchBytes(_) => Self::parse_bytes(t).map(|_| ()),
            DialogKind::Redirect(name) => rghidra::patch::redirect_import(&self.s.prog, &self.s.an, &self.s.project.patches, name, t).map(|_| ()),
            DialogKind::Reimport(name) => {
                let mut words = t.split_whitespace();
                rghidra::patch::reimport(&self.s.prog, &self.s.an, &self.s.project.patches, name, words.next().unwrap_or(""), words.next()).map(|_| ())
            }
            DialogKind::Hook(a) => rghidra::patch::hook(&self.s.prog, &self.s.an, &self.s.project.patches, *a, t).map(|_| ()),
            _ => Ok(()),
        }
    }

    fn open_search(&mut self) {
        self.dialog = Some(Dialog { kind: DialogKind::Search, text: self.last_search.clone(), first: true, err: String::new() });
    }

    fn submit_dialog(&mut self, d: Dialog) {
        let text = d.text.trim().to_string();
        match d.kind {
            DialogKind::RenameVar { func, auto } => {
                let ty = self.s.project.vars.get(&(func, auto.clone())).map(|v| v.1.clone()).unwrap_or_default();
                self.s.project.set_var(func, &auto, if text == auto { "" } else { &text }, &ty);
                self.commit_edit("variable renamed");
            }
            DialogKind::RetypeVar { func, auto, name } => {
                let nm = self.s.project.vars.get(&(func, auto.clone())).map(|v| v.0.clone()).unwrap_or_default();
                let _ = name;
                self.s.project.set_var(func, &auto, &nm, &text);
                self.commit_edit("variable type changed");
            }
            DialogKind::EditProto(a) => {
                self.s.project.set_proto(a, if text.is_empty() { None } else { Some(&text) });
                self.commit_edit("signature saved");
            }
            DialogKind::SetData(a) => {
                self.s.project.set_data(a, if text.is_empty() { None } else { Some(&text) });
                self.commit_edit("data type saved");
            }
            DialogKind::EditType(orig) => {
                let mut scratch = self.s.prog.types.clone();
                let names = scratch.parse_decls(&text).unwrap_or_default();
                if let Some(first) = names.first() {
                    if let Some(o) = orig.filter(|o| o != first) {
                        self.s.project.remove_type(&o);
                    }
                    self.s.project.set_type(first, &text);
                    self.commit_edit(&format!("type {} saved", first));
                }
            }
            DialogKind::Assemble(a) => {
                if text != self.asm_text(a) {
                    let done = self.s.patch_asm(a, &text);
                    self.patched(a, done);
                }
            }
            DialogKind::PatchBytes(a) => {
                let done = Self::parse_bytes(&text).and_then(|b| self.s.patch_bytes(a, &b).map(|_| b.len()));
                self.patched(a, done);
            }
            DialogKind::Hook(a) => self.apply_hook(a, &text),
            DialogKind::Redirect(name) => self.apply_redirect(&name, &text),
            DialogKind::Reimport(name) => self.apply_reimport(&name, &text),
            kind => self.submit_simple(Dialog { kind, text: d.text, first: d.first, err: d.err }),
        }
    }

    fn submit_simple(&mut self, d: Dialog) {
        match d.kind {
            DialogKind::RenameVar { .. } | DialogKind::RetypeVar { .. } | DialogKind::EditProto(_) | DialogKind::SetData(_) | DialogKind::EditType(_) | DialogKind::Assemble(_) | DialogKind::PatchBytes(_) | DialogKind::Hook(_) | DialogKind::Redirect(_) | DialogKind::Reimport(_) => {}
            DialogKind::Rename(a) => {
                let n = d.text.trim().to_string();
                if n.is_empty() {
                    return;
                }
                match self.s.rename(a, &n) {
                    Ok(()) => {
                        self.refresh_after_edit();
                        self.set_status(format!("renamed {} to {}", self.s.prog.format_addr(a), n), false);
                    }
                    Err(e) => self.set_status(e.0, true),
                }
            }
            DialogKind::Comment(a) => match self.s.comment(a, d.text.trim()) {
                Ok(()) => {
                    self.refresh_after_edit();
                    self.select(a);
                    self.set_status("comment saved", false);
                }
                Err(e) => self.set_status(e.0, true),
            },
            DialogKind::SearchText => {
                self.last_text = d.text.clone();
                let q = d.text.trim().to_lowercase();
                if q.is_empty() {
                    return;
                }
                let mut rows = Vec::new();
                let mut total = 0;
                for a in self.s.an.insns.keys() {
                    let t = self.s.fmt_insn(*a).unwrap_or_default();
                    if t.to_lowercase().contains(&q) {
                        total += 1;
                        if rows.len() < 5000 {
                            rows.push((*a, self.s.an.function_containing(*a).map(|f| f.name.clone()).unwrap_or_default(), t));
                        }
                    }
                }
                self.set_status(format!("{} instruction(s) contain \"{}\"", total, d.text.trim()), false);
                self.search = Some(SearchRes { title: format!("instructions containing \"{}\"", d.text.trim()), total, cols: ["Address", "Function", "Instruction"], rows, pos: None });
                self.dock.show(dock::Pane::Bottom(BottomTab::Search));
            }
            DialogKind::Search => {
                self.last_search = d.text.clone();
                match parse_pattern(&d.text) {
                    Ok(pat) => {
                        let hits = self.s.prog.memory.search(&pat);
                        let rows = hits
                            .iter()
                            .take(1000)
                            .map(|h| {
                                (
                                    *h,
                                    self.s.prog.memory.block_at(*h).map(|b| b.name.clone()).unwrap_or_default(),
                                    self.s.an.function_containing(*h).map(|f| f.name.clone()).unwrap_or_default(),
                                )
                            })
                            .collect();
                        self.set_status(format!("{} match(es)", hits.len()), false);
                        self.search = Some(SearchRes { title: format!("memory pattern {}", d.text.trim()), total: hits.len(), cols: ["Address", "Block", "Function"], rows, pos: None });
                        self.dock.show(dock::Pane::Bottom(BottomTab::Search));
                    }
                    Err(e) => self.set_status(e, true),
                }
            }
        }
    }

    fn rebuild_list(&mut self, tab: LeftTab) {
        let f = self.filters.get(&tab).map(|f| f.to_lowercase()).unwrap_or_default();
        if self.lists.get(&tab).is_some_and(|l| l.0 == f && l.1 == self.generation) {
            return;
        }
        let s = &self.s;
        let p = &s.prog;
        let m = |name: &str, a: Addr| f.is_empty() || name.to_lowercase().contains(&f) || format!("{:x}", a).contains(&f);
        let mut v = Vec::new();
        match tab {
            LeftTab::Functions => {
                for x in s.an.functions.values() {
                    if m(&x.name, x.entry) {
                        let mut meta = format!("{}", x.size());
                        if x.thunk.is_some() {
                            meta = format!("thunk {}", meta);
                        }
                        if x.no_return {
                            meta = format!("noret {}", meta);
                        }
                        v.push(ListItem { addr: x.entry, name: x.name.clone(), meta, color: C_FN });
                    }
                }
            }
            LeftTab::Strings => {
                for x in s.an.strings.values() {
                    if m(&x.value, x.addr) {
                        let refs = s.an.xrefs_to.get(&x.addr).map(|r| r.len()).unwrap_or(0);
                        v.push(ListItem { addr: x.addr, name: x.quoted(), meta: if refs > 0 { format!("{} ref", refs) } else { String::new() }, color: C_STR });
                    }
                }
            }
            LeftTab::Imports => {
                for i in &p.imports {
                    if m(&format!("{} {}", i.name, i.library), i.ext_addr) {
                        v.push(ListItem { addr: i.ext_addr, name: i.name.clone(), meta: i.library.clone(), color: C_FN });
                    }
                }
            }
            LeftTab::Exports => {
                for e in &p.exports {
                    if m(&e.name, e.addr) {
                        v.push(ListItem { addr: e.addr, name: e.name.clone(), meta: e.ordinal.map(|o| format!("#{}", o)).unwrap_or_default(), color: C_FN });
                    }
                }
            }
            LeftTab::Symbols => {
                for x in p.symbols.iter() {
                    if m(&x.name, x.addr) {
                        v.push(ListItem { addr: x.addr, name: x.name.clone(), meta: format!("{:?}{}", x.kind, if x.user { "*" } else { "" }), color: C_TEXT });
                    }
                }
            }
            LeftTab::Types => {
                for (name, def) in p.types.user_types() {
                    if m(name, 0) {
                        let size = p.types.size_of(&rghidra::types::Type::Named(name.clone()));
                        let kind = match def {
                            TypeDef::Struct { union: true, .. } => "union",
                            TypeDef::Struct { .. } => "struct",
                            TypeDef::Enum { .. } => "enum",
                            TypeDef::Alias(_) => "typedef",
                        };
                        let own = s.project.types.iter().any(|t| &t.0 == name);
                        v.push(ListItem { addr: 0, name: name.clone(), meta: format!("{} {:#x}{}", kind, size, if own { " *" } else { "" }), color: C_TYPE });
                    }
                }
            }
            LeftTab::Classes => {
                for c in &p.classes {
                    let methods: Vec<(usize, Addr, String)> = c.vtables.iter().flat_map(|t| t.methods.iter().enumerate()).map(|(i, &a)| (i, a, s.name(a).unwrap_or_default())).collect();
                    let whole = m(&c.name, 0);
                    if !whole && !methods.iter().any(|x| m(&x.2, x.1)) {
                        continue;
                    }
                    let name = if c.bases.is_empty() { c.name.clone() } else { format!("{} : {}", c.name, c.bases.join(", ")) };
                    let table = c.vtables.first().map(|t| t.addr).unwrap_or(c.type_info);
                    v.push(ListItem { addr: table, name, meta: "class".into(), color: C_TYPE });
                    for (i, a, name) in methods {
                        if whole || m(&name, a) {
                            // the class's own methods without its name, inherited ones in full
                            let name = name.strip_prefix(&c.name).and_then(|n| n.strip_prefix("::")).unwrap_or(&name);
                            v.push(ListItem { addr: a, name: format!("  [{}] {}", i, name), meta: String::new(), color: C_FN });
                        }
                    }
                }
            }
            LeftTab::Memory => {
                for b in p.memory.blocks() {
                    if m(&b.name, b.start) {
                        v.push(ListItem { addr: b.start, name: b.name.clone(), meta: format!("{} {:x}", b.perms(), b.size), color: C_TEXT });
                    }
                }
            }
        }
        self.lists.insert(tab, (f, self.generation, v));
    }

    // -------------------------------------------------------------- panels

    fn toolbar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_centered(|ui| {
            ui.label(RichText::new("rghidra").strong().color(C_LABEL()));
            ui.label(
                RichText::new(format!(
                    "{}  ·  {:?} {}  ·  {} functions",
                    self.s.prog.name,
                    self.s.prog.format,
                    self.s.prog.arch.name(),
                    self.s.an.functions.len()
                ))
                .color(C_DIM()),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Search").on_hover_text("Search memory (S)").clicked() {
                    self.open_search();
                }
                if ui.button("Xrefs").on_hover_text("References to the selected address (X)").clicked() {
                    self.dock.show(dock::Pane::Bottom(BottomTab::Refs));
                }
                if ui.button("Comment").on_hover_text("Comment on the selected instruction (;)").clicked() {
                    self.open_comment();
                }
                if ui.button("Rename").on_hover_text("Rename the selected address (L)").clicked() {
                    self.open_rename(None);
                }
                let r = ui.add(egui::TextEdit::singleline(&mut self.goto_text).hint_text("Go to address or name (G)").desired_width(230.0).font(egui::TextStyle::Monospace));
                if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    let t = self.goto_text.trim().to_string();
                    if !t.is_empty() {
                        self.go_str(&t);
                    }
                }
                if ui.ctx().memory(|m| m.has_focus(r.id)) == false && ui.ctx().data(|d| d.get_temp::<bool>(egui::Id::unique("focus_goto"))).unwrap_or(false) {
                    r.request_focus();
                    ui.ctx().data_mut(|d| d.insert_temp(egui::Id::unique("focus_goto"), false));
                }
                if ui.add_enabled(self.hpos + 1 < self.history.len(), egui::Button::new("▶")).on_hover_text("Forward (Alt+Right)").clicked() {
                    self.fwd();
                }
                if ui.add_enabled(self.hpos > 0, egui::Button::new("◀")).on_hover_text("Back (Alt+Left)").clicked() {
                    self.back();
                }
            });
        });
    }

    fn list_panel(&mut self, ui: &mut egui::Ui, tab: LeftTab) {
        let mut act: Option<Act> = None;
        if tab == LeftTab::Types && ui.button("New type…").clicked() {
            act = Some(Act::NewType);
        }
        let filter = self.filters.entry(tab).or_default();
        let fr = ui.add(egui::TextEdit::singleline(filter).id_salt(("filter", tab)).hint_text("Filter…").desired_width(f32::INFINITY));
        if self.focus_filter == Some(tab) {
            self.focus_filter = None;
            fr.request_focus();
        }
        ui.separator();
        self.rebuild_list(tab);
        let Some((built_from, generation, list)) = self.lists.remove(&tab) else { return };
        let h = ui.text_style_height(&egui::TextStyle::Monospace);
        let cur_entry = self.view.as_ref().map(|v| v.entry);
        let mut clicked = None;
        let fmt = |a: Addr| self.s.prog.format_addr(a);
        let funcs = &self.s.an.functions;
        let user_types: HashSet<&str> = self.s.project.types.iter().map(|t| t.0.as_str()).collect();
        egui::ScrollArea::vertical().auto_shrink([false, false]).id_salt(("list", tab)).show_rows(ui, h, list.len(), |ui, range| {
            for it in &list[range] {
                if tab == LeftTab::Types {
                    ui.horizontal(|ui| {
                        let mw = meta_width(ui, &it.meta);
                        let r = ui
                            .scope(|ui| {
                                ui.set_max_width((ui.available_width() - mw).max(30.0));
                                ui.add(egui::Label::new(mono(&it.name, (it.color)())).truncate().sense(Sense::click()).selectable(false))
                            })
                            .inner;
                        if r.clicked() {
                            act = Some(Act::EditType(it.name.clone()));
                        }
                        r.context_menu(|ui| {
                            if ui.button("Edit…").clicked() {
                                act = Some(Act::EditType(it.name.clone()));
                                ui.close();
                            }
                            if ui.button("Copy C declaration").clicked() {
                                act = Some(Act::CopyText(self.s.prog.types.to_c(&it.name)));
                                ui.close();
                            }
                            if user_types.contains(it.name.as_str()) && ui.button("Delete (project type)").clicked() {
                                act = Some(Act::DeleteType(it.name.clone()));
                                ui.close();
                            }
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(mono(&it.meta, C_DIM()));
                        });
                    });
                    continue;
                }
                let selected = cur_entry == Some(it.addr);
                ui.horizontal(|ui| {
                    let r = ui.add(
                        egui::Button::selectable(selected, RichText::new(format!("{}  ", fmt(it.addr))).monospace().color(C_ADDR()))
                            .frame_when_inactive(false),
                    );
                    let mw = meta_width(ui, &it.meta);
                    let r2 = ui
                        .scope(|ui| {
                            ui.set_max_width((ui.available_width() - mw).max(30.0));
                            ui.add(egui::Label::new(mono(&it.name, (it.color)())).truncate().sense(Sense::click()).selectable(false))
                        })
                        .inner;
                    if r.clicked() || r2.clicked() {
                        clicked = Some(it.addr);
                    }
                    let is_func = funcs.contains_key(&it.addr);
                    r2.context_menu(|ui| {
                        if ui.button("Go to").clicked() {
                            act = Some(Act::Go(it.addr));
                            ui.close();
                        }
                        if ui.button("Rename…").clicked() {
                            act = Some(Act::Rename(it.addr));
                            ui.close();
                        }
                        if ui.button("Cross references").clicked() {
                            act = Some(Act::Xrefs(it.addr));
                            ui.close();
                        }
                        if is_func && ui.button("Edit signature…").clicked() {
                            act = Some(Act::EditProto(it.addr));
                            ui.close();
                        }
                        if tab == LeftTab::Imports {
                            ui.separator();
                            let full = format!("{}!{}", it.meta, it.name);
                            if ui.button("Replace with own code…").clicked() {
                                act = Some(Act::Redirect(it.name.clone()));
                                ui.close();
                            }
                            if ui.button("Take from another DLL…").clicked() {
                                act = Some(Act::Reimport(if it.meta.is_empty() { it.name.clone() } else { full }));
                                ui.close();
                            }
                            if ui.button("Restore import").clicked() {
                                act = Some(Act::Restore(it.name.clone()));
                                ui.close();
                            }
                        }
                        ui.separator();
                        if ui.button("Copy name").clicked() {
                            act = Some(Act::CopyText(it.name.clone()));
                            ui.close();
                        }
                        if ui.button("Copy address").clicked() {
                            act = Some(Act::CopyText(fmt(it.addr)));
                            ui.close();
                        }
                    });
                    if !it.meta.is_empty() {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(mono(&it.meta, C_DIM()));
                        });
                    }
                });
            }
        });
        self.lists.insert(tab, (built_from, generation, list));
        if let Some(a) = clicked {
            self.go(a, true);
        }
        if let Some(a) = act {
            self.apply_act(a);
        }
    }

    fn listing(&mut self, ui: &mut egui::Ui) {
        let Some(v) = &self.view else {
            ui.label(RichText::new("Select a function on the left, or press G to go to an address.").italics().color(C_DIM()));
            return;
        };
        let h = ui.text_style_height(&egui::TextStyle::Monospace);
        let spacing = ui.spacing().item_spacing.y;
        let mut area = egui::ScrollArea::both().auto_shrink([false, false]).id_salt(("listing", v.entry));
        if self.scroll_listing {
            self.scroll_listing = false;
            if let Some(sel) = self.sel {
                if let Some(i) = v.rows.iter().position(|r| matches!(r, Row::Insn { addr, .. } if *addr == sel)) {
                    let off = keys::scroll_for(self.seen_at[0], i as f32 * (h + spacing), h, ui.available_height(), self.keyed);
                    area = area.vertical_scroll_offset(off);
                }
            }
        }
        let fmt = |a: Addr| self.s.prog.format_addr(a);
        let sel = self.sel;
        let sel_range = self.range;
        let linked = self.linked();
        let pc = self.current_pc();
        let breakpoints = &self.s.project.breakpoints;
        let funcs = &self.s.an.functions;
        let mut act: Option<Act> = None;
        let show_bytes = self.settings.show_bytes;
        let show_xrefs = self.settings.show_xrefs;
        let mut nav = None;
        let mut select = None;
        macro_rules! cm {
            ($r:expr, $a:expr) => {
                if $r.secondary_clicked() {
                    select = Some($a);
                }
                $r.context_menu(|ui| insn_menu(ui, $a, &mut act));
            };
        }
        let mut first = 0;
        let shown = area.show_rows(ui, h, v.rows.len(), |ui, range| {
            first = range.start;
            for row in &v.rows[range] {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    match row {
                        Row::Header(t) => {
                            ui.add_space(110.0);
                            ui.label(mono(t, C_COMMENT()));
                        }
                        Row::Sep => {
                            ui.label(mono(" ", C_TEXT()));
                        }
                        Row::Label { addr, name, xrefs, nx } => {
                            ui.add_space(110.0);
                            let lr = ui.add(egui::Label::new(mono(format!("{}:", name), C_LABEL())).sense(Sense::click()).selectable(false));
                            if lr.clicked() {
                                select = Some(*addr);
                            }
                            let is_func = funcs.contains_key(addr);
                            lr.context_menu(|ui| label_menu(ui, *addr, name, is_func, &mut act));
                            if *nx > 0 && show_xrefs {
                                ui.label(mono(format!("     XREF[{}]: ", nx), C_DIM()));
                                for (i, (from, t)) in xrefs.iter().enumerate() {
                                    if i > 0 {
                                        ui.label(mono(", ", C_DIM()));
                                    }
                                    if link(ui, t).clicked() {
                                        nav = Some(*from);
                                    }
                                }
                                if *nx > xrefs.len() {
                                    ui.label(mono(", …", C_DIM()));
                                }
                            }
                        }
                        Row::Insn { addr, bytes, toks, comment, note } => {
                            let bg = ui.painter().add(Shape::Noop);
                            // patched instructions stand out
                            let len = bytes.split_whitespace().count().max(1) as u64;
                            let patched = self.s.project.patches.range(*addr..*addr + len).next().is_some();
                            let mark = if breakpoints.contains(addr) { mono(fmt(*addr), C_TEXT()).background_color(C_BP()) } else { mono(fmt(*addr), if patched { C_ERR() } else if self.analyzers.covered(*addr) { C_COMMENT() } else { C_ADDR() }) };
                            let r = ui.add(egui::Label::new(mark).sense(Sense::click()).selectable(false));
                            ui.label(mono("  ", C_ADDR()));
                            if r.clicked() {
                                select = Some(*addr);
                            }
                            cm!(r, *addr);
                            if show_bytes {
                                let color = if patched { C_ERR() } else { C_BYTES() };
                                let r2 = ui.add(egui::Label::new(mono(format!("{:<22}", bytes), color)).sense(Sense::click()).selectable(false));
                                if r2.clicked() {
                                    select = Some(*addr);
                                }
                                cm!(r2, *addr);
                            }
                            for t in toks {
                                match t {
                                    Tok::Mn(m) => {
                                        let rm = ui.add(egui::Label::new(mono(format!("{:<8}", m), C_MN())).sense(Sense::click()).selectable(false));
                                        if rm.clicked() {
                                            select = Some(*addr);
                                        }
                                        cm!(rm, *addr);
                                    }
                                    Tok::Text(x) => {
                                        let rt = ui.add(egui::Label::new(mono(x, C_TEXT())).sense(Sense::click()).selectable(false));
                                        if rt.clicked() {
                                            select = Some(*addr);
                                        }
                                        cm!(rt, *addr);
                                    }
                                    Tok::Link(n, a) => {
                                        let rl = link(ui, n);
                                        if rl.clicked() {
                                            nav = Some(*a);
                                        }
                                        if rl.secondary_clicked() {
                                            select = Some(*addr);
                                        }
                                        let target_is_func = funcs.contains_key(a);
                                        rl.context_menu(|ui| label_menu(ui, *a, n, target_is_func, &mut act));
                                    }
                                }
                            }
                            if let Some(c) = comment {
                                ui.label(mono(format!("   ; {}", c), C_COMMENT()));
                            }
                            if let Some(n) = note {
                                ui.label(mono(format!("   ; {}", n), C_KW()));
                            }
                            let in_range = sel_range.map(|(s, e)| *addr >= s && *addr <= e).unwrap_or(false) || linked.contains(addr);
                            if sel == Some(*addr) || in_range || pc == Some(*addr) {
                                let rect = Rect::from_min_max(Pos2::new(ui.min_rect().left() - 4.0, r.rect.top()), Pos2::new(ui.clip_rect().right(), r.rect.bottom()));
                                let color = if pc == Some(*addr) { C_PC() } else if sel == Some(*addr) { C_SEL() } else { C_RANGE() };
                                ui.painter().set(bg, Shape::rect_filled(rect, 0.0, color));
                            }
                        }
                    }
                });
            }
        });
        self.seen_at[0] = (first as f32 * (h + spacing), shown.inner_rect.height());
        if let Some(a) = select {
            self.keyed = false;
            let shift = ui.input(|i| i.modifiers.shift);
            self.click_select(a, shift);
        }
        if let Some(a) = nav {
            self.go(a, true);
        }
        if let Some(a) = act {
            self.apply_act(a);
        }
    }

    fn decompiler(&mut self, ui: &mut egui::Ui) {
        let Some(d) = &self.decomp else {
            let msg = match &self.view {
                Some(v) if v.kind != Kind::Function => format!("No function at {}.", self.s.prog.format_addr(v.entry)),
                _ => "The decompiled C for the current function appears here.".into(),
            };
            ui.label(RichText::new(msg).italics().color(C_DIM()));
            return;
        };
        let d = match d {
            Ok(d) => d,
            Err(e) => {
                ui.label(RichText::new(format!("decompilation failed: {}", e)).color(C_ERR()));
                return;
            }
        };
        let h = ui.text_style_height(&egui::TextStyle::Monospace);
        let spacing = ui.spacing().item_spacing.y;
        let hl = self.hl.clone();
        let dline = self.dline;
        let range = self.range;
        let sel = self.sel;
        let pc = self.current_pc();
        let values = self.shown_values();
        let breakpoints = &self.s.project.breakpoints;
        let funcs = &self.s.an.functions;
        let mut nav = None;
        let mut new_hl: Option<Option<String>> = None;
        let mut act: Option<Act> = None;
        let mut area = egui::ScrollArea::both().auto_shrink([false, false]).id_salt(("decomp", d.entry));
        if self.scroll_decomp {
            self.scroll_decomp = false;
            if let Some(i) = dline {
                area = area.vertical_scroll_offset(keys::scroll_for(self.seen_at[2], i as f32 * (h + spacing), h, ui.available_height(), self.keyed));
            }
        }
        let mut first = 0;
        let shown = area.show_rows(ui, h, d.lines.len(), |ui, rows| {
            first = rows.start;
            for i in rows {
                let line = &d.lines[i];
                let addrs = &d.addrs[i];
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    let bg = ui.painter().add(Shape::Noop);
                    let row_top = ui.cursor().top();
                    ui.add_space(6.0);
                    // a token's own menu comes first, the line's after it
                    let line_menu = |ui: &mut egui::Ui, act: &mut Option<Act>| {
                        ui.separator();
                        if !addrs.is_empty() {
                            if ui.button("Select instructions").clicked() {
                                *act = Some(Act::DecompLine(i));
                                ui.close();
                            }
                            if ui.button("Toggle breakpoint on this line").clicked() {
                                *act = Some(Act::Breakpoint(addrs[0]));
                                ui.close();
                            }
                        }
                        if ui.button("Copy line").clicked() {
                            let text: String = line.iter().map(|t| t.0.as_str()).collect();
                            *act = Some(Act::CopyText(text.trim().to_string()));
                            ui.close();
                        }
                    };
                    for (t, k) in line {
                        let color = match k {
                            CK::Kw => C_KW(),
                            CK::Ty => C_TYPE(),
                            CK::Num => C_NUM(),
                            CK::Str => C_STR(),
                            CK::Com => C_COMMENT(),
                            CK::Var => C_VAR(),
                            CK::Fn(_) => C_FN(),
                            CK::Glob(_) => C_LINK(),
                            CK::Punct => C_TEXT(),
                        };
                        let mut rt = mono(t, color);
                        if hl.as_deref() == Some(t.as_str()) {
                            rt = rt.background_color(C_HL());
                        }
                        let r = match k {
                            CK::Fn(a) | CK::Glob(a) => {
                                let r = ui.add(egui::Label::new(rt).sense(Sense::click()).selectable(false)).on_hover_cursor(CursorIcon::PointingHand);
                                if r.clicked() {
                                    nav = Some(*a);
                                    new_hl = Some(Some(t.clone()));
                                }
                                if r.secondary_clicked() {
                                    new_hl = Some(Some(t.clone()));
                                }
                                let a = *a;
                                let is_func = funcs.contains_key(&a);
                                r.context_menu(|ui| {
                                    label_menu(ui, a, t, is_func, &mut act);
                                    line_menu(ui, &mut act);
                                });
                                r
                            }
                            CK::Var => {
                                let r = ui.add(egui::Label::new(rt).sense(Sense::click()).selectable(false));
                                if r.clicked() {
                                    new_hl = Some(Some(t.clone()));
                                    act = Some(Act::DecompLine(i));
                                }
                                if r.secondary_clicked() {
                                    new_hl = Some(Some(t.clone()));
                                }
                                let known = d.vars.iter().any(|v| &v.0 == t);
                                r.context_menu(|ui| {
                                    if known {
                                        if ui.button("Rename variable…").clicked() {
                                            act = Some(Act::RenameVar(t.clone()));
                                            ui.close();
                                        }
                                        if ui.button("Retype variable…").clicked() {
                                            act = Some(Act::RetypeVar(t.clone()));
                                            ui.close();
                                        }
                                    }
                                    if ui.button("Copy name").clicked() {
                                        act = Some(Act::CopyText(t.clone()));
                                        ui.close();
                                    }
                                    line_menu(ui, &mut act);
                                });
                                r
                            }
                            _ => {
                                let r = ui.add(egui::Label::new(rt).sense(Sense::click()).selectable(false));
                                if r.clicked() {
                                    new_hl = Some(None);
                                    act = Some(Act::DecompLine(i));
                                }
                                r.context_menu(|ui| {
                                    if *k == CK::Ty && ui.button("Edit type…").clicked() {
                                        act = Some(Act::EditType(t.clone()));
                                        ui.close();
                                    }
                                    if ui.button("Copy").clicked() {
                                        act = Some(Act::CopyText(t.clone()));
                                        ui.close();
                                    }
                                    line_menu(ui, &mut act);
                                });
                                r
                            }
                        };
                        if let Some(v) = values.get(t) {
                            r.on_hover_text(RichText::new(format!("{} = {}", t, v)).monospace());
                        }
                    }
                    // while stopped: the values of this line's variables after it
                    if pc.is_some_and(|pc| addrs.contains(&pc)) {
                        let mut seen = Vec::new();
                        let shown: Vec<String> = line
                            .iter()
                            .filter_map(|(t, _)| {
                                let v = values.get(t).filter(|_| !seen.contains(&t))?;
                                seen.push(t);
                                Some(format!("{} = {}", t, v))
                            })
                            .collect();
                        if !shown.is_empty() {
                            ui.label(mono(format!("    // {}", shown.join(", ")), C_DIM()));
                        }
                    }
                    // the empty rest of the line is clickable too
                    let rest = ui.available_width().max(8.0);
                    let rr = ui.allocate_response(Vec2::new(rest, h), Sense::click());
                    if rr.clicked() {
                        act = Some(Act::DecompLine(i));
                    }
                    rr.context_menu(|ui| {
                        if ui.button("Select instructions").clicked() {
                            act = Some(Act::DecompLine(i));
                            ui.close();
                        }
                        line_menu(ui, &mut act);
                    });
                    let linked_row = Some(i) == dline;
                    let in_range = !linked_row && (addrs.iter().any(|a| range.map(|(s, e)| *a >= s && *a <= e).unwrap_or(false)) || (dline.is_none() && sel.map(|s| addrs.contains(&s)).unwrap_or(false)));
                    if addrs.iter().any(|a| breakpoints.contains(a)) {
                        let dot = Pos2::new(ui.min_rect().left() + 2.0, row_top + h / 2.0);
                        ui.painter().circle_filled(dot, 3.0, C_ERR());
                    }
                    if pc.is_some_and(|pc| addrs.contains(&pc)) {
                        let rect = Rect::from_min_max(Pos2::new(ui.min_rect().left() + 6.0, row_top), Pos2::new(ui.clip_rect().right(), row_top + h));
                        ui.painter().set(bg, Shape::rect_filled(rect, 0.0, C_PC()));
                    } else if linked_row || in_range {
                        let rect = Rect::from_min_max(Pos2::new(ui.min_rect().left() - 2.0, row_top), Pos2::new(ui.clip_rect().right(), row_top + h));
                        ui.painter().set(bg, Shape::rect_filled(rect, 0.0, if linked_row { C_SEL() } else { C_RANGE() }));
                    }
                });
            }
        });
        self.seen_at[2] = (first as f32 * (h + spacing), shown.inner_rect.height());
        if act.is_some() || nav.is_some() {
            self.keyed = false;
        }
        if let Some(h) = new_hl {
            self.hl = h;
        }
        if let Some(a) = nav {
            self.go(a, true);
        } else if let Some(a) = act {
            self.apply_act(a);
        }
    }

    fn graph_view(&mut self, ui: &mut egui::Ui) {
        let Some(v) = &self.view else { return };
        if v.kind != Kind::Function {
            ui.label(RichText::new("No function selected.").italics().color(C_DIM()));
            return;
        }
        if self.graph.as_ref().map(|g| g.entry != v.entry).unwrap_or(true) {
            self.graph = build_graph(&self.s, v.entry, self.settings.graph_lines);
            self.g_reset = true;
        }
        let Some(g) = &self.graph else { return };
        let mut reset = false;
        let mut fit = false;
        ui.horizontal(|ui| {
            reset = ui.button("1:1").on_hover_text("Readable zoom at the entry block").clicked();
            fit = ui.button("Fit").on_hover_text("Whole graph").clicked();
            if ui.button("+").clicked() {
                self.g_zoom *= 1.25;
            }
            if ui.button("−").clicked() {
                self.g_zoom /= 1.25;
            }
            ui.label(RichText::new("drag to pan · wheel to zoom · double-click a line to open it").color(C_DIM()).small());
        });
        let (resp, painter) = ui.allocate_painter(ui.available_size(), Sense::click_and_drag());
        let area = resp.rect;
        painter.rect_filled(area, 0.0, G_CANVAS());
        let painter = painter.with_clip_rect(area);
        if self.g_reset || reset {
            self.g_reset = false;
            let z = (area.width() / g.bounds.width()).clamp(0.6, 1.0);
            let en = &g.nodes[g.entry_idx];
            let cx = if g.bounds.width() * z <= area.width() { g.bounds.center().x } else { en.pos.x + en.size.x / 2.0 };
            self.g_zoom = z;
            self.g_pan = Vec2::new(area.width() / 2.0 - cx * z, -g.bounds.top() * z);
        }
        if fit {
            let z = (area.width() / g.bounds.width()).min(area.height() / g.bounds.height()).min(1.5);
            self.g_zoom = z;
            self.g_pan = Vec2::new(area.width() / 2.0 - g.bounds.center().x * z, area.height() / 2.0 - g.bounds.center().y * z);
        }
        if resp.dragged() {
            self.g_pan += resp.drag_delta();
        }
        if resp.hovered() {
            let (scroll, zd, hover) = ui.input(|i| (i.smooth_scroll_delta.y, i.zoom_delta(), i.pointer.hover_pos()));
            let factor = if zd != 1.0 { zd } else { (scroll * 0.0015).exp() };
            if factor != 1.0 {
                if let Some(m) = hover {
                    let old = self.g_zoom;
                    let new = (old * factor).clamp(0.05, 4.0);
                    let rel = m - area.min - self.g_pan;
                    self.g_pan += rel - rel * (new / old);
                    self.g_zoom = new;
                }
            }
        }
        let z = self.g_zoom;
        let pan = self.g_pan;
        let to_screen = |p: Pos2| area.min + pan + p.to_vec2() * z;
        // edges
        for e in &g.edges {
            let a = &g.nodes[e.from];
            let b = &g.nodes[e.to];
            let off = (e.k as f32 - (e.n as f32 - 1.0) / 2.0) * 10.0;
            let p1 = Pos2::new(a.pos.x + a.size.x / 2.0 + off, a.pos.y + a.size.y);
            let p4 = Pos2::new(b.pos.x + b.size.x / 2.0, b.pos.y);
            let stroke = Stroke::new(1.4 * z.max(0.5), (e.color)());
            let pts = if e.back {
                let lx = a.pos.x.min(b.pos.x) - 30.0 - e.k as f32 * 8.0;
                vec![
                    [p1, Pos2::new(p1.x, p1.y + 30.0), Pos2::new(lx, p1.y + 30.0), Pos2::new(lx, (p1.y + p4.y) / 2.0)],
                    [Pos2::new(lx, (p1.y + p4.y) / 2.0), Pos2::new(lx, p4.y - 30.0), Pos2::new(p4.x, p4.y - 30.0), p4],
                ]
            } else {
                let my = (p1.y + p4.y) / 2.0;
                vec![[p1, Pos2::new(p1.x, my), Pos2::new(p4.x, my), p4]]
            };
            for seg in pts {
                painter.add(CubicBezierShape::from_points_stroke(seg.map(to_screen), false, Color32::TRANSPARENT, stroke));
            }
            let tip = to_screen(p4);
            let s = 6.0 * z.max(0.5);
            painter.add(Shape::convex_polygon(vec![tip, Pos2::new(tip.x - s * 0.6, tip.y - s), Pos2::new(tip.x + s * 0.6, tip.y - s)], (e.color)(), Stroke::NONE));
        }
        // nodes
        let font = FontId::monospace(11.0 * z);
        let lh = 14.0 * z;
        let sel = self.sel;
        let linked = self.linked();
        for (i, n) in g.nodes.iter().enumerate() {
            let r = Rect::from_min_size(to_screen(n.pos), n.size * z);
            if !r.intersects(area) {
                continue;
            }
            let has_sel = n.lines.iter().any(|(a, _)| Some(*a) == sel || linked.contains(a));
            let border = if has_sel {
                Stroke::new(2.0, C_MN())
            } else if i == g.entry_idx {
                Stroke::new(1.2, C_LABEL())
            } else {
                Stroke::new(1.0, G_BORDER())
            };
            painter.rect(r, CornerRadius::same(3), G_NODE(), border, StrokeKind::Inside);
            let pad = 7.0 * z;
            if z < 0.35 {
                // too small for text: draw bars
                for li in 0..=n.lines.len().min(40) {
                    let y = r.top() + pad + li as f32 * lh + lh / 2.0;
                    painter.line_segment([Pos2::new(r.left() + pad, y), Pos2::new(r.right() - pad, y)], Stroke::new(lh * 0.4, G_BAR()));
                }
                continue;
            }
            painter.text(Pos2::new(r.left() + pad, r.top() + pad), Align2::LEFT_TOP, format!("{}:", n.label), font.clone(), C_LABEL());
            for (li, (a, t)) in n.lines.iter().enumerate() {
                let y = r.top() + pad + (li + 1) as f32 * lh;
                if Some(*a) == sel || linked.contains(a) {
                    painter.rect_filled(Rect::from_min_size(Pos2::new(r.left() + 2.0, y), Vec2::new(r.width() - 4.0, lh)), 0.0, if Some(*a) == sel { C_SEL() } else { C_RANGE() });
                }
                painter.text(Pos2::new(r.left() + pad, y), Align2::LEFT_TOP, t, font.clone(), C_TEXT());
            }
        }
        // clicks
        let hit = |p: Pos2| -> Option<Addr> {
            let gp = ((p - area.min - pan) / z).to_pos2();
            for n in &g.nodes {
                let r = Rect::from_min_size(n.pos, n.size);
                if r.contains(gp) {
                    let li = ((gp.y - n.pos.y - 7.0) / 14.0).floor() as isize - 1;
                    if li >= 0 {
                        return n.lines.get(li as usize).map(|l| l.0).filter(|a| *a != 0);
                    }
                }
            }
            None
        };
        let mut act: Option<Act> = None;
        if resp.secondary_clicked() {
            self.g_ctx = resp.interact_pointer_pos().and_then(hit);
        }
        let target = self.g_ctx;
        resp.context_menu(|ui| match target {
            Some(a) => {
                if ui.button("Show in listing").clicked() {
                    act = Some(Act::Go(a));
                    ui.close();
                }
                insn_menu(ui, a, &mut act);
                ui.separator();
                if ui.button("Copy address").clicked() {
                    act = Some(Act::CopyText(format!("{:x}", a)));
                    ui.close();
                }
            }
            None => {
                ui.label(RichText::new("right-click an instruction").color(C_DIM()));
            }
        });
        if resp.double_clicked() {
            if let Some(a) = resp.interact_pointer_pos().and_then(hit) {
                self.select(a);
                self.dock.show(dock::Pane::Code(CenterTab::Listing));
                self.scroll_listing = true;
            }
        } else if resp.clicked() {
            if let Some(a) = resp.interact_pointer_pos().and_then(hit) {
                self.select(a);
            }
        }
        if let Some(a) = act {
            self.apply_act(a);
        }
    }

    fn pcode_view(&mut self, ui: &mut egui::Ui) {
        let Some(v) = &self.view else { return };
        if v.kind != Kind::Function {
            ui.label(RichText::new("No function selected.").italics().color(C_DIM()));
            return;
        }
        if self.pcode.as_ref().map(|p| p.0 != v.entry).unwrap_or(true) {
            let f = &self.s.an.functions[&v.entry];
            let mut lines = Vec::new();
            for b in f.blocks.values() {
                for ia in &b.insns {
                    lines.push(format!("{}  {}", self.s.prog.format_addr(*ia), self.s.fmt_insn(*ia).unwrap_or_default()));
                    for op in rghidra::arch::x86::lift::lift(&self.s.an.insns[ia]) {
                        lines.push(format!("            {}", op));
                    }
                }
            }
            self.pcode = Some((v.entry, lines));
        }
        let lines = &self.pcode.as_ref().unwrap().1;
        let h = ui.text_style_height(&egui::TextStyle::Monospace);
        egui::ScrollArea::both().auto_shrink([false, false]).id_salt("pcode").show_rows(ui, h, lines.len(), |ui, range| {
            for l in &lines[range] {
                let c = if l.starts_with(' ') { C_DIM() } else { C_MN() };
                ui.label(mono(l, c));
            }
        });
    }

    fn hex_view(&mut self, ui: &mut egui::Ui) {
        let Some(a) = self.sel.or(self.cur) else { return };
        let Some(b) = self.s.prog.memory.block_at(a) else {
            ui.label(RichText::new("unmapped").color(C_DIM()));
            return;
        };
        let start = b.start & !0xf;
        let rows = ((b.end() - start + 15) / 16) as usize;
        let h = ui.text_style_height(&egui::TextStyle::Monospace);
        let spacing = ui.spacing().item_spacing.y;
        let mut area = egui::ScrollArea::both().auto_shrink([false, false]).id_salt(("hex", b.start));
        if self.scroll_hex {
            self.scroll_hex = false;
            let i = ((a - start) / 16) as f32;
            area = area.vertical_scroll_offset(keys::scroll_for(self.seen_at[1], i * (h + spacing), h, ui.available_height(), self.keyed));
        }
        let mem = &self.s.prog.memory;
        let fmt = |x: Addr| self.s.prog.format_addr(x);
        let mut clicked = None;
        let mut first = 0;
        let shown = area.show_rows(ui, h, rows, |ui, range| {
            first = range.start;
            for r in range {
                let ra = start + r as u64 * 16;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.label(mono(format!("{}  ", fmt(ra)), C_ADDR()));
                    let mut asc = String::new();
                    for i in 0..16u64 {
                        let x = ra + i;
                        let (t, c) = match mem.read_u8(x) {
                            Some(v) => {
                                asc.push(if (32..127).contains(&v) { v as char } else { '.' });
                                (format!("{:02x}", v), C_TEXT())
                            }
                            None => {
                                asc.push(' ');
                                ("??".into(), C_BYTES())
                            }
                        };
                        let mut rt = mono(t, c);
                        if x == a {
                            rt = rt.background_color(C_MN()).color(Color32::WHITE);
                        }
                        if ui.add(egui::Label::new(rt).sense(Sense::click()).selectable(false)).clicked() {
                            clicked = Some(x);
                        }
                        ui.label(mono(if i == 7 { "  " } else { " " }, C_TEXT()));
                    }
                    ui.label(mono(format!("  {}", asc), C_STR()));
                });
            }
        });
        self.seen_at[1] = (first as f32 * (h + spacing), shown.inner_rect.height());
        if let Some(x) = clicked {
            self.keyed = false;
            self.select(x);
        }
    }

    fn bottom_body(&mut self, ui: &mut egui::Ui, tab: BottomTab) {
        let mut nav = None;
        match tab {
            BottomTab::Refs => {
                if self.refs.2.is_empty() {
                    ui.label(RichText::new(format!("No references to {}.", self.refs.1)).italics().color(C_DIM()));
                } else {
                    let fmt = |a: Addr| self.s.prog.format_addr(a);
                    let width = |f: &dyn Fn(usize) -> usize, head: &str| (0..self.refs.2.len()).map(f).max().unwrap_or(0).max(head.len()) as f32 * 8.0 + 24.0;
                    let widths = [
                        width(&|i| fmt(self.refs.2[i].from).len(), "From"),
                        width(&|i| self.refs.2[i].kind.len(), "Type"),
                        width(&|i| self.refs.2[i].func.chars().count(), "Function"),
                        0.0,
                    ];
                    egui::ScrollArea::both().auto_shrink([false, false]).id_salt("refs").show(ui, |ui| {
                        let head: Vec<_> = ["From", "Type", "Function", "Instruction"].iter().zip(widths).map(|(h, w)| (h.to_string(), C_DIM(), w)).collect();
                        edit_ui::click_row(ui, false, &head);
                        for (i, r) in self.refs.2.iter().enumerate() {
                            let cells = [(fmt(r.from), C_LINK(), widths[0]), (r.kind.to_string(), C_TEXT(), widths[1]), (r.func.clone(), C_FN(), widths[2]), (r.text.clone(), C_TEXT(), widths[3])];
                            if edit_ui::click_row(ui, i % 2 == 1, &cells).clicked() {
                                nav = Some(r.from);
                            }
                        }
                    });
                }
            }
            BottomTab::Debug => self.debug_panel(ui),
            BottomTab::Script => self.script_panel(ui),
            BottomTab::Analyzers => self.analyzers_panel(ui),
            BottomTab::Search => match &self.search {
                None => {
                    ui.label(RichText::new("Search > Memory (S) or Search > Instruction Text (Ctrl+F).").italics().color(C_DIM()));
                }
                Some(r) => {
                    let more = if r.total > r.rows.len() { format!("  (first {} shown)", r.rows.len()) } else { String::new() };
                    ui.label(RichText::new(format!("{} match(es) for {}{}   ·   F3 / Shift+F3 to step", r.total, r.title, more)).color(C_DIM()));
                    let fmt = |a: Addr| self.s.prog.format_addr(a);
                    egui::ScrollArea::vertical().auto_shrink([false, false]).id_salt("search").show(ui, |ui| {
                        let second = r.rows.iter().map(|x| x.1.chars().count()).max().unwrap_or(0).max(r.cols[1].len()) as f32 * 8.0 + 24.0;
                        let first = r.rows.first().map_or(8, |x| fmt(x.0).len()) as f32 * 8.0 + 48.0;
                        edit_ui::click_row(ui, false, &[(format!("  {}", r.cols[0]), C_DIM(), first), (r.cols[1].to_string(), C_DIM(), second), (r.cols[2].to_string(), C_DIM(), 0.0)]);
                        for (i, (a, c1, c2)) in r.rows.iter().enumerate() {
                            let color = |n: usize| if r.cols[n] == "Function" { C_FN() } else { C_TEXT() };
                            let mark = if r.pos == Some(i) { ">" } else { " " };
                            let cells = [(format!("{} {}", mark, fmt(*a)), C_LINK(), first), (c1.clone(), color(1), second), (c2.clone(), color(2), 0.0)];
                            if edit_ui::click_row(ui, i % 2 == 1, &cells).clicked() {
                                nav = Some(*a);
                            }
                        }
                    });
                }
            },
            BottomTab::Info => {
                let p = &self.s.prog;
                egui::ScrollArea::vertical().auto_shrink([false, false]).id_salt("info").show(ui, |ui| {
                    egui::Grid::new("infogrid").num_columns(2).spacing([24.0, 2.0]).show(ui, |ui| {
                        let mut row = |k: &str, v: String| {
                            ui.label(RichText::new(k).color(C_DIM()));
                            ui.label(mono(v, C_TEXT()));
                            ui.end_row();
                        };
                        row("Name", p.name.clone());
                        row("Format", format!("{:?}", p.format));
                        row("Architecture", p.arch.name().to_string());
                        row("Calling convention", format!("{:?}", p.cc));
                        row("Image base", p.format_addr(p.image_base));
                        if let Some(e) = p.entry {
                            row("Entry point", p.format_addr(e));
                        }
                        row("Functions", self.s.an.functions.len().to_string());
                        row("Instructions", self.s.an.insns.len().to_string());
                        row("Strings", self.s.an.strings.len().to_string());
                        row("Imports", p.imports.len().to_string());
                        row("Exports", p.exports.len().to_string());
                        for (k, v) in &p.info {
                            row(k, v.clone());
                        }
                        row("Project file", self.s.project.path.as_ref().map(|x| x.display().to_string()).unwrap_or_else(|| "(none)".into()));
                    });
                });
            }
        }
        if let Some(a) = nav {
            self.go(a, true);
        }
    }

    fn dialog_ui(&mut self, ctx: &egui::Context) {
        let Some(d) = &mut self.dialog else { return };
        let (title, hint) = match d.kind {
            DialogKind::Rename(a) => ("Rename".to_string(), format!("New name for {}", self.s.prog.format_addr(a))),
            DialogKind::Comment(a) => ("Comment".to_string(), format!("Comment for {} (empty removes it)", self.s.prog.format_addr(a))),
            DialogKind::Search => ("Search memory".to_string(), "Hex bytes with ?? wildcards (48 8b ?? 05) or \"text\" in quotes".to_string()),
            DialogKind::SearchText => ("Search instruction text".to_string(), "Part of the disassembly, e.g. \"call\" or \"rbp-0x8\" (case-insensitive)".to_string()),
            DialogKind::RenameVar { .. } => ("Rename variable".to_string(), "New name (saved in the project)".to_string()),
            DialogKind::RetypeVar { .. } => ("Retype variable".to_string(), "A C type: int, char *, struct node *, unsigned long long (empty restores the automatic type)".to_string()),
            DialogKind::EditProto(a) => ("Edit signature".to_string(), format!("C prototype for {} - [stdcall] ret name(type a, type b, ...);", self.s.prog.format_addr(a))),
            DialogKind::SetData(a) => ("Set data type".to_string(), format!("C type of the data at {} (empty removes it)", self.s.prog.format_addr(a))),
            DialogKind::Assemble(a) => ("Assemble".to_string(), format!("Instructions for {}, separated by ';' - e.g. mov eax, 1; ret. A shorter result is padded with NOPs.", self.s.prog.format_addr(a))),
            DialogKind::PatchBytes(a) => ("Patch bytes".to_string(), format!("Hex bytes to write at {}", self.s.prog.format_addr(a))),
            DialogKind::Hook(a) => ("Jump to own code".to_string(), format!("{} will jump to these instructions and back. The overwritten instructions run after them, or at a line 'original'; a line 'replace' drops them. Keep the registers and flags you change (push/pop, pushf/popf).", self.s.prog.format_addr(a))),
            DialogKind::Redirect(ref name) => (format!("Replace {} with own code", name), "These instructions run instead of the function; 'ret' is added at the end. A line 'original' goes on in the real function, 'call original' calls it.".to_string()),
            DialogKind::Reimport(ref name) => (format!("Take {} from another DLL", name), "The DLL, e.g. mylib.dll, and the function's name there if it differs. Put the DLL next to the saved program.".to_string()),
            DialogKind::EditType(_) => ("Data type".to_string(), "C declaration: struct / union / enum / typedef. `field @ 0x10;` pins an offset, `} @ 0x40;` sets the size".to_string()),
        };
        let multiline = matches!(d.kind, DialogKind::EditType(_) | DialogKind::Hook(_) | DialogKind::Redirect(_));
        let mut submit = false;
        let mut cancel = false;
        egui::Modal::new(egui::Id::unique("dialog")).show(ctx, |ui| {
            ui.set_width(if multiline { 560.0 } else { 440.0 });
            ui.heading(title);
            ui.label(RichText::new(hint).color(C_DIM()));
            ui.add_space(6.0);
            let r = if multiline {
                ui.add(egui::TextEdit::multiline(&mut d.text).desired_width(f32::INFINITY).desired_rows(14).code_editor())
            } else {
                ui.add(egui::TextEdit::singleline(&mut d.text).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace))
            };
            if d.first {
                d.first = false;
                r.request_focus();
            }
            if !multiline && r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                submit = true;
            }
            if !d.err.is_empty() {
                ui.add_space(4.0);
                ui.label(RichText::new(&d.err).color(C_ERR()));
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("OK").clicked() {
                    submit = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
            if ui.input(|i| i.key_pressed(Key::Escape)) {
                cancel = true;
            }
        });
        if submit {
            let mut d = self.dialog.take().unwrap();
            match self.validate_dialog(&d) {
                Ok(()) => self.submit_dialog(d),
                Err(e) => {
                    d.err = e;
                    self.dialog = Some(d);
                }
            }
        } else if cancel {
            self.dialog = None;
        }
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        if self.dialog.is_some() || self.popup.is_some() {
            return;
        }
        let typing = ctx.egui_wants_keyboard_input();
        // mode: 0 = no ctrl/alt (shift allowed), 1 = ctrl, 2 = ctrl+shift, 3 = alt, 4 = shift only, 5 = no modifiers
        let kp = |key: Key, mode: u8| {
            ctx.input(|i| {
                let m = i.modifiers;
                let ok = match mode {
                    0 => !m.ctrl && !m.alt && !m.command,
                    1 => m.command && !m.shift && !m.alt,
                    2 => m.command && m.shift && !m.alt,
                    3 => m.alt && !m.command,
                    4 => m.shift && !m.command && !m.alt,
                    _ => m.is_none(),
                };
                ok && i.key_pressed(key)
            })
        };
        if kp(Key::O, 1) {
            self.open_dialog();
        }
        if kp(Key::Q, 1) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if kp(Key::F11, 5) {
            self.toggle_fullscreen(ctx);
        }
        if kp(Key::F1, 5) {
            self.popup = Some(Popup::Shortcuts);
        }
        if kp(Key::ArrowLeft, 3) || ctx.input(|i| i.pointer.button_pressed(egui::PointerButton::Extra1)) {
            self.back();
        }
        if kp(Key::ArrowRight, 3) || ctx.input(|i| i.pointer.button_pressed(egui::PointerButton::Extra2)) {
            self.fwd();
        }
        if typing {
            return;
        }
        let copy = ctx.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy)));
        if kp(Key::G, 2) {
            self.open_assemble(None);
        }
        if kp(Key::F5, 5) {
            self.debug_continue();
        }
        if kp(Key::F5, 4) {
            self.debug_stop();
        }
        if kp(Key::F6, 5) {
            self.debug_pause();
        }
        if kp(Key::F7, 5) {
            self.debug_step(false);
        }
        if kp(Key::F8, 5) {
            self.debug_step(true);
        }
        if let Some(a) = self.sel {
            if kp(Key::F2, 5) {
                self.toggle_breakpoint(a);
            }
            if kp(Key::F4, 5) {
                self.debug_run_to(a);
            }
        }
        if kp(Key::F9, 5) {
            self.debug_start(false);
        }
        if kp(Key::F9, 1) {
            self.debug_start(true);
        }
        if kp(Key::F3, 5) {
            self.search_step(1);
        }
        if kp(Key::F3, 4) {
            self.search_step(-1);
        }
        if kp(Key::F, 1) {
            self.open_search_text();
        }
        if kp(Key::A, 1) {
            self.select_function();
        }
        if copy {
            self.copy_selection(ctx);
        }
        if kp(Key::C, 2) {
            self.copy_bytes(ctx);
        }
        if kp(Key::ArrowDown, 1) {
            self.step_function(1);
        }
        if kp(Key::ArrowUp, 1) {
            self.step_function(-1);
        }
        if kp(Key::G, 0) {
            focus_goto(ctx);
        }
        if kp(Key::L, 0) || kp(Key::N, 0) {
            // a highlighted name in the decompiler is renamed first
            let target = self.hl.as_ref().and_then(|h| self.s.resolve_name(h));
            self.open_rename(target.or(self.sel));
        }
        if kp(Key::Semicolon, 0) {
            self.open_comment();
        }
        if kp(Key::X, 0) {
            self.dock.show(dock::Pane::Bottom(BottomTab::Refs));
        }
        if kp(Key::S, 0) {
            self.open_search();
        }
        if kp(Key::Escape, 5) {
            self.hl = None;
            self.range = None;
        }
    }

    // -------------------------------------------------------------- menu actions

    fn open_dialog(&mut self) {
        let mut d = rfd::FileDialog::new()
            .set_title("Open a binary")
            .add_filter("All files", &["*"])
            .add_filter("Executables and libraries", &["exe", "dll", "sys", "efi", "elf", "so", "o", "ko", "bin", "out"]);
        if let Some(dir) = std::path::absolute(&self.s.path).ok().and_then(|p| p.parent().map(|d| d.to_path_buf())) {
            d = d.set_directory(dir);
        }
        if let Some(p) = d.pick_file() {
            self.open_file(p);
        }
    }

    fn open_file(&mut self, path: PathBuf) {
        let t = Instant::now();
        match Session::open(&path, LoadOptions::default(), None, self.s.use_project) {
            Ok(s) => {
                let settings = std::mem::take(&mut self.settings);
                let mut app = App::new(s, settings);
                app.dock = std::mem::take(&mut self.dock);
                app.show_status = self.show_status;
                app.fullscreen = self.fullscreen;
                app.applied = true;
                app.settings.add_recent(&path);
                app.settings.save();
                app.pending_title = Some(format!("rghidra - {}", app.s.prog.name));
                let msg = format!("opened {} in {:.0?}: {} functions", path.display(), t.elapsed(), app.s.an.functions.len());
                app.set_status(msg, false);
                *self = app;
            }
            Err(e) => self.set_status(format!("cannot open {}: {}", path.display(), e), true),
        }
    }

    fn reload(&mut self) {
        match self.s.refresh() {
            Ok(()) => {
                self.refresh_after_edit();
                self.set_status(format!("re-analyzed: {} functions", self.s.an.functions.len()), false);
            }
            Err(e) => self.set_status(format!("reload failed: {}", e), true),
        }
    }

    fn toggle_fullscreen(&mut self, ctx: &egui::Context) {
        self.fullscreen = !self.fullscreen;
        ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(self.fullscreen));
    }

    fn set_zoom(&mut self, ctx: &egui::Context, z: f32) {
        let z = z.clamp(0.5, 3.0);
        ctx.set_zoom_factor(z);
        self.settings.ui_scale = z;
        self.settings.save();
    }

    fn apply_fonts(&self, ctx: &egui::Context) {
        let fs = self.settings.font_size;
        ctx.all_styles_mut(|st| {
            st.text_styles.insert(egui::TextStyle::Monospace, FontId::monospace(fs));
        });
    }

    fn open_search_text(&mut self) {
        self.dialog = Some(Dialog { kind: DialogKind::SearchText, text: self.last_text.clone(), first: true, err: String::new() });
    }

    fn search_step(&mut self, d: isize) {
        let Some(r) = &mut self.search else { return };
        if r.rows.is_empty() {
            return;
        }
        let n = r.rows.len() as isize;
        let p = match r.pos {
            None => {
                if d > 0 {
                    0
                } else {
                    n - 1
                }
            }
            Some(p) => (p as isize + d).rem_euclid(n),
        };
        r.pos = Some(p as usize);
        let a = r.rows[p as usize].0;
        self.go(a, true);
        self.set_status(format!("result {} of {}", p + 1, n), false);
    }

    fn click_select(&mut self, a: Addr, shift: bool) {
        if shift {
            let anchor = self.anchor.or(self.sel).unwrap_or(a);
            self.anchor = Some(anchor);
            self.range = Some((anchor.min(a), anchor.max(a)));
        } else {
            self.anchor = Some(a);
            self.range = None;
        }
        self.select(a);
    }

    fn view_addrs(&self) -> Vec<Addr> {
        self.view.iter().flat_map(|v| v.rows.iter()).filter_map(|r| if let Row::Insn { addr, .. } = r { Some(*addr) } else { None }).collect()
    }

    fn select_function(&mut self) {
        let a = self.view_addrs();
        if let (Some(lo), Some(hi)) = (a.iter().min(), a.iter().max()) {
            self.range = Some((*lo, *hi));
            self.anchor = Some(*lo);
            self.set_status(format!("selected {} item(s)", a.len()), false);
        }
    }

    fn select_block(&mut self) {
        let Some(sel) = self.sel else { return self.set_status("select an instruction first", true) };
        let blk = self
            .s
            .an
            .function_containing(sel)
            .and_then(|f| f.blocks.values().find(|b| b.insns.contains(&sel)))
            .and_then(|b| Some((*b.insns.first()?, *b.insns.last()?, b.insns.len())));
        match blk {
            Some((lo, hi, n)) => {
                self.range = Some((lo, hi));
                self.anchor = Some(lo);
                self.set_status(format!("selected block {} ({} instructions)", self.s.prog.format_addr(lo), n), false);
            }
            None => self.set_status("the selection is not inside a function", true),
        }
    }

    fn sel_bounds(&self) -> Option<(Addr, Addr)> {
        self.range.or(self.sel.map(|a| (a, a)))
    }

    fn selection_text(&self) -> String {
        let (Some(v), Some((s, e))) = (&self.view, self.sel_bounds()) else { return String::new() };
        let mut out = String::new();
        for r in &v.rows {
            let a = match r {
                Row::Insn { addr, .. } => *addr,
                Row::Label { addr, .. } if self.range.is_some() => *addr,
                _ => continue,
            };
            if a >= s && a <= e {
                out += &row_text(&self.s, r, self.settings.show_bytes);
                out.push('\n');
            }
        }
        out
    }

    /// Exclusive end address of the item that starts at `e`.
    fn item_end(&self, e: Addr) -> Addr {
        if let Some(i) = self.s.an.insns.get(&e) {
            return e + i.len as u64;
        }
        let a = self.view_addrs();
        if let Some(n) = a.iter().skip_while(|x| **x != e).nth(1) {
            if *n > e {
                return *n;
            }
        }
        e + tokens(&self.s, e).map(|t| t.2).unwrap_or(1)
    }

    fn selection_bytes(&self) -> Option<(Addr, Vec<u8>)> {
        let (s, e) = self.sel_bounds()?;
        let len = (self.item_end(e) - s).min(64 << 20) as usize;
        self.s.prog.memory.read_bytes(s, len).map(|b| (s, b))
    }

    fn copy_selection(&mut self, ctx: &egui::Context) {
        let t = self.selection_text();
        if t.is_empty() {
            return self.set_status("nothing selected", true);
        }
        let n = t.lines().count();
        ctx.copy_text(t);
        self.set_status(format!("copied {} line(s)", n), false);
    }

    fn copy_bytes(&mut self, ctx: &egui::Context) {
        match self.selection_bytes() {
            Some((_, b)) => {
                ctx.copy_text(b.iter().map(|x| format!("{:02x}", x)).collect::<Vec<_>>().join(" "));
                self.set_status(format!("copied {} byte(s)", b.len()), false);
            }
            None => self.set_status("no bytes selected", true),
        }
    }

    fn copy_address(&mut self, ctx: &egui::Context) {
        if let Some(a) = self.sel {
            let t = self.s.prog.format_addr(a);
            ctx.copy_text(t.clone());
            self.set_status(format!("copied {}", t), false);
        }
    }

    fn decomp_text(&self) -> Option<String> {
        match &self.decomp {
            Some(Ok(d)) => Some(d.lines.iter().map(|l| l.iter().map(|t| t.0.as_str()).collect::<String>()).collect::<Vec<_>>().join("\n") + "\n"),
            _ => None,
        }
    }

    fn copy_decomp(&mut self, ctx: &egui::Context) {
        if let Some(t) = self.decomp_text() {
            ctx.copy_text(t);
            self.set_status("copied the decompiled function", false);
        }
    }

    fn step_function(&mut self, d: i32) {
        let cur = self.view.as_ref().map(|v| v.entry).or(self.cur).unwrap_or(0);
        let next = if d > 0 {
            self.s.an.functions.range(cur + 1..).next().map(|(a, _)| *a)
        } else {
            self.s.an.functions.range(..cur).next_back().map(|(a, _)| *a)
        };
        match next {
            Some(a) => self.go(a, true),
            None => self.set_status("no more functions in that direction", false),
        }
    }

    fn export(&mut self, what: Export) {
        let p = &self.s.prog;
        let stem = Path::new(&p.name).file_stem().map(|x| x.to_string_lossy().to_string()).unwrap_or_else(|| "program".into());
        let vname = self.view.as_ref().map(|v| v.name.clone()).unwrap_or_else(|| stem.clone());
        let (fname, ext, desc) = match what {
            Export::FuncC => (format!("{}.c", vname), "c", "C source"),
            Export::AllC => (format!("{}.c", stem), "c", "C source"),
            Export::Listing => (format!("{}.txt", vname), "txt", "Text"),
            Export::Dot => (format!("{}.dot", vname), "dot", "Graphviz DOT"),
            Export::Bytes => (format!("{}_{:x}.bin", stem, self.sel_bounds().map(|b| b.0).unwrap_or(0)), "bin", "Binary"),
            Export::FuncsCsv => (format!("{}_functions.csv", stem), "csv", "CSV"),
            Export::StringsCsv => (format!("{}_strings.csv", stem), "csv", "CSV"),
        };
        let data: Option<Vec<u8>> = match what {
            Export::FuncC => self.decomp_text().map(|t| {
                let v = self.view.as_ref().unwrap();
                format!("// {} @ {} - decompiled by rghidra from {}\n\n{}", v.name, p.format_addr(v.entry), p.name, t).into_bytes()
            }),
            Export::AllC => Some(Vec::new()),
            Export::Listing => self.view.as_ref().map(|v| (v.rows.iter().map(|r| row_text(&self.s, r, true)).collect::<Vec<_>>().join("\n") + "\n").into_bytes()),
            Export::Dot => self.view.as_ref().filter(|v| v.kind == Kind::Function).map(|v| dot_graph(&self.s, v.entry).into_bytes()),
            Export::Bytes => self.selection_bytes().map(|b| b.1),
            Export::FuncsCsv => {
                let mut o = String::from("entry,name,size,blocks,thunk,noreturn\n");
                for f in self.s.an.functions.values() {
                    o += &format!("{},{},{},{},{},{}\n", p.format_addr(f.entry), csv(&f.name), f.size(), f.blocks.len(), f.thunk.is_some(), f.no_return);
                }
                Some(o.into_bytes())
            }
            Export::StringsCsv => {
                let mut o = String::from("address,length,references,value\n");
                for x in self.s.an.strings.values() {
                    let refs = self.s.an.xrefs_to.get(&x.addr).map(|r| r.len()).unwrap_or(0);
                    o += &format!("{},{},{},{}\n", p.format_addr(x.addr), x.len, refs, csv(&x.value));
                }
                Some(o.into_bytes())
            }
        };
        let Some(data) = data else { return self.set_status("nothing to export here", true) };
        let Some(path) = rfd::FileDialog::new().set_title("Export").set_file_name(&fname).add_filter(desc, &[ext]).add_filter("All files", &["*"]).save_file() else {
            return;
        };
        if let Export::AllC = what {
            let queue: Vec<Addr> = self.s.an.functions.keys().copied().collect();
            let out = format!("// {} - all functions, decompiled by rghidra\n\n", self.s.prog.name);
            self.export_job = Some(ExportJob { path, queue, idx: 0, out, failed: 0, t0: Instant::now() });
            return;
        }
        match std::fs::write(&path, &data) {
            Ok(()) => self.set_status(format!("exported {} bytes to {}", data.len(), path.display()), false),
            Err(e) => self.set_status(format!("cannot write {}: {}", path.display(), e), true),
        }
    }

    /// Runs a slice of the "export all functions" job (keeps the window responsive).
    fn export_tick(&mut self, ctx: &egui::Context) {
        let Some(job) = &mut self.export_job else { return };
        let t = Instant::now();
        let d = Decompiler::new(&self.s.prog, &self.s.an);
        while job.idx < job.queue.len() && t.elapsed().as_millis() < 40 {
            let a = job.queue[job.idx];
            job.idx += 1;
            let name = &self.s.an.functions[&a].name;
            match d.decompile(a) {
                Ok(c) => job.out += &format!("// {} @ {}\n{}\n", name, self.s.prog.format_addr(a), c),
                Err(e) => {
                    job.failed += 1;
                    job.out += &format!("// {} @ {}: decompilation failed: {}\n\n", name, self.s.prog.format_addr(a), e.0);
                }
            }
        }
        if job.idx < job.queue.len() {
            self.status = (format!("exporting C: {} / {} functions...", job.idx, job.queue.len()), false);
            ctx.request_repaint();
            return;
        }
        let job = self.export_job.take().unwrap();
        match std::fs::write(&job.path, &job.out) {
            Ok(()) => self.set_status(
                format!("exported {} functions ({} failed) to {} in {:.1?}", job.queue.len(), job.failed, job.path.display(), job.t0.elapsed()),
                false,
            ),
            Err(e) => self.set_status(format!("cannot write {}: {}", job.path.display(), e), true),
        }
    }

    // -------------------------------------------------------------- menu bar

    fn menu_bar(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let has_view = self.view.is_some();
        let has_func = self.view.as_ref().map(|v| v.kind == Kind::Function).unwrap_or(false);
        let has_sel = self.sel.is_some();
        let has_decomp = matches!(self.decomp, Some(Ok(_)));
        let has_results = self.search.as_ref().map(|r| !r.rows.is_empty()).unwrap_or(false);

        ui.menu_button("File", |ui| {
            if menu_item(ui, "Open...", "Ctrl+O", true) {
                self.open_dialog();
            }
            ui.menu_button("Open Recent", |ui| {
                let mut pick = None;
                if self.settings.recent.is_empty() {
                    ui.label(RichText::new("(no recent files)").color(C_DIM()));
                }
                for r in &self.settings.recent {
                    if ui.button(r).clicked() {
                        pick = Some(r.clone());
                        ui.close();
                    }
                }
                if !self.settings.recent.is_empty() {
                    ui.separator();
                    if ui.button("Clear List").clicked() {
                        self.settings.recent.clear();
                        self.settings.save();
                        ui.close();
                    }
                }
                if let Some(p) = pick {
                    self.open_file(PathBuf::from(p));
                }
            });
            if menu_item(ui, "Reload and Re-analyze", "", true) {
                self.reload();
            }
            ui.separator();
            ui.menu_button("Export", |ui| {
                if menu_item(ui, "Decompiled Function (C)...", "", has_decomp) {
                    self.export(Export::FuncC);
                }
                if menu_item(ui, "All Functions (C)...", "", self.export_job.is_none()) {
                    self.export(Export::AllC);
                }
                if menu_item(ui, "Listing (text)...", "", has_view) {
                    self.export(Export::Listing);
                }
                if menu_item(ui, "Function Graph (Graphviz DOT)...", "", has_func) {
                    self.export(Export::Dot);
                }
                if menu_item(ui, "Selected Bytes (binary)...", "", has_sel) {
                    self.export(Export::Bytes);
                }
                ui.separator();
                if menu_item(ui, "Function List (CSV)...", "", true) {
                    self.export(Export::FuncsCsv);
                }
                if menu_item(ui, "Strings (CSV)...", "", true) {
                    self.export(Export::StringsCsv);
                }
            });
            if menu_item(ui, "Save Patched Binary...", "", !self.s.project.patches.is_empty()) {
                self.save_patched();
            }
            if menu_item(ui, "Run Script...", "", true) {
                self.choose_script();
            }
            ui.separator();
            if menu_item(ui, "Settings...", "", true) {
                self.popup = Some(Popup::Settings);
            }
            ui.separator();
            if menu_item(ui, "Exit", "Ctrl+Q", true) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        });

        ui.menu_button("Search", |ui| {
            if menu_item(ui, "Memory (bytes / text)...", "S", true) {
                self.open_search();
            }
            if menu_item(ui, "Instruction Text...", "Ctrl+F", true) {
                self.open_search_text();
            }
            ui.separator();
            for (tab, name) in [(LeftTab::Functions, "Functions..."), (LeftTab::Strings, "Strings..."), (LeftTab::Symbols, "Symbols..."), (LeftTab::Imports, "Imports...")] {
                if menu_item(ui, name, "", true) {
                    self.dock.show(dock::Pane::List(tab));
                    self.focus_filter = Some(tab);
                }
            }
            if menu_item(ui, "Go To Address...", "G", true) {
                focus_goto(&ctx);
            }
            ui.separator();
            if menu_item(ui, "Next Result", "F3", has_results) {
                self.search_step(1);
            }
            if menu_item(ui, "Previous Result", "Shift+F3", has_results) {
                self.search_step(-1);
            }
            if menu_item(ui, "References to Selection", "X", has_sel) {
                self.dock.show(dock::Pane::Bottom(BottomTab::Refs));
            }
        });

        ui.menu_button("Select", |ui| {
            if menu_item(ui, if has_func { "Whole Function" } else { "All in View" }, "Ctrl+A", has_view) {
                self.select_function();
            }
            if menu_item(ui, "Basic Block", "", has_func && has_sel) {
                self.select_block();
            }
            if menu_item(ui, "Clear Selection", "Esc", self.range.is_some() || self.hl.is_some()) {
                self.range = None;
                self.hl = None;
            }
            ui.separator();
            if menu_item(ui, "Copy as Text", "Ctrl+C", has_sel) {
                self.copy_selection(&ctx);
            }
            if menu_item(ui, "Copy Bytes as Hex", "Ctrl+Shift+C", has_sel) {
                self.copy_bytes(&ctx);
            }
            if menu_item(ui, "Copy Address", "", has_sel) {
                self.copy_address(&ctx);
            }
            if menu_item(ui, "Copy Decompiled C", "", has_decomp) {
                self.copy_decomp(&ctx);
            }
            ui.separator();
            if menu_item(ui, "Next Function", "Ctrl+Down", true) {
                self.step_function(1);
            }
            if menu_item(ui, "Previous Function", "Ctrl+Up", true) {
                self.step_function(-1);
            }
            if menu_item(ui, "Back", "Alt+Left", self.hpos > 0) {
                self.back();
            }
            if menu_item(ui, "Forward", "Alt+Right", self.hpos + 1 < self.history.len()) {
                self.fwd();
            }
        });

        ui.menu_button("Window", |ui| {
            ui.menu_button("Panels", |ui| {
                for p in dock::all_panes() {
                    let mut open = self.dock.is_open(p);
                    if ui.checkbox(&mut open, dock::pane_name(p)).changed() {
                        if open {
                            self.dock.show(p);
                        } else {
                            self.dock.close(p);
                        }
                    }
                }
            });
            ui.menu_button("Open in Separate Window", |ui| {
                for p in dock::all_panes() {
                    if ui.add_enabled(!self.dock.is_detached(p), egui::Button::new(dock::pane_name(p))).clicked() {
                        self.dock.detach(p, None);
                        ui.close();
                    }
                }
            });
            ui.checkbox(&mut self.show_status, "Status Bar");
            ui.separator();
            for t in [CenterTab::Listing, CenterTab::Graph, CenterTab::Pcode, CenterTab::Bytes] {
                if menu_item(ui, dock::pane_name(dock::Pane::Code(t)), "", true) {
                    self.dock.show(dock::Pane::Code(t));
                    self.scroll_listing = true;
                }
            }
            ui.separator();
            for t in [BottomTab::Refs, BottomTab::Search, BottomTab::Info] {
                if menu_item(ui, dock::pane_name(dock::Pane::Bottom(t)), "", true) {
                    self.dock.show(dock::Pane::Bottom(t));
                }
            }
            ui.separator();
            if menu_item(ui, "Zoom In", "Ctrl+=", true) {
                self.set_zoom(&ctx, ctx.zoom_factor() * 1.1);
            }
            if menu_item(ui, "Zoom Out", "Ctrl+-", true) {
                self.set_zoom(&ctx, ctx.zoom_factor() / 1.1);
            }
            if menu_item(ui, "Reset Zoom", "Ctrl+0", true) {
                self.set_zoom(&ctx, 1.0);
            }
            if menu_item(ui, if self.fullscreen { "Exit Full Screen" } else { "Full Screen" }, "F11", true) {
                self.toggle_fullscreen(&ctx);
            }
            ui.separator();
            if menu_item(ui, "Reset Layout", "", true) {
                self.dock.reset();
                self.show_status = true;
            }
        });

        ui.menu_button("Analysis", |ui| {
            if menu_item(ui, "Run Static Analyzers", "", true) {
                self.run_static();
            }
            ui.separator();
            if menu_item(ui, "Code Coverage (runs the program)", "", true) {
                self.run_dynamic(crate::trace::Kind::Coverage);
            }
            if menu_item(ui, "Trace Library Calls (runs the program)", "", true) {
                self.run_dynamic(crate::trace::Kind::Calls);
            }
        });

        ui.menu_button("Debug", |ui| {
            let kind = debugger::Kind::from_key(&self.settings.dbg_kind);
            let (live, paused) = (self.debugging(), self.debug_paused());
            if menu_item(ui, if live { "Continue" } else { "Run" }, "F5", !live || paused) {
                self.debug_continue();
            }
            if menu_item(ui, "Step Into", "F7", !live || paused) {
                self.debug_step(false);
            }
            if menu_item(ui, "Step Over", "F8", !live || paused) {
                self.debug_step(true);
            }
            if menu_item(ui, "Run to Selection", "F4", has_sel && (!live || paused)) {
                if let Some(a) = self.sel {
                    self.debug_run_to(a);
                }
            }
            if menu_item(ui, "Pause", "F6", live && !paused) {
                self.debug_pause();
            }
            if menu_item(ui, "Stop", "Shift+F5", live) {
                self.debug_stop();
            }
            if menu_item(ui, "Toggle Breakpoint", "F2", has_sel) {
                if let Some(a) = self.sel {
                    self.toggle_breakpoint(a);
                }
            }
            if menu_item(ui, "Connect to GDB Server", "", !live) {
                self.debug_connect();
            }
            ui.separator();
            if menu_item(ui, "Open in External Debugger", "F9", true) {
                self.debug_start(false);
            }
            if menu_item(ui, "External Debugger with Breakpoint", "Ctrl+F9", has_sel) {
                self.debug_start(true);
            }
            if menu_item(ui, "Copy Breakpoint Command", "", has_sel) {
                self.copy_bp_command(&ctx);
            }
            ui.separator();
            ui.label(RichText::new(format!("External: {}", kind.label())).color(C_DIM()).small());
            if menu_item(ui, "Debugger Settings...", "", true) {
                self.settings_tab = 2;
                self.popup = Some(Popup::Settings);
            }
        });

        ui.menu_button("Help", |ui| {
            if menu_item(ui, "Keyboard Shortcuts", "F1", true) {
                self.popup = Some(Popup::Shortcuts);
            }
            if menu_item(ui, "Command-line Usage", "", true) {
                self.popup = Some(Popup::Usage);
            }
            ui.separator();
            if menu_item(ui, "About rghidra", "", true) {
                self.popup = Some(Popup::About);
            }
        });
    }

    // -------------------------------------------------------------- debugger

    fn dbg_vars(&self) -> debugger::Vars {
        debugger::Vars {
            file: self.s.path.clone(),
            addr: self.sel.or(self.s.prog.entry).unwrap_or(self.s.prog.image_base),
            base: self.s.prog.image_base,
            args: self.settings.dbg_args.clone(),
            remote: self.settings.dbg_remote.clone(),
        }
    }

    fn debug_start(&mut self, with_bp: bool) {
        let kind = debugger::Kind::from_key(&self.settings.dbg_kind);
        let v = self.dbg_vars();
        let tmpl = if with_bp { &self.settings.dbg_bp } else { &self.settings.dbg_start };
        let args = debugger::expand(tmpl, &v);
        let cwd = std::path::absolute(&self.s.path).ok().and_then(|p| p.parent().map(|d| d.to_path_buf())).unwrap_or_else(|| PathBuf::from("."));
        match debugger::launch(&self.settings.dbg_path, &args, &cwd, kind, self.s.prog.arch.is_64()) {
            Ok((exe, pid)) => {
                let mut msg = format!("started {} (pid {})", exe.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(), pid);
                if with_bp && kind == debugger::Kind::X64dbg {
                    // x64dbg has no command-line option for breakpoints: hand the command over via the clipboard
                    let cmd = debugger::expand(kind.bp_command(), &v);
                    self.pending_copy = Some(cmd.clone());
                    msg += &format!(" - paste \"{}\" into its command bar (copied)", cmd);
                }
                self.set_status(msg, false);
            }
            Err(e) => {
                self.set_status(format!("cannot start the debugger: {} (Debug > Debugger Settings)", e), true);
            }
        }
    }

    fn copy_bp_command(&mut self, ctx: &egui::Context) {
        let kind = debugger::Kind::from_key(&self.settings.dbg_kind);
        let cmd = debugger::expand(kind.bp_command(), &self.dbg_vars());
        ctx.copy_text(cmd.clone());
        self.set_status(format!("copied: {}", cmd), false);
    }

    fn set_dbg_kind(&mut self, k: debugger::Kind) {
        let (exe, start, bp) = k.preset();
        self.settings.dbg_kind = k.key().into();
        self.settings.dbg_path = debugger::detect(k).map(|p| p.display().to_string()).unwrap_or_else(|| exe.into());
        self.settings.dbg_start = start.into();
        self.settings.dbg_bp = bp.into();
    }

    fn popup_ui(&mut self, ctx: &egui::Context) {
        let Some(kind) = self.popup else { return };
        let mut close = false;
        let mut reset = false;
        let mut apply_zoom = false;
        let before = (self.settings.font_size, self.settings.graph_lines);
        let r = egui::Modal::new(egui::Id::unique("popup")).show(ctx, |ui| {
            match kind {
                Popup::Shortcuts => {
                    ui.set_width(560.0);
                    ui.heading("Keyboard Shortcuts");
                    ui.add_space(6.0);
                    egui::Grid::new("shortcuts").striped(true).num_columns(2).spacing([24.0, 4.0]).show(ui, |ui| {
                        for (k, d) in SHORTCUTS {
                            ui.label(mono(*k, C_LABEL()));
                            ui.label(*d);
                            ui.end_row();
                        }
                    });
                }
                Popup::Usage => {
                    ui.set_width(760.0);
                    ui.heading("Command-line Usage");
                    ui.add_space(6.0);
                    egui::ScrollArea::vertical().max_height(520.0).show(ui, |ui| {
                        ui.label(mono(crate::USAGE, C_TEXT()));
                    });
                }
                Popup::About => {
                    ui.set_width(460.0);
                    ui.heading(RichText::new("rghidra").color(C_LABEL()).strong());
                    ui.label(RichText::new(format!("version {}", env!("CARGO_PKG_VERSION"))).color(C_DIM()));
                    ui.add_space(8.0);
                    ui.label("A small Ghidra-like reverse-engineering tool written in Rust.");
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("ELF, PE and raw loaders · x86 / x86-64 disassembler · P-code lifter · function, xref, switch-table and string analysis · decompiler to C · native GUI (egui)")
                            .color(C_DIM()),
                    );
                    ui.add_space(8.0);
                    ui.label(RichText::new(format!("Open file: {}", self.s.path.display())).color(C_DIM()).small());
                }
                Popup::Settings => {
                    ui.set_width(620.0);
                    ui.heading("Settings");
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.settings_tab, 0, "General");
                        ui.selectable_value(&mut self.settings_tab, 1, "Listing and Graph");
                        ui.selectable_value(&mut self.settings_tab, 2, "Debugger");
                    });
                    ui.separator();
                    match self.settings_tab {
                        0 => {
                            egui::Grid::new("settings_general").num_columns(2).spacing([24.0, 8.0]).show(ui, |ui| {
                                ui.label("Theme");
                                ui.horizontal(|ui| {
                                    let before = self.settings.theme.clone();
                                    ui.radio_value(&mut self.settings.theme, "dark".to_string(), "Dark");
                                    ui.radio_value(&mut self.settings.theme, "light".to_string(), "Light");
                                    ui.radio_value(&mut self.settings.theme, "system".to_string(), "System");
                                    if self.settings.theme != before {
                                        ui.ctx().set_theme(self.settings.theme_pref());
                                    }
                                });
                                ui.end_row();
                                ui.label("Code font size");
                                ui.add(egui::Slider::new(&mut self.settings.font_size, 9.0..=22.0).step_by(0.5));
                                ui.end_row();
                                ui.label("Interface scale");
                                let r = ui.add(egui::Slider::new(&mut self.settings.ui_scale, 0.6..=2.5).step_by(0.05));
                                if r.drag_stopped() || (r.changed() && !r.dragged()) {
                                    apply_zoom = true;
                                }
                                ui.end_row();
                                ui.label("Project file");
                                ui.label(RichText::new(self.s.project.path.as_ref().map(|x| x.display().to_string()).unwrap_or_else(|| "(none)".into())).color(C_DIM()));
                                ui.end_row();
                                ui.label("Settings file");
                                ui.label(RichText::new(settings_path().map(|x| x.display().to_string()).unwrap_or_else(|| "(none)".into())).color(C_DIM()));
                                ui.end_row();
                            });
                        }
                        1 => {
                            egui::Grid::new("settings_listing").num_columns(2).spacing([24.0, 8.0]).show(ui, |ui| {
                                ui.label("Listing");
                                ui.vertical(|ui| {
                                    ui.checkbox(&mut self.settings.show_bytes, "Show instruction bytes");
                                    ui.checkbox(&mut self.settings.show_xrefs, "Show XREF annotations on labels");
                                });
                                ui.end_row();
                                ui.label("Function graph");
                                ui.add(egui::Slider::new(&mut self.settings.graph_lines, 10..=300).text("max lines per block"));
                                ui.end_row();
                            });
                        }
                        _ => {
                            let kind = debugger::Kind::from_key(&self.settings.dbg_kind);
                            let mut new_kind = None;
                            let mut browse = false;
                            let mut detect = false;
                            let mut reset_tmpl = false;
                            egui::Grid::new("settings_dbg").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
                                ui.label("Debugger");
                                egui::ComboBox::from_id_salt("dbg_kind").selected_text(kind.label()).width(260.0).show_ui(ui, |ui| {
                                    for k in debugger::Kind::ALL {
                                        if ui.selectable_label(k == kind, k.label()).clicked() && k != kind {
                                            new_kind = Some(k);
                                        }
                                    }
                                });
                                ui.end_row();
                                ui.label("Executable");
                                ui.horizontal(|ui| {
                                    ui.add(egui::TextEdit::singleline(&mut self.settings.dbg_path).desired_width(360.0).font(egui::TextStyle::Monospace));
                                    browse = ui.button("Browse...").clicked();
                                    detect = ui.button("Detect").clicked();
                                });
                                ui.end_row();
                                ui.label("");
                                match debugger::find_exe(&self.settings.dbg_path) {
                                    Some(p) => ui.label(RichText::new(format!("found: {}", p.display())).color(C_TRUE()).small()),
                                    None => ui.label(RichText::new("not found - set the full path, or press Detect").color(C_ERR()).small()),
                                };
                                ui.end_row();
                                ui.label("Start arguments");
                                ui.add(egui::TextEdit::singleline(&mut self.settings.dbg_start).desired_width(440.0).font(egui::TextStyle::Monospace));
                                ui.end_row();
                                ui.label("With breakpoint");
                                ui.add(egui::TextEdit::singleline(&mut self.settings.dbg_bp).desired_width(440.0).font(egui::TextStyle::Monospace));
                                ui.end_row();
                                ui.label("Program arguments");
                                ui.add(egui::TextEdit::singleline(&mut self.settings.dbg_args).hint_text("passed as {args}").desired_width(440.0).font(egui::TextStyle::Monospace));
                                ui.end_row();
                                ui.label("Remote target");
                                ui.add(egui::TextEdit::singleline(&mut self.settings.dbg_remote).hint_text("host:port of gdbserver").desired_width(220.0).font(egui::TextStyle::Monospace));
                                ui.end_row();
                            });
                            ui.add_space(4.0);
                            ui.label(RichText::new(format!("Placeholders: {}", debugger::PLACEHOLDERS)).color(C_DIM()).small());
                            let v = self.dbg_vars();
                            ui.label(RichText::new(format!("F9:       {} {}", self.settings.dbg_path, debugger::expand(&self.settings.dbg_start, &v))).monospace().color(C_DIM()).small());
                            ui.label(RichText::new(format!("Ctrl+F9:  {} {}", self.settings.dbg_path, debugger::expand(&self.settings.dbg_bp, &v))).monospace().color(C_DIM()).small());
                            ui.label(RichText::new(format!("Breakpoint command: {}", debugger::expand(kind.bp_command(), &v))).monospace().color(C_DIM()).small());
                            if ui.small_button("Reset arguments to the preset").clicked() {
                                reset_tmpl = true;
                            }
                            if let Some(k) = new_kind {
                                self.set_dbg_kind(k);
                            }
                            if detect {
                                match debugger::detect(kind) {
                                    Some(p) => self.settings.dbg_path = p.display().to_string(),
                                    None => self.set_status(format!("{} was not found in PATH or the usual install folders", kind.label()), true),
                                }
                            }
                            if browse {
                                if let Some(p) = rfd::FileDialog::new().set_title("Debugger executable").pick_file() {
                                    self.settings.dbg_path = p.display().to_string();
                                }
                            }
                            if reset_tmpl {
                                let (_, start, bp) = kind.preset();
                                self.settings.dbg_start = start.into();
                                self.settings.dbg_bp = bp.into();
                            }
                        }
                    }
                }
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Close").clicked() {
                    close = true;
                }
                if kind == Popup::Settings && ui.button("Reset to Defaults").clicked() {
                    reset = true;
                }
            });
            if ui.input(|i| i.key_pressed(Key::Escape)) {
                close = true;
            }
        });
        if r.should_close() {
            close = true;
        }
        if reset {
            let recent = std::mem::take(&mut self.settings.recent);
            self.settings = Settings { recent, ..Settings::default() };
            apply_zoom = true;
            ctx.set_theme(self.settings.theme_pref());
        }
        if (self.settings.font_size, self.settings.graph_lines) != before || reset {
            self.apply_fonts(ctx);
            self.graph = None;
        }
        if apply_zoom {
            ctx.set_zoom_factor(self.settings.ui_scale);
        }
        if close {
            if kind == Popup::Settings {
                ctx.set_zoom_factor(self.settings.ui_scale);
                self.settings.save();
            }
            self.popup = None;
        }
    }
}

/// Width of a right-aligned side text, so the name next to it can be shortened.
fn meta_width(ui: &egui::Ui, text: &str) -> f32 {
    if text.is_empty() {
        return 0.0;
    }
    ui.painter().layout_no_wrap(text.to_string(), egui::TextStyle::Monospace.resolve(ui.style()), C_DIM()).size().x + 12.0
}

fn link(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(egui::Label::new(mono(text, C_LINK())).sense(Sense::click()).selectable(false)).on_hover_cursor(CursorIcon::PointingHand)
}

/// Context menu of an instruction.
fn insn_menu(ui: &mut egui::Ui, a: Addr, act: &mut Option<Act>) {
    if ui.button("Comment…").clicked() {
        *act = Some(Act::Comment(a));
        ui.close();
    }
    if ui.button("Cross references").clicked() {
        *act = Some(Act::Xrefs(a));
        ui.close();
    }
    ui.separator();
    if ui.button("Copy instruction").clicked() {
        *act = Some(Act::CopyInsn(a));
        ui.close();
    }
    ui.separator();
    if ui.button("Assemble… (Ctrl+Shift+G)").clicked() {
        *act = Some(Act::Assemble(a));
        ui.close();
    }
    if ui.button("Patch bytes…").clicked() {
        *act = Some(Act::PatchBytes(a));
        ui.close();
    }
    if ui.button("Jump to own code…").clicked() {
        *act = Some(Act::Hook(a));
        ui.close();
    }
    if ui.button("Replace with NOPs").clicked() {
        *act = Some(Act::Nop(a));
        ui.close();
    }
    if ui.button("Revert patch").clicked() {
        *act = Some(Act::Revert(a));
        ui.close();
    }
    ui.separator();
    if ui.button("Toggle breakpoint (F2)").clicked() {
        *act = Some(Act::Breakpoint(a));
        ui.close();
    }
    if ui.button("Run to here (F4)").clicked() {
        *act = Some(Act::RunTo(a));
        ui.close();
    }
}

/// Context menu of a label, a function name or an address operand.
fn label_menu(ui: &mut egui::Ui, a: Addr, name: &str, is_func: bool, act: &mut Option<Act>) {
    if ui.button("Go to").clicked() {
        *act = Some(Act::Go(a));
        ui.close();
    }
    if ui.button("Rename…").clicked() {
        *act = Some(Act::Rename(a));
        ui.close();
    }
    if ui.button("Cross references").clicked() {
        *act = Some(Act::Xrefs(a));
        ui.close();
    }
    if is_func {
        if ui.button("Edit signature…").clicked() {
            *act = Some(Act::EditProto(a));
            ui.close();
        }
        if ui.button("Reset signature").clicked() {
            *act = Some(Act::ClearProto(a));
            ui.close();
        }
    } else if ui.button("Set data type…").clicked() {
        *act = Some(Act::SetData(a));
        ui.close();
    }
    ui.separator();
    if ui.button("Copy name").clicked() {
        *act = Some(Act::CopyText(name.to_string()));
        ui.close();
    }
}

pub(crate) fn parse_pattern(pat: &str) -> Result<Vec<Option<u8>>, String> {
    let pat = pat.trim();
    let v: Vec<Option<u8>> = if pat.len() >= 2 && pat.starts_with('"') && pat.ends_with('"') {
        pat[1..pat.len() - 1].bytes().map(Some).collect()
    } else {
        let mut v = Vec::new();
        for t in pat.split_whitespace() {
            if t == "??" || t == "?" {
                v.push(None);
                continue;
            }
            if t.len() % 2 != 0 {
                return Err(format!("bad byte '{}'", t));
            }
            for i in (0..t.len()).step_by(2) {
                v.push(Some(u8::from_str_radix(&t[i..i + 2], 16).map_err(|_| format!("bad byte '{}'", t))?));
            }
        }
        v
    };
    if v.is_empty() {
        Err("empty pattern".into())
    } else {
        Ok(v)
    }
}

impl App {
    fn inject_clicks(&mut self, raw: &mut egui::RawInput) {
        let Some((_, frame)) = &self.shot else { return };
        let Ok(spec) = std::env::var("RG_CLICKS") else { return };
        let f = *frame as usize;
        for (i, c) in spec.split(';').enumerate() {
            // `k Down` presses a key
            if let Some(name) = c.trim().strip_prefix("k ") {
                if f == 8 + i * 6 {
                    if let Some(key) = Key::from_name(name.trim()) {
                        raw.events.push(egui::Event::Key { key, physical_key: None, pressed: true, repeat: false, modifiers: Default::default() });
                    }
                }
                continue;
            }
            let right = c.trim().starts_with('r');
            let button = if right { egui::PointerButton::Secondary } else { egui::PointerButton::Primary };
            let (c, to) = match c.split_once('>') {
                Some((from, to)) => (from, to.split_once(',').and_then(|(x, y)| Some(Pos2::new(x.trim().parse().ok()?, y.trim().parse().ok()?)))),
                None => (c, None),
            };
            let Some((x, y)) = c.trim().trim_start_matches('r').split_once(',') else { continue };
            let (Ok(x), Ok(y)) = (x.trim().parse::<f32>(), y.trim().parse::<f32>()) else { continue };
            let at = 8 + i * 6;
            let pos = Pos2::new(x, y);
            if let Some(to) = to {
                let button = egui::PointerButton::Primary;
                if f + 2 == at || f == at {
                    raw.events.push(egui::Event::PointerMoved(pos));
                }
                if f == at {
                    raw.events.push(egui::Event::PointerButton { pos, button, pressed: true, modifiers: Default::default() });
                } else if f == at + 1 {
                    raw.events.push(egui::Event::PointerMoved(pos.lerp(to, 0.5)));
                } else if f == at + 2 || f == at + 3 {
                    raw.events.push(egui::Event::PointerMoved(to));
                } else if f == at + 4 {
                    raw.events.push(egui::Event::PointerButton { pos: to, button, pressed: false, modifiers: Default::default() });
                }
                continue;
            }
            if f + 2 == at {
                // hover first: menu items ignore a press that arrives with the pointer
                raw.events.push(egui::Event::PointerMoved(pos));
            } else if f == at {
                raw.events.push(egui::Event::PointerMoved(pos));
                raw.events.push(egui::Event::PointerButton { pos, button, pressed: true, modifiers: Default::default() });
            } else if f == at + 1 {
                raw.events.push(egui::Event::PointerButton { pos, button, pressed: false, modifiers: Default::default() });
            } else if f == at + 2 {
                raw.events.push(egui::Event::PointerMoved(pos));
            }
        }
    }
}

impl eframe::App for App {
    fn on_exit(&mut self) {
        self.dock.save();
    }

    /// Self-test: RG_CLICKS="x,y;x,y" clicks at logical points, one every 6 frames
    /// from frame 8; "x,y>x2,y2" drags.
    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw: &mut egui::RawInput) {
        self.inject_clicks(raw);
        // where the pointer is, also outside the window, for dragging tabs out
        if raw.viewport_id == egui::ViewportId::ROOT {
            for e in &raw.events {
                match e {
                    egui::Event::PointerMoved(p) => self.dock.pointer = Some(*p),
                    egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed, .. } => {
                        self.dock.pointer = Some(*pos);
                        self.dock.released |= !pressed;
                    }
                    _ => {}
                }
            }
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if !self.applied {
            self.applied = true;
            self.apply_fonts(&ctx);
            ctx.set_theme(self.settings.theme_pref());
            ctx.set_zoom_factor(self.settings.ui_scale);
        }
        LIGHT.store(ctx.theme() == egui::Theme::Light, std::sync::atomic::Ordering::Relaxed);
        if let Some(t) = self.pending_title.take() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(t));
        }
        self.debug_poll(&ctx);
        self.analyzers_poll(&ctx);
        // self-test: RG_ANALYZE=static|coverage|calls
        if self.shot.as_ref().map(|s| s.1 == 2).unwrap_or(false) {
            match std::env::var("RG_ANALYZE").as_deref() {
                Ok("static") => self.run_static(),
                Ok("coverage") => self.run_dynamic(crate::trace::Kind::Coverage),
                Ok("calls") => self.run_dynamic(crate::trace::Kind::Calls),
                _ => {}
            }
        }
        // self-test: RG_DEBUG=name sets a breakpoint there and starts the program
        if self.shot.as_ref().map(|s| s.1 == 2).unwrap_or(false) {
            if let Some(a) = std::env::var("RG_DEBUG").ok().and_then(|n| self.s.resolve(&n)) {
                self.s.use_project = false;
                self.toggle_breakpoint(a);
                self.debug_continue();
            }
        }
        // self-test: RG_SCRIPT=file.rhai runs it
        if self.shot.as_ref().map(|s| s.1 == 2).unwrap_or(false) {
            if let Some(p) = std::env::var_os("RG_SCRIPT") {
                self.run_script_file(PathBuf::from(p));
            }
        }
        self.shortcuts(&ctx);
        self.export_tick(&ctx);
        if let Some(t) = self.pending_copy.take() {
            ctx.copy_text(t);
        }
        if let Ok(t) = std::env::var("RG_THEME") {
            if self.shot.as_ref().map(|s| s.1 == 1).unwrap_or(false) {
                self.settings.theme = t;
                ctx.set_theme(self.settings.theme_pref());
            }
        }

        egui::Panel::top("menubar").show(ui, |ui| {
            egui::MenuBar::new().ui(ui, |ui| self.menu_bar(ui));
        });
        egui::Panel::top("toolbar").exact_size(36.0).show(ui, |ui| self.toolbar(ui));
        if self.show_status {
        egui::Panel::bottom("status").exact_size(22.0).show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                let (m, e) = &self.status;
                ui.label(RichText::new(m).color(if *e { C_ERR() } else { C_DIM() }).small());
                if self.export_job.is_some() && ui.small_button("Cancel").clicked() {
                    self.export_job = None;
                    self.set_status("export cancelled", false);
                }
                if let Some(s) = self.sel {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(format!("selected {}", self.s.prog.format_addr(s))).color(C_DIM()).small());
                    });
                }
            });
        });
        }
        self.dock_ui(ui);
        if !self.dock.focus_elsewhere {
            self.dialog_ui(&ctx);
            self.popup_ui(&ctx);
        }
        if let Some((path, frames)) = &mut self.shot {
            *frames += 1;
            ctx.request_repaint();
            let n_clicks = std::env::var("RG_CLICKS").map(|c| c.split(';').count()).unwrap_or(0) as u32;
            let wait: u32 = std::env::var("RG_WAIT").ok().and_then(|w| w.parse().ok()).unwrap_or(0);
            if *frames == 12 + n_clicks * 6 + wait {
                let path = path.clone();
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(move |img| {
                    let r = save_bmp(&path, &img);
                    eprintln!("screenshot {}: {:?}", path, r);
                    std::process::exit(0);
                })));
            }
        }
    }
}
