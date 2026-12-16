//! The Rex window: sessions sidebar, tabs, split panes, activity, command palette, shortcuts.

use crate::layout::{self, BlockId, Dir, Node};
use crate::resume::ResumeRecord;
use crate::ssh::{self, Host};
use crate::rex;
use crate::status::{Kind, Record, State};
use crate::term::{self, Spawn, Term};
use crate::theme::{self, Theme, mix};
use crate::update;
use egui::{Align2, Color32, FontId, Key, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2, pos2, vec2};
use ghostty_vt::terminal::ScrollViewport;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub const VERSION: &str = concat!("Kinglet ", env!("CARGO_PKG_VERSION"));

#[derive(Serialize, Deserialize, Clone)]
pub struct Window {
    pub id: u64,
    pub label: Option<String>,
    pub root: Node,
    pub focused: BlockId,
    #[serde(default)]
    pub zoomed: bool,
    #[serde(default)]
    pub unread: bool,
    /// Floating panes over the layout, back to front.
    #[serde(default)]
    pub floats: Vec<Float>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Float {
    pub id: u64,
    /// [x, y, w, h] as fractions of the window, as the Rex server describes floating layers.
    pub bounds: [f32; 4],
    pub minimized: bool,
    pub root: Node,
}

/// Where a new floating pane goes (estimated: centred, 60% of the window).
const FLOAT_BOUNDS: [f32; 4] = [0.2, 0.15, 0.6, 0.65];

impl Window {
    /// Every pane: the layout's, then the floating ones'.
    pub fn leaves(&self, out: &mut Vec<BlockId>) {
        self.root.leaves(out);
        for f in &self.floats {
            f.root.leaves(out);
        }
    }

    pub fn contains(&self, b: BlockId) -> bool {
        self.root.contains(b) || self.floats.iter().any(|f| f.root.contains(b))
    }

    pub fn float_of(&self, b: BlockId) -> Option<usize> {
        self.floats.iter().position(|f| f.root.contains(b))
    }

    /// Takes a pane out. False when it was the window's last one.
    pub fn remove(&mut self, b: BlockId) -> bool {
        if let Some(i) = self.float_of(b) {
            if !self.floats[i].root.remove(b) {
                self.floats.remove(i);
            }
        } else if !self.root.remove(b) {
            if self.floats.is_empty() {
                return false;
            }
            // The layout's last pane went: the first floating pane takes the layout's place.
            self.root = self.floats.remove(0).root;
        }
        if self.focused == b {
            let mut ids = Vec::new();
            self.leaves(&mut ids);
            self.focused = ids[0];
        }
        self.zoomed = false;
        true
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Session {
    pub id: u64,
    pub name: String,
    pub windows: Vec<Window>,
    pub active: usize,
    #[serde(default)]
    pub collapsed: bool,
    /// Where the session runs: None is this computer, otherwise an SSH host.
    #[serde(default)]
    pub host: Option<Host>,
    /// A session that lives on a Rex server; this app only shows it.
    #[serde(skip)]
    pub rex: Option<RexLink>,
}

#[derive(Clone, Debug)]
pub struct RexLink {
    pub server: String,
    pub session_id: String,
    pub revision: u64,
    /// The active window and focus last told to (or heard from) the server.
    pub sent: (Option<u64>, Option<BlockId>),
}

enum Req {
    List,
    Attach,
    View,
    Ticket(String, String),
    Create,
    Keymap,
    /// client.action: perform the client actions it queues (rex.client.queue).
    Action,
    Other,
}

/// A connected Rex server and the requests waiting for its answers.
struct RexServer {
    name: String,
    target: rex::Target,
    ctl: Arc<rex::Control>,
    rx: std::sync::mpsc::Receiver<rex::Incoming>,
    reqs: HashMap<u64, Req>,
    /// Lost the connection and reconnecting.
    down: bool,
    /// Key bindings from the server's configuration file and scripts (plugins), mode-less ones.
    bindings: Vec<(Vec<String>, String, serde_json::Value)>,
    /// Actions the server performs (configuration file `rex.action`s and block actions).
    actions: Vec<(String, String, String)>,
    /// Keys typed so far of a key sequence such as ctrl+b > c.
    prefix: Vec<(Key, egui::Modifiers)>,
}

impl RexServer {
    fn new(name: String, target: rex::Target, ctl: Arc<rex::Control>, rx: std::sync::mpsc::Receiver<rex::Incoming>) -> Self {
        RexServer { name, target, ctl, rx, reqs: HashMap::new(), down: false, bindings: Vec::new(), actions: Vec::new(), prefix: Vec::new() }
    }

    /// Everything a (re)connected client asks for: events, sessions, and the key map.
    fn sync(&mut self) {
        let id = self.ctl.request("session.attach_all", serde_json::json!({"event_scope": "session"}));
        self.reqs.insert(id, Req::Other);
        let id = self.ctl.request("session.list", serde_json::json!({}));
        self.reqs.insert(id, Req::List);
        self.request_keymap();
    }

    fn request_keymap(&mut self) {
        // The actions this app performs itself, so bindings to them resolve on the server.
        let mut actions: Vec<serde_json::Value> = ACTIONS.iter().map(|(n, t, g)| serde_json::json!({"name": n, "kind": "client", "title": t, "category": g})).collect();
        for (n, t) in [("pane.split", "Split Pane"), ("pane.focus", "Focus Pane"), ("pane.move", "Move Pane"), ("pane.resize", "Resize Pane"), ("client.tab.goto", "Go to Tab"), ("pane.float", "Float Pane"), ("pane.new_floating", "New Floating Pane"), ("pane.minimize_floating", "Minimize Floating Window"), ("pane.minimize_all_floating", "Minimize All Floating Windows"), ("client.url.open", "Open URL")] {
            actions.push(serde_json::json!({"name": n, "kind": "client", "title": t}));
        }
        let id = self.ctl.request("client.keymap", serde_json::json!({"actions": actions, "server_actions": "all"}));
        self.reqs.insert(id, Req::Keymap);
    }
}

type ConnResult = (String, String, String, std::io::Result<rex::DataConn>);

/// Where updating stands.
#[derive(Clone)]
enum Update {
    None,
    Checking,
    UpToDate,
    Available(update::Release),
    Installing(String),
    Ready(String),
    Failed(String),
}

struct Retry {
    target: rex::Target,
    attempt: u32,
    at: f64,
    why: String,
}
type CtlResult = (String, rex::Target, bool, std::io::Result<(Arc<rex::Control>, std::sync::mpsc::Receiver<rex::Incoming>)>);

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq)]
pub enum Appearance {
    Dark,
    Light,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Settings {
    pub appearance: Appearance,
    pub theme_dark: String,
    pub theme_light: String,
    pub font_size: f32,
    pub sidebar: bool,
    pub activity: bool,
    pub activity_by_priority: bool,
    pub idle_in_activity: bool,
    pub tabs_on_top: bool,
    pub startup_command: String,
    pub copy_on_select: bool,
    pub inactive_opacity: f32,
    #[serde(default)]
    pub hosts: Vec<Host>,
    /// Terminal font family; empty is the system's monospace font.
    #[serde(default)]
    pub font_family: String,
    /// Changed shortcuts: action → keys ("ctrl+shift+d"), empty for none.
    #[serde(default)]
    pub shortcuts: std::collections::BTreeMap<String, String>,
    /// Look for a new release on GitHub at start and once a day.
    #[serde(default = "yes")]
    pub check_updates: bool,
    /// Rex sessions detached from this app (session ids): not shown, listed to attach again.
    #[serde(default)]
    pub detached: std::collections::BTreeSet<String>,
}

fn yes() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            appearance: Appearance::Dark,
            theme_dark: "merino-dark".into(),
            theme_light: "merino-light".into(),
            font_size: DEFAULT_FONT,
            sidebar: true,
            activity: false,
            activity_by_priority: false,
            idle_in_activity: false,
            tabs_on_top: true,
            startup_command: String::new(),
            copy_on_select: false,
            inactive_opacity: INACTIVE_OPACITY,
            hosts: Vec::new(),
            font_family: String::new(),
            shortcuts: Default::default(),
            check_updates: true,
            detached: Default::default(),
        }
    }
}

// Values read from the original's WorkspaceSettings (see MECHANICS.md for addresses).
const DEFAULT_FONT: f32 = 12.0; // 0x101ded560, used by 0x100a525fe when unset
const FONT_MIN: f32 = 8.0; // 0x101ded4b0, clamp in setter 0x100a4598e
const FONT_MAX: f32 = 64.0; // 0x101ded5c0
const SIDEBAR_W: f32 = 240.0; // 0x101deda98, default in 0x100a525fe
const INACTIVE_OPACITY: f32 = 0.7; // 0x101ded5f0, default from 0x100a4efd3
const OPACITY_MIN: f32 = 0.1; // 0x101ded548, clamp in setter 0x100a4ee18
const OPACITY_MAX: f32 = 1.0; // 0x101ded4a8
const FONT_STEP_SETTINGS: f32 = 0.5; // 0x101ded570 / 0x101ded728 in 0x100606bd2 / 0x100606cbd
const FONT_STEP_KEYS: f32 = 1.0; // estimated: Ghostty's increase_font_size:1
const SAVE_EVERY_S: f64 = 30.0; // estimated
const RESUME_CHECK_S: f64 = 2.0; // estimated
const UPDATE_EVERY_S: f64 = 24.0 * 3600.0;
const CLICK_REPEAT_S: f64 = 0.5; // the usual double-click time; Ghostty asks the system
const EDGE_SCROLL_S: f64 = 0.05; // a selection dragged past the edge scrolls a line this often

/// The font size the original keeps: clamped to 8…64, 12 when not a number (0x100a4598e).
fn clamp_font(f: f32) -> f32 {
    if f.is_finite() { f.clamp(FONT_MIN, FONT_MAX) } else { DEFAULT_FONT }
}

/// Inactive pane opacity: clamped to 0.1…1.0, 0.7 when not a number (0x100a4ee18).
fn clamp_opacity(o: f32) -> f32 {
    if o.is_finite() { o.clamp(OPACITY_MIN, OPACITY_MAX) } else { INACTIVE_OPACITY }
}

#[cfg(test)]
#[path = "mechanics_check.rs"]
mod mechanics_check;
const HEADER_H: f32 = 22.0;
const PAD: f32 = 6.0;
const GAP: f32 = 4.0;

#[derive(Serialize, Deserialize)]
struct BlockSave {
    id: BlockId,
    cwd: String,
    label: Option<String>,
    resume: Option<ResumeRecord>,
    snapshot: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct SavedState {
    version: u32,
    sessions: Vec<Session>,
    current: usize,
    next_id: u64,
    blocks: Vec<BlockSave>,
    settings: Settings,
    #[serde(default)]
    current_rex: Option<String>,
}

struct Pending {
    cwd: String,
    label: Option<String>,
    snapshot: Option<Vec<u8>>,
    resume: Option<ResumeRecord>,
    typed: Option<String>,
}

enum Input {
    RenameSession(u64),
    RenameTab(u64),
    RenamePane(BlockId),
    GoToDirectory,
    InsertPath,
    AddHost,
}

enum Overlay {
    None,
    Palette { query: String, sel: usize },
    Sessions { query: String, sel: usize },
    Themes { query: String, sel: usize, before: String },
    Hosts { query: String, sel: usize, remove: bool },
    Input { title: String, text: String, what: Input },
    /// A question from a server action (rex.ui.input / rex.ui.pick).
    Prompt { server: String, call_id: String, action: String, prompt: serde_json::Value, text: String, sel: usize, chosen: std::collections::HashSet<String> },
}

struct Find {
    query: String,
    result: (Option<usize>, usize),
    focus: bool,
}

struct Shot {
    path: std::path::PathBuf,
    frames: u32,
    requested: bool,
    done: Arc<AtomicBool>,
}

#[derive(Clone, Copy, PartialEq)]
struct Chord {
    ctrl: bool,
    shift: bool,
    alt: bool,
    key: Key,
}

fn parse_chord(s: &str) -> Chord {
    let mut c = Chord { ctrl: false, shift: false, alt: false, key: Key::Escape };
    for p in s.split('+') {
        match p {
            "ctrl" => c.ctrl = true,
            "shift" => c.shift = true,
            "alt" => c.alt = true,
            k => {
                c.key = match k {
                    "enter" => Key::Enter,
                    "tab" => Key::Tab,
                    "pageup" => Key::PageUp,
                    "pagedown" => Key::PageDown,
                    "home" => Key::Home,
                    "end" => Key::End,
                    "left" => Key::ArrowLeft,
                    "right" => Key::ArrowRight,
                    "up" => Key::ArrowUp,
                    "down" => Key::ArrowDown,
                    "comma" => Key::Comma,
                    "period" => Key::Period,
                    "slash" => Key::Slash,
                    "minus" => Key::Minus,
                    "equals" => Key::Equals,
                    "[" => Key::OpenBracket,
                    "]" => Key::CloseBracket,
                    "f3" => Key::F3,
                    "plus" => Key::Plus,
                    d if d.len() == 1 && d.as_bytes()[0].is_ascii_digit() => Key::from_name(d).unwrap_or(Key::Escape),
                    other => Key::ALL.iter().copied().find(|k| k.name().eq_ignore_ascii_case(other)).unwrap_or(Key::Escape),
                }
            }
        }
    }
    c
}

fn chord_label(s: &str) -> String {
    s.split('+')
        .map(|p| match p {
            "ctrl" => "Ctrl".to_string(),
            "shift" => "Shift".to_string(),
            "alt" => "Alt".to_string(),
            "pageup" => "PgUp".to_string(),
            "pagedown" => "PgDn".to_string(),
            "comma" => ",".to_string(),
            "period" => ".".to_string(),
            "slash" => "/".to_string(),
            "minus" => "-".to_string(),
            "equals" => "=".to_string(),
            "left" => "←".to_string(),
            "right" => "→".to_string(),
            "up" => "↑".to_string(),
            "down" => "↓".to_string(),
            o => {
                let mut c = o.chars();
                c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
            }
        })
        .collect::<Vec<_>>()
        .join("+")
}

/// Default Linux shortcuts. The Mac app's `cmd` combinations are moved to Ctrl+Shift (and
/// Ctrl+Alt where two would collide), because plain Ctrl keys belong to the shell.
const KEYMAP: &[(&str, &str)] = &[
    ("ctrl+shift+w", "client.close"),
    ("ctrl+shift+p", "client.palette.toggle"),
    ("ctrl+comma", "client.settings"),
    ("f1", "client.key_hints.show"),
    ("ctrl+shift+n", "session.new"),
    ("ctrl+alt+n", "session.new.on_host"),
    ("ctrl+shift+k", "session.switch"),
    ("ctrl+alt+shift+t", "session.undo_close"),
    ("ctrl+shift+t", "client.tab.new"),
    ("ctrl+alt+w", "client.tab.close"),
    ("ctrl+tab", "client.tab.next"),
    ("ctrl+shift+tab", "client.tab.previous"),
    ("alt+1", "client.tab.goto:1"),
    ("alt+2", "client.tab.goto:2"),
    ("alt+3", "client.tab.goto:3"),
    ("alt+4", "client.tab.goto:4"),
    ("alt+5", "client.tab.goto:5"),
    ("alt+6", "client.tab.goto:6"),
    ("alt+7", "client.tab.goto:7"),
    ("alt+8", "client.tab.goto:8"),
    ("alt+9", "client.tab.goto:9"),
    ("ctrl+shift+pageup", "client.tab.move.backward"),
    ("ctrl+shift+pagedown", "client.tab.move.forward"),
    ("ctrl+alt+u", "client.tab.unread"),
    ("ctrl+shift+d", "pane.split.right"),
    ("ctrl+shift+e", "pane.split.down"),
    ("ctrl+alt+shift+left", "pane.split.left"),
    ("ctrl+alt+shift+right", "pane.split.right"),
    ("ctrl+alt+shift+up", "pane.split.up"),
    ("ctrl+alt+shift+down", "pane.split.down"),
    ("ctrl+alt+enter", "pane.split.auto"),
    ("ctrl+shift+left", "pane.focus.left"),
    ("ctrl+shift+right", "pane.focus.right"),
    ("ctrl+shift+up", "pane.focus.up"),
    ("ctrl+shift+down", "pane.focus.down"),
    ("ctrl+shift+]", "pane.focus_next"),
    ("ctrl+shift+[", "pane.focus_previous"),
    ("ctrl+alt+[", "client.navigate.back"),
    ("ctrl+alt+]", "client.navigate.forward"),
    ("ctrl+shift+enter", "pane.zoom"),
    // Mac: alt+cmd+enter, alt+cmd+m, alt+shift+cmd+enter.
    ("ctrl+alt+shift+f", "pane.float"),
    ("ctrl+alt+m", "pane.minimize_floating"),
    ("ctrl+alt+shift+m", "pane.minimize_all_floating"),
    ("ctrl+shift+g", "pane.go_to_directory"),
    ("ctrl+alt+i", "pane.insert_path"),
    ("ctrl+shift+c", "pane.copy"),
    ("ctrl+shift+v", "pane.paste"),
    ("ctrl+shift+a", "pane.select_all"),
    ("shift+pageup", "client.scroll.page_up"),
    ("shift+pagedown", "client.scroll.page_down"),
    ("shift+home", "client.scroll.top"),
    ("shift+end", "client.scroll.bottom"),
    ("ctrl+shift+f", "client.find.open"),
    ("f3", "client.find.next"),
    ("shift+f3", "client.find.previous"),
    ("ctrl+shift+equals", "client.font.increase"),
    ("ctrl+shift+minus", "client.font.decrease"),
    ("ctrl+shift+0", "client.font.reset"),
    // Ghostty's Linux font keys, which the original's terminal core uses.
    ("ctrl+equals", "client.font.increase"),
    ("ctrl+plus", "client.font.increase"),
    ("ctrl+minus", "client.font.decrease"),
    ("ctrl+0", "client.font.reset"),
    ("ctrl+shift+slash", "client.sidebar.toggle"),
    ("ctrl+shift+period", "client.sidebar.activity.toggle"),
    ("ctrl+alt+f", "client.sidebar.filter.focus"),
    ("ctrl+shift+s", "client.tab_style.toggle"),
];

/// The actions the palette lists: (name, title, group). Names are the original's.
const ACTIONS: &[(&str, &str, &str)] = &[
    ("client.palette.toggle", "Command Palette…", "App"),
    ("client.settings", "Settings…", "App"),
    ("client.key_hints.show", "Show Keyboard Shortcuts", "App"),
    ("client.version.copy", "Copy Version Info", "App"),
    ("client.update.check", "Check for Updates", "App"),
    ("client.close", "Close", "Window"),
    ("session.new", "New Session", "Session"),
    ("session.new.on_host", "New Session on Host…", "Session"),
    ("session.switch", "Change Session…", "Session"),
    ("session.next", "Next Session", "Session"),
    ("session.previous", "Previous Session", "Session"),
    ("session.rename", "Rename Session", "Session"),
    ("session.close", "Close Session", "Session"),
    ("session.detach", "Detach Session", "Session"),
    ("session.undo_close", "Undo Close", "Session"),
    ("session.refresh", "Refresh Sessions", "Session"),
    ("session.collapse", "Collapse Session", "Session"),
    ("session.expand", "Expand Session", "Session"),
    ("session.collapse_others", "Collapse Other Sessions", "Session"),
    ("client.host.add", "Add Remote Host…", "Host"),
    ("client.host.remove", "Remove Host…", "Host"),
    ("client.tab.new", "New Tab", "Tab"),
    ("client.tab.close", "Close Tab", "Tab"),
    ("client.tab.close_others", "Close Other Tabs", "Tab"),
    ("client.tab.rename", "Rename Tab", "Tab"),
    ("client.tab.next", "Show Next Tab", "Tab"),
    ("client.tab.previous", "Show Previous Tab", "Tab"),
    ("client.tab.move.backward", "Move Tab Backward", "Tab"),
    ("client.tab.move.forward", "Move Tab Forward", "Tab"),
    ("client.tab.move_to_previous_session", "Move Tab to Previous Session", "Tab"),
    ("client.tab.move_to_next_session", "Move Tab to Next Session", "Tab"),
    ("client.tab.unread", "Mark as Unread", "Tab"),
    ("pane.split.left", "Split Pane Left", "Pane"),
    ("pane.split.right", "Split Pane Right", "Pane"),
    ("pane.split.up", "Split Pane Up", "Pane"),
    ("pane.split.down", "Split Pane Down", "Pane"),
    ("pane.split.auto", "Split Pane Best Fit", "Pane"),
    ("pane.focus.left", "Focus Pane Left", "Pane"),
    ("pane.focus.right", "Focus Pane Right", "Pane"),
    ("pane.focus.up", "Focus Pane Up", "Pane"),
    ("pane.focus.down", "Focus Pane Down", "Pane"),
    ("pane.focus_next", "Focus Next Pane", "Pane"),
    ("pane.focus_previous", "Focus Previous Pane", "Pane"),
    ("client.navigate.back", "Navigate Back", "Pane"),
    ("client.navigate.forward", "Navigate Forward", "Pane"),
    ("pane.move.left", "Move Pane Left", "Pane"),
    ("pane.move.right", "Move Pane Right", "Pane"),
    ("pane.move.up", "Move Pane Up", "Pane"),
    ("pane.move.down", "Move Pane Down", "Pane"),
    ("pane.zoom", "Zoom Pane", "Pane"),
    ("pane.float", "Float Pane", "Pane"),
    ("pane.new_floating", "New Floating Pane", "Pane"),
    ("pane.minimize_floating", "Minimize Floating Window", "Pane"),
    ("pane.minimize_all_floating", "Minimize All Floating Windows", "Pane"),
    ("pane.close", "Close Pane", "Pane"),
    ("pane.close_others", "Close Other Panes", "Pane"),
    ("pane.balance", "Balance Splits", "Pane"),
    ("pane.resize.left", "Resize Pane Left", "Pane"),
    ("pane.resize.right", "Resize Pane Right", "Pane"),
    ("pane.resize.up", "Resize Pane Up", "Pane"),
    ("pane.resize.down", "Resize Pane Down", "Pane"),
    ("pane.move_to_new_tab", "Move Pane to New Tab", "Pane"),
    ("pane.go_to_directory", "Go to Directory…", "Pane"),
    ("pane.insert_path", "Insert Path…", "Pane"),
    ("pane.copy_id", "Copy Block ID", "Pane"),
    ("pane.rename", "Rename Pane", "Pane"),
    ("pane.paste", "Paste into Pane", "Pane"),
    ("pane.copy", "Copy from Pane", "Pane"),
    ("pane.select_all", "Select All in Pane", "Pane"),
    ("client.scroll.page_up", "Scroll Page Up", "Pane"),
    ("client.scroll.page_down", "Scroll Page Down", "Pane"),
    ("client.scroll.top", "Scroll to Top", "Pane"),
    ("client.scroll.bottom", "Scroll to Bottom", "Pane"),
    ("com.superlogical.terminal.clear", "Clear Terminal", "Pane"),
    ("client.find.open", "Find…", "Find"),
    ("client.find.next", "Find Next", "Find"),
    ("client.find.previous", "Find Previous", "Find"),
    ("client.font.increase", "Increase Font Size", "View"),
    ("client.font.decrease", "Decrease Font Size", "View"),
    ("client.font.reset", "Reset Font Size", "View"),
    ("client.sidebar.toggle", "Toggle Sidebar", "View"),
    ("client.sidebar.activity.toggle", "Toggle Activity", "View"),
    ("client.sidebar.activity.by_session", "Show Activity by Session", "View"),
    ("client.sidebar.activity.by_priority", "Show Activity by Priority", "View"),
    ("client.sidebar.filter.focus", "Focus Tab Filter", "View"),
    ("client.tab_style.toggle", "Toggle Toolbar Layout", "View"),
    ("client.theme.change", "Change Theme…", "View"),
    ("client.appearance.switch_mode", "Switch Appearance Mode", "View"),
];

/// The keys shown for an action: the changed ones, else its first default.
fn shortcut_of(changed: &std::collections::BTreeMap<String, String>, action: &str) -> Option<String> {
    match changed.get(action) {
        Some(k) => (!k.is_empty()).then(|| k.clone()),
        None => KEYMAP.iter().find(|(_, a)| *a == action).map(|(k, _)| k.to_string()),
    }
}

/// Every action that can have a shortcut, palette order first, each once.
fn bindable() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = ACTIONS.iter().map(|a| a.0).collect();
    for (_, a) in KEYMAP {
        if !out.contains(a) {
            out.push(a);
        }
    }
    out
}

fn action_title(action: &str) -> String {
    if let Some(n) = action.strip_prefix("client.tab.goto:") {
        return format!("Go to Tab {n}");
    }
    ACTIONS.iter().find(|a| a.0 == action).map(|a| a.1.to_string()).unwrap_or_else(|| action.to_string())
}

fn action_group(action: &str) -> &'static str {
    ACTIONS.iter().find(|a| a.0 == action).map(|a| a.2).unwrap_or("Tabs")
}

/// The defaults, with changed actions replaced by their new keys (an action may have
/// several default chords, e.g. Ctrl+= and Ctrl+Plus).
fn build_keymap(changed: &std::collections::BTreeMap<String, String>) -> Vec<(Chord, &'static str)> {
    let mut out = Vec::new();
    for a in bindable() {
        match changed.get(a) {
            Some(k) if k.is_empty() => {}
            Some(k) => out.push((parse_chord(k), a)),
            None => out.extend(KEYMAP.iter().filter(|(_, x)| *x == a).map(|(k, _)| (parse_chord(k), a))),
        }
    }
    out
}

/// The inverse of parse_chord.
fn chord_name(c: Chord) -> String {
    let key = match c.key {
        Key::ArrowLeft => "left".to_string(),
        Key::ArrowRight => "right".to_string(),
        Key::ArrowUp => "up".to_string(),
        Key::ArrowDown => "down".to_string(),
        Key::OpenBracket => "[".to_string(),
        Key::CloseBracket => "]".to_string(),
        Key::PageUp => "pageup".to_string(),
        Key::PageDown => "pagedown".to_string(),
        k => k.name().to_lowercase(),
    };
    let mut out = String::new();
    for (on, m) in [(c.ctrl, "ctrl+"), (c.alt, "alt+"), (c.shift, "shift+")] {
        if on {
            out.push_str(m);
        }
    }
    out + &key
}

fn fuzzy(hay: &str, needle: &str) -> bool {
    let hay = hay.to_lowercase();
    needle.to_lowercase().split_whitespace().all(|w| hay.contains(w))
}

fn state_dir() -> std::path::PathBuf {
    dirs::state_dir().unwrap_or_else(|| std::path::PathBuf::from(term::home()).join(".local/state")).join("rex-linux") // the name before Kinglet; kept so saved sessions carry over
}

fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(bytes)?;
    std::fs::rename(&tmp, path)
}

fn c32(c: ghostty_vt::style::RgbColor) -> Color32 {
    Color32::from_rgb(c.r, c.g, c.b)
}

fn short_path(p: &str) -> String {
    let home = term::home();
    if p == home {
        "~".into()
    } else if let Some(r) = p.strip_prefix(&(home + "/")) {
        format!("~/{r}")
    } else {
        p.to_string()
    }
}

/// The system's monospace font, plus a Nerd Font for prompt symbols when one is installed.
fn install_fonts(ctx: &egui::Context, family: &str) {
    let run = |args: &[&str]| {
        std::process::Command::new(args[0]).args(&args[1..]).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    };
    // No spacing filter here: coding fonts like Iosevka/Pragmasevka are "dual" (spacing=90), not mono.
    let pattern = if family.is_empty() { "monospace".to_string() } else { format!("{family}:style=Regular") };
    let mono = run(&["fc-match", "-f", "%{file}", &pattern]).filter(|f| !f.is_empty());
    let first = |o: String| {
        let files: Vec<String> = o.lines().map(|l| l.trim_end_matches(&[':', ' '][..]).to_string()).filter(|l| !l.is_empty()).collect();
        files.iter().find(|f| f.contains("Regular")).or(files.first()).cloned()
    };
    let nerd = run(&["fc-list", ":charset=e0b0 f015:spacing=mono", "file"]).and_then(first).or_else(|| run(&["fc-list", ":charset=e0b0 f015", "file"]).and_then(first));
    let mut fonts = egui::FontDefinitions::default();
    let mut add = |name: &str, path: Option<String>, front: bool| {
        let Some(bytes) = path.and_then(|p| std::fs::read(p).ok()) else { return };
        fonts.font_data.insert(name.into(), Arc::new(egui::FontData::from_owned(bytes)));
        for fam in [egui::FontFamily::Monospace, egui::FontFamily::Proportional] {
            let list = fonts.families.entry(fam.clone()).or_default();
            if front && fam == egui::FontFamily::Monospace {
                list.insert(0, name.into());
            } else {
                list.push(name.into());
            }
        }
    };
    add("system-mono", mono, true);
    add("nerd-symbols", nerd, false);
    ctx.set_fonts(fonts);
}

/// Finds an installed font for a character the fonts above lack (Japanese, Chinese, Korean,
/// Thai, Arabic, emoji...). egui asks once per character, and the font found then serves the
/// rest of its script too.
fn fallback_font(req: &egui::epaint::text::FallbackRequest<'_>) -> Option<egui::epaint::text::FontInsert> {
    let c = req.cluster.chars().next()?;
    let generic = match req.family {
        _ if c as u32 >= 0x1F000 && (c as u32) < 0x20000 => "emoji",
        egui::FontFamily::Monospace => "monospace",
        _ => "sans-serif",
    };
    let out = std::process::Command::new("fc-match").args(["-f", "%{file}\t%{index}\t%{charset}", &format!("{generic}:charset={:x}", c as u32)]).output().ok()?;
    let out = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut parts = out.splitn(3, '\t');
    let (file, index, charset) = (parts.next()?, parts.next()?.parse::<u32>().ok()? & 0xffff, parts.next()?);
    // fc-match always names some font, even when none has the character.
    if !in_charset(charset, c) {
        return None;
    }
    let mut bytes = std::fs::read(file).ok()?;
    hide_mono_bitmaps(&mut bytes);
    let mut data = egui::FontData::from_owned(bytes);
    data.index = index;
    Some(egui::epaint::text::FontInsert {
        name: format!("{file}:{index}"),
        data,
        families: vec![egui::epaint::text::InsertFontFamily { family: req.family.clone(), priority: egui::epaint::text::FontPriority::Lowest }],
    })
}

/// Whether fontconfig's charset ("20-7e a0 3041-3096", in hex) has `c`.
fn in_charset(charset: &str, c: char) -> bool {
    let hex = |s: &str| u32::from_str_radix(s, 16).ok();
    charset.split_whitespace().any(|r| {
        let (a, b) = r.split_once('-').unwrap_or((r, r));
        matches!((hex(a), hex(b)), (Some(a), Some(b)) if (a..=b).contains(&(c as u32)))
    })
}

/// Older CJK fonts carry one-colour bitmaps (an EBDT table), which egui draws in white whatever
/// the text colour. Renaming the table makes it use the font's outlines, which take the colour.
fn hide_mono_bitmaps(font: &mut [u8]) {
    let u32_at = |f: &[u8], o: usize| f.get(o..o + 4).map(|b| u32::from_be_bytes(b.try_into().unwrap()) as usize);
    // A collection (.ttc) holds several fonts, each with its own table list.
    let starts: Vec<usize> = if font.starts_with(b"ttcf") { (0..u32_at(font, 8).unwrap_or(0).min(256)).filter_map(|i| u32_at(font, 12 + 4 * i)).collect() } else { vec![0] };
    for start in starts {
        let tables = font.get(start + 4..start + 6).map_or(0, |b| u16::from_be_bytes([b[0], b[1]]) as usize);
        for i in 0..tables {
            let at = start + 12 + 16 * i;
            if font.get(at..at + 4) == Some(b"EBDT") {
                font[at + 3] = b'S'; // keeps the list sorted, which lookups rely on
            }
        }
    }
}

fn chevron(p: &egui::Painter, c: Pos2, open: bool, col: Color32) {
    let pts = if open {
        vec![c + vec2(-3.5, -2.0), c + vec2(3.5, -2.0), c + vec2(0.0, 2.5)]
    } else {
        vec![c + vec2(-2.0, -3.5), c + vec2(2.5, 0.0), c + vec2(-2.0, 3.5)]
    };
    p.add(egui::Shape::convex_polygon(pts, col, Stroke::NONE));
}

pub struct RexApp {
    sessions: Vec<Session>,
    current: usize,
    next_id: u64,
    terms: HashMap<BlockId, Term>,
    pending: HashMap<BlockId, Pending>,
    settings: Settings,
    themes: Vec<Theme>,
    overlay: Overlay,
    find: Option<Find>,
    closed: Vec<(u64, String)>,
    history: Vec<(u64, u64, BlockId)>,
    hist_pos: usize,
    notice: Option<(String, f64)>,
    shot: Option<Shot>,
    rects: Vec<(BlockId, layout::Rect)>,
    cell: Vec2,
    /// The pane a mouse selection is being made in.
    selecting: Option<BlockId>,
    /// The last left click (pane, cell, time, count), to count double and triple clicks.
    last_click: Option<(BlockId, (u16, u32), f64, u32)>,
    /// When a selection dragged past the edge last scrolled.
    edge_scrolled: f64,
    /// The pane and button of a press reported to a program, and the last cell motion was reported for.
    mouse_down: Option<(BlockId, ghostty_vt::mouse::Button)>,
    mouse_cell: Option<(BlockId, (u16, u32))>,
    scroll_acc: f32,
    filter: String,
    focus_filter: bool,
    settings_open: bool,
    shortcuts_open: bool,
    shortcut_filter: String,
    /// The action whose new shortcut the next key press sets.
    recording: Option<&'static str>,
    families: Option<Vec<String>>,
    persist: bool,
    last_save: f64,
    last_check: f64,
    keymap: Vec<(Chord, &'static str)>,
    last_term_size: (u16, u16),
    ctx: egui::Context,
    servers: Vec<RexServer>,
    /// Server object IDs (sessions, windows, blocks) and the app's own numbers for them.
    rids: HashMap<String, u64>,
    streams: std::collections::HashSet<String>,
    owned: std::collections::HashSet<String>,
    select_rex: Option<String>,
    conn_ch: (std::sync::mpsc::Sender<ConnResult>, std::sync::mpsc::Receiver<ConnResult>),
    ctl_ch: (std::sync::mpsc::Sender<CtlResult>, std::sync::mpsc::Receiver<CtlResult>),
    connecting: std::collections::HashSet<String>,
    /// Hosts that couldn't be reached: why, and when to try again (never, for one the person
    /// asked for; they retry from the Hosts list).
    retry: HashMap<String, Retry>,
    /// Connections in flight that were disconnected meanwhile: dropped when they arrive.
    cancelled: std::collections::HashSet<String>,
    /// Hosts reachable over SSH that run no Rex server: their sessions are plain SSH ones.
    plain: std::collections::HashSet<String>,
    /// Rex sessions not shown as tabs (server, session id, label, detached): empty ones, which
    /// can get a terminal, and ones detached from this app, which can be attached again.
    empty: Vec<(String, String, String, bool)>,
    /// Images (Kitty graphics) on screen: (pane, image id, generation) → texture.
    textures: HashMap<(BlockId, u32, u64), egui::TextureHandle>,
    update: Update,
    update_ch: (std::sync::mpsc::Sender<Update>, std::sync::mpsc::Receiver<Update>),
    /// When the app last looked for a release (egui time), to look again a day later.
    update_checked: Option<f64>,
}

impl RexApp {
    pub fn new(ctx: &egui::Context, screenshot: Option<std::path::PathBuf>) -> Self {
        let mut app = RexApp {
            sessions: Vec::new(),
            current: 0,
            next_id: 1,
            terms: HashMap::new(),
            pending: HashMap::new(),
            settings: Settings::default(),
            themes: theme::all(),
            overlay: Overlay::None,
            find: None,
            closed: Vec::new(),
            history: Vec::new(),
            hist_pos: 0,
            notice: None,
            shot: None,
            rects: Vec::new(),
            cell: vec2(8.0, 16.0),
            selecting: None,
            last_click: None,
            edge_scrolled: 0.0,
            mouse_down: None,
            mouse_cell: None,
            scroll_acc: 0.0,
            filter: String::new(),
            focus_filter: false,
            settings_open: false,
            shortcuts_open: false,
            shortcut_filter: String::new(),
            recording: None,
            families: None,
            persist: screenshot.is_none(),
            last_save: 0.0,
            last_check: 0.0,
            keymap: KEYMAP.iter().map(|(k, a)| (parse_chord(k), *a)).collect(),
            last_term_size: (24, 80),
            ctx: ctx.clone(),
            servers: Vec::new(),
            rids: HashMap::new(),
            streams: Default::default(),
            owned: Default::default(),
            select_rex: None,
            conn_ch: std::sync::mpsc::channel(),
            ctl_ch: std::sync::mpsc::channel(),
            connecting: Default::default(),
            retry: HashMap::new(),
            cancelled: Default::default(),
            plain: Default::default(),
            empty: Vec::new(),
            textures: HashMap::new(),
            update: Update::None,
            update_ch: std::sync::mpsc::channel(),
            update_checked: None,
        };
        // Ctrl+Q belongs to the terminal's programs (editors close with it); egui would quit.
        ctx.options_mut(|o| {
            o.zoom_with_keyboard = false;
            o.quit_shortcuts.clear();
        });
        match screenshot {
            Some(path) => {
                app.demo();
                // For checking against a real Rex server: REX_DEMO_HOST=<ssh host>.
                if let Ok(h) = std::env::var("REX_DEMO_HOST") {
                    let t = if h.starts_with('/') { rex::Target::Local(h.clone().into()) } else { rex::Target::Ssh(h.clone()) };
                    app.rex_connect(h, t, true);
                }
                app.shot = Some(Shot { path, frames: 0, requested: false, done: Arc::new(AtomicBool::new(false)) });
            }
            None => {
                if !app.load() {
                    app.new_session(None);
                }
                // Keepers of panes the app no longer knows (e.g. lost state) would run forever.
                let mut keep = std::collections::HashSet::new();
                for s in &app.sessions {
                    for w in &s.windows {
                        let mut ids = Vec::new();
                        w.leaves(&mut ids);
                        keep.extend(ids);
                    }
                }
                crate::hold::end_orphans(&keep);
                // A Rex server on this computer, and saved hosts that run one, show their sessions.
                if let Some(t) = rex::Target::local() {
                    app.rex_connect("This computer".into(), t, false);
                }
                for h in app.settings.hosts.clone() {
                    app.rex_connect(h.name.clone(), rex::Target::Ssh(h.address.clone()), false);
                }
            }
        }
        app.keymap = build_keymap(&app.settings.shortcuts);
        ctx.add_font_provider(Arc::new(fallback_font));
        install_fonts(ctx, &app.settings.font_family);
        term::install_png_decoder();
        app
    }

    /// Monospace font families installed on this computer.
    fn font_families() -> Vec<String> {
        // fontconfig spacing: 90 dual (Iosevka family), 100 mono, 110 charcell.
        let out = std::process::Command::new("fc-list").args([":", "family", "spacing"]).output().ok();
        let mut v: Vec<String> = out
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter_map(|l| {
                        let (fam, spacing) = l.rsplit_once(":spacing=")?;
                        (spacing.trim().parse::<u32>().ok()? >= 90).then(|| fam.split(',').next().unwrap_or(fam).trim().to_string())
                    })
                    .filter(|f| !f.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        v.sort_by_key(|f| f.to_lowercase());
        v.dedup();
        v
    }

    // ---------- model helpers ----------

    fn alloc(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id - 1
    }

    fn theme(&self) -> &Theme {
        let id = match self.settings.appearance {
            Appearance::Dark => &self.settings.theme_dark,
            Appearance::Light => &self.settings.theme_light,
        };
        self.themes.iter().find(|t| &t.id == id).unwrap_or(&self.themes[0])
    }

    fn new_block(&mut self, cwd: String) -> BlockId {
        let id = self.alloc();
        self.pending.insert(id, Pending { cwd, label: None, snapshot: None, resume: None, typed: None });
        id
    }

    fn new_window(&mut self, cwd: String) -> Window {
        let b = self.new_block(cwd);
        Window { id: self.alloc(), label: None, root: Node::Leaf(b), focused: b, zoomed: false, unread: false, floats: Vec::new() }
    }

    fn new_session(&mut self, name: Option<String>) {
        let w = self.new_window(term::home());
        let id = self.alloc();
        let n = name.unwrap_or_else(|| format!("Session {}", self.sessions.len() + 1));
        self.sessions.push(Session { id, name: n, windows: vec![w], active: 0, collapsed: false, host: None, rex: None });
        self.current = self.sessions.len() - 1;
    }

    /// Opens a session on a host: on its Rex server when it runs one, else a plain SSH shell.
    fn open_host(&mut self, host: Host) {
        if let Some(sv) = self.servers.iter_mut().find(|s| s.name == host.name) {
            let id = sv.ctl.request("session.create", serde_json::json!({"initial_windows": [{"layout": {"block": {"flavor": rex::TERMINAL_FLAVOR}}}]}));
            sv.reqs.insert(id, Req::Create);
            return;
        }
        self.rex_connect(host.name.clone(), rex::Target::Ssh(host.address.clone()), true);
    }

    /// Connects to a host's Rex server in the background. `create` (the person asked for a
    /// session there) always tries now; a saved host that can't be reached is tried again
    /// until it can, so its sessions show up when it comes back.
    fn rex_connect(&mut self, name: String, target: rex::Target, create: bool) {
        if !self.connecting.insert(name.clone()) && !create {
            return;
        }
        if create {
            let ctx = self.ctx.clone();
            self.notice(&ctx, format!("Connecting to {name}…"));
        }
        let tx = self.ctl_ch.0.clone();
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            let c2 = ctx.clone();
            let r = rex::Control::connect(&target, move || c2.request_repaint());
            let _ = tx.send((name, target, create, r));
            ctx.request_repaint();
        });
    }

    fn rid(&mut self, server_id: &str) -> u64 {
        if let Some(i) = self.rids.get(server_id) {
            return *i;
        }
        let i = self.alloc();
        self.rids.insert(server_id.to_string(), i);
        i
    }

    fn server_id_of(&self, id: u64) -> Option<String> {
        self.rids.iter().find(|(_, v)| **v == id).map(|(k, _)| k.clone())
    }

    fn rex_request(&mut self, server: &str, method: &str, payload: serde_json::Value, req: Req) {
        if let Some(sv) = self.servers.iter_mut().find(|s| s.name == server) {
            let id = sv.ctl.request(method, payload);
            sv.reqs.insert(id, req);
        }
    }

    /// Mirrors a session's view from its server into the app's sessions, tabs and panes.
    fn apply_view(&mut self, server: &str, v: &serde_json::Value) {
        let view = rex::parse_view(v);
        let Some(sid) = v["session_id"].as_str().map(str::to_string) else { return };
        fn conv(app: &mut RexApp, n: &rex::ViewNode) -> Node {
            match n {
                rex::ViewNode::Block(b) => Node::Leaf(app.rid(b)),
                rex::ViewNode::Split { horizontal, ratio, before, after } => Node::Split { horizontal: *horizontal, ratio: *ratio, a: Box::new(conv(app, before)), b: Box::new(conv(app, after)) },
            }
        }
        let old = self.sessions.iter().position(|s| s.rex.as_ref().is_some_and(|r| r.session_id == sid));
        if let Some(i) = old {
            if self.sessions[i].rex.as_ref().unwrap().revision > view.revision {
                return; // an older view than the one shown
            }
        }
        let mut windows = Vec::new();
        let mut active = 0;
        for w in &view.windows {
            let Some(layout) = &w.layout else { continue };
            let root = conv(self, layout);
            let floats: Vec<Float> = w.floats.iter().map(|f| Float { id: self.rid(&f.id), bounds: f.bounds, minimized: f.minimized, root: conv(self, &f.layout) }).collect();
            let mut leaves = Vec::new();
            root.leaves(&mut leaves);
            for f in &floats {
                f.root.leaves(&mut leaves);
            }
            let focused = w.focused.as_deref().map(|b| self.rid(b)).filter(|b| leaves.contains(b)).unwrap_or(leaves[0]);
            let id = self.rid(&w.id);
            if view.active.as_deref() == Some(w.id.as_str()) {
                active = windows.len();
            }
            let unread = old.and_then(|i| self.sessions[i].windows.iter().find(|x| x.id == id)).is_some_and(|x| x.unread);
            // The server's default label ("Window 89abcdef") reads worse than the terminal's title.
            let default_label = w.label.strip_prefix("Window ").is_some_and(|h| h.len() == 8 && h.chars().all(|c| c.is_ascii_hexdigit()));
            let label = (!w.label.is_empty() && !default_label).then(|| w.label.clone());
            windows.push(Window { id, label, root, focused, zoomed: w.zoomed.is_some(), unread, floats });
        }
        let mut blocks = Vec::new();
        for w in &windows {
            w.leaves(&mut blocks);
        }
        // Panes whose blocks left the view go away (the server closed them).
        let gone: Vec<BlockId> = old
            .map(|i| self.sessions[i].windows.iter().flat_map(|w| {
                let mut l = Vec::new();
                w.leaves(&mut l);
                l
            }).filter(|b| !blocks.contains(b)).collect())
            .unwrap_or_default();
        for b in gone {
            self.terms.remove(&b);
            if let Some(k) = self.server_id_of(b) {
                self.streams.remove(&k);
            }
        }
        let sent = (windows.get(active).map(|w| w.id), windows.get(active).map(|w| w.focused));
        let link = RexLink { server: server.to_string(), session_id: sid.clone(), revision: view.revision, sent };
        let id = self.rid(&sid);
        let name = if view.label.is_empty() { "session".to_string() } else { view.label.clone() };
        self.empty.retain(|(_, s, _, _)| *s != sid);
        if self.settings.detached.contains(&sid) {
            self.unshow_rex_session(&sid);
            self.empty.push((server.to_string(), sid, name, true));
            return;
        }
        if windows.is_empty() {
            if let Some(i) = old {
                self.sessions.remove(i);
                self.current = self.current.min(self.sessions.len().saturating_sub(1));
            }
            self.empty.push((server.to_string(), sid, name, false));
            return;
        }
        match old {
            Some(i) => {
                let s = &mut self.sessions[i];
                s.name = name;
                s.windows = windows;
                s.active = active;
                s.rex = Some(link);
            }
            None => {
                self.sessions.push(Session { id, name, windows, active, collapsed: false, host: None, rex: Some(link) });
            }
        }
        if self.select_rex.as_deref() == Some(sid.as_str()) {
            self.select_rex = None;
            self.current = self.sessions.iter().position(|s| s.id == id).unwrap_or(self.current);
            self.remember();
        }
        // A stream that ended for good (not resumable) starts over with a new ticket.
        for b in &blocks {
            if self.terms.get(b).is_some_and(|t| t.rex.is_some() && t.exited) {
                self.terms.remove(b);
                if let Some(k) = self.server_id_of(*b) {
                    self.streams.remove(&k);
                }
            }
        }
        self.open_streams(server, &sid, blocks);
    }

    /// A data stream for every terminal, so output and status reach the app. Streams already
    /// open or being opened are left alone.
    fn open_streams(&mut self, server: &str, sid: &str, blocks: Vec<BlockId>) {
        for b in blocks {
            let Some(bid) = self.server_id_of(b) else { continue };
            if self.streams.insert(bid.clone()) {
                let payload = serde_json::json!({"session_id": sid, "block_id": bid, "data_ref_id": "terminal", "subprotocol": "rex.data.terminal.v1"});
                self.rex_request(server, "data.connect", payload, Req::Ticket(sid.to_string(), bid));
            }
        }
    }

    /// Asks again for the streams of shown server panes that have none: after a failed
    /// data.connect or terminal connection, or a stream that ended.
    fn retry_streams(&mut self) {
        let mut todo = Vec::new();
        for s in &self.sessions {
            let Some(link) = &s.rex else { continue };
            if self.servers.iter().all(|sv| sv.name != link.server || sv.down) {
                continue;
            }
            let mut blocks = Vec::new();
            for w in &s.windows {
                w.leaves(&mut blocks);
            }
            blocks.retain(|b| !self.terms.contains_key(b));
            if !blocks.is_empty() {
                todo.push((link.server.clone(), link.session_id.clone(), blocks));
            }
        }
        for (server, sid, blocks) in todo {
            self.open_streams(&server, &sid, blocks);
        }
    }

    /// Answers and events from every Rex server.
    fn pump_rex(&mut self) {
        let now = self.ctx.input(|i| i.time);
        while let Ok((name, target, create, r)) = self.ctl_ch.1.try_recv() {
            self.connecting.remove(&name);
            if self.cancelled.remove(&name) && !create {
                if let Ok((ctl, _)) = r {
                    ctl.close();
                }
                continue;
            }
            if r.is_ok() {
                self.retry.remove(&name);
                self.plain.remove(&name);
            }
            match r {
                // Already connected (a retry and a request crossed): use the connection there is.
                Ok((ctl, _)) if self.servers.iter().any(|s| s.name == name) => {
                    ctl.close();
                    if create {
                        self.open_host(Host { name: name.clone(), address: String::new() });
                    }
                }
                Ok((ctl, rx)) => {
                    // Remember the host, so its sessions come back when the app opens again.
                    if let rex::Target::Ssh(addr) = &target {
                        if !self.settings.hosts.iter().any(|h| h.name == name || &h.address == addr) {
                            self.settings.hosts.push(Host { name: name.clone(), address: addr.clone() });
                        }
                    }
                    let mut sv = RexServer::new(name.clone(), target, ctl, rx);
                    sv.sync();
                    if create {
                        let id = sv.ctl.request("session.create", serde_json::json!({"initial_windows": [{"layout": {"block": {"flavor": rex::TERMINAL_FLAVOR}}}]}));
                        sv.reqs.insert(id, Req::Create);
                    }
                    self.servers.push(sv);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotConnected => {
                    // A saved host is tried again by itself; one the person asked for waits for
                    // them (Retry in the Hosts list).
                    let attempt = self.retry.get(&name).map_or(0, |r| r.attempt);
                    let at = if create { f64::INFINITY } else { now + rex::backoff(attempt) as f64 };
                    if attempt == 0 {
                        let ctx = self.ctx.clone();
                        let more = if create { "" } else { "; Kinglet keeps trying" };
                        self.notice(&ctx, format!("Can't connect to {name}: {e}{more}"));
                    }
                    self.retry.insert(name.clone(), Retry { target, attempt: attempt + 1, at, why: e.to_string() });
                }
                Err(e) if create => {
                    // No Rex server there: a plain SSH session instead, and the host is
                    // remembered for the Hosts list.
                    let ctx = self.ctx.clone();
                    self.notice(&ctx, format!("{name}: no Rex server ({e}); opened a plain SSH session"));
                    self.retry.remove(&name);
                    self.plain.insert(name.clone());
                    if let Some(h) = self.settings.hosts.iter().find(|h| h.name == name).cloned().or_else(|| match &target {
                        rex::Target::Ssh(a) => Some(Host { name: name.clone(), address: a.clone() }),
                        _ => None,
                    }) {
                        if !self.settings.hosts.iter().any(|x| x.name == h.name) {
                            self.settings.hosts.push(h.clone());
                        }
                        self.new_session_on(h);
                    }
                }
                // A saved host without Rex: its plain sessions come back with the app's state.
                Err(_) => {
                    self.retry.remove(&name);
                    self.plain.insert(name);
                }
            }
        }
        while let Ok((server, sid, bid, r)) = self.conn_ch.1.try_recv() {
            let id = self.rid(&bid);
            let th = self.theme().clone();
            let Some(sv) = self.servers.iter().find(|s| s.name == server) else { continue };
            match r.and_then(|c| Term::rex(sv.ctl.clone(), sid.clone(), bid.clone(), c, &th)) {
                Ok(t) => {
                    self.terms.insert(id, t);
                }
                Err(e) => {
                    self.streams.remove(&bid);
                    let ctx = self.ctx.clone();
                    self.notice(&ctx, format!("{server}: couldn't open a terminal: {e}"));
                }
            }
        }
        let mut i = 0;
        while i < self.servers.len() {
            let mut msgs = Vec::new();
            while let Ok(m) = self.servers[i].rx.try_recv() {
                msgs.push(m);
            }
            let name = self.servers[i].name.clone();
            let mut closed = None;
            for m in msgs {
                match m {
                    rex::Incoming::Response { id, result } => {
                        let req = self.servers[i].reqs.remove(&id);
                        match (req, result) {
                            (Some(Req::List), Ok(v)) => {
                                for s in v["sessions"].as_array().cloned().unwrap_or_default() {
                                    let sid = s["session_id"].as_str().unwrap_or_default().to_string();
                                    if self.settings.detached.contains(&sid) {
                                        let label = s["label"].as_str().filter(|l| !l.is_empty()).unwrap_or("session").to_string();
                                        self.empty.retain(|(_, x, _, _)| *x != sid);
                                        self.empty.push((name.clone(), sid, label, true));
                                    } else {
                                        self.rex_request(&name, "session.attach", serde_json::json!({"session_id": sid}), Req::Attach);
                                    }
                                }
                            }
                            (Some(Req::Attach), Ok(v)) => self.apply_view(&name, &v["view"]),
                            (Some(Req::View), Ok(v)) => self.apply_view(&name, &v),
                            (Some(Req::Create), Ok(v)) => {
                                let sid = v["session_id"].as_str().unwrap_or_default().to_string();
                                self.select_rex = Some(sid.clone());
                                self.rex_request(&name, "session.attach", serde_json::json!({"session_id": sid}), Req::Attach);
                            }
                            (Some(Req::Ticket(sid, bid)), Ok(v)) => {
                                let ticket = v["ticket"].as_str().unwrap_or_default().to_string();
                                let target = self.servers[i].target.clone();
                                let (tx, ctx, server) = (self.conn_ch.0.clone(), self.ctx.clone(), name.clone());
                                std::thread::spawn(move || {
                                    let c2 = ctx.clone();
                                    let r = rex::open_terminal(&target, &ticket, move || c2.request_repaint());
                                    let _ = tx.send((server, sid, bid, r));
                                    ctx.request_repaint();
                                });
                            }
                            (Some(Req::Ticket(_, bid)), Err(_)) => {
                                self.streams.remove(&bid);
                            }
                            (Some(Req::Keymap), Ok(v)) => {
                                let sv = &mut self.servers[i];
                                // shortcut: bindings inside key modes are left out, until modes are supported.
                                sv.bindings = v["bindings"]
                                    .as_array()
                                    .map(|bs| {
                                        bs.iter()
                                            .filter(|b| b["mode"].as_str().is_none_or(str::is_empty))
                                            .filter_map(|b| {
                                                let keys: Vec<String> = b["keys"].as_array()?.iter().filter_map(|k| k.as_str().map(str::to_string)).collect();
                                                Some((keys, b["action"].as_str()?.to_string(), b["args"].clone()))
                                            })
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                sv.actions = v["actions"]
                                    .as_array()
                                    .map(|a| {
                                        a.iter()
                                            .filter(|x| x["kind"] != "client")
                                            .filter_map(|x| {
                                                let n = x["name"].as_str()?.to_string();
                                                let t = x["title"].as_str().filter(|t| !t.is_empty()).unwrap_or(&n).to_string();
                                                let c = x["category"].as_str().filter(|c| !c.is_empty()).unwrap_or("Actions").to_string();
                                                Some((n, t, c))
                                            })
                                            .collect()
                                    })
                                    .unwrap_or_default();
                            }
                            (Some(Req::Action), Ok(v)) => {
                                let ctx = self.ctx.clone();
                                for a in v["client_actions"].as_array().cloned().unwrap_or_default() {
                                    let name = a["action"].as_str().unwrap_or_default().to_string();
                                    self.perform_client_action(&ctx, &name, &a["args"]);
                                }
                            }
                            (_, Err(e)) => {
                                let ctx = self.ctx.clone();
                                self.notice(&ctx, format!("{name}: {e}"));
                            }
                            _ => {}
                        }
                    }
                    rex::Incoming::Event(ev) => self.rex_event(&name, &ev),
                    rex::Incoming::Down(why) => {
                        // Sessions stay on screen; the client reconnects with its token.
                        self.servers[i].down = true;
                        let ctx = self.ctx.clone();
                        self.notice(&ctx, format!("Lost the connection to {name} ({why}); reconnecting…"));
                    }
                    rex::Incoming::Reconnected { resumed } => {
                        if !resumed {
                            // A new client owns nothing: claim the shown panes again.
                            self.owned.clear();
                        }
                        let sv = &mut self.servers[i];
                        sv.down = false;
                        // Unanswered data.connect requests are lost with the old connection:
                        // their panes would wait forever, so they ask again.
                        for r in sv.reqs.drain().map(|(_, r)| r) {
                            if let Req::Ticket(_, bid) = r {
                                self.streams.remove(&bid);
                            }
                        }
                        let sv = &mut self.servers[i];
                        sv.prefix.clear();
                        sv.sync();
                        let ctx = self.ctx.clone();
                        self.notice(&ctx, format!("Reconnected to {name}"));
                    }
                    rex::Incoming::Closed(why) => closed = Some(why),
                }
            }
            if let Some(why) = closed {
                let ctx = self.ctx.clone();
                self.notice(&ctx, format!("Lost the connection to {name} ({why})"));
                self.drop_server(i);
                continue;
            }
            i += 1;
        }
        self.sync_rex_focus();
    }

    /// Takes a server's sessions off screen; they keep running there and come back when the
    /// host is connected again.
    fn drop_server(&mut self, i: usize) {
        let name = self.servers[i].name.clone();
        self.empty.retain(|(sv, _, _, _)| *sv != name);
        let gone: Vec<usize> = (0..self.sessions.len()).filter(|k| self.sessions[*k].rex.as_ref().is_some_and(|r| r.server == name)).collect();
        for k in gone.into_iter().rev() {
            for w in self.sessions[k].windows.clone() {
                let mut l = Vec::new();
                w.leaves(&mut l);
                for b in l {
                    self.terms.remove(&b);
                    if let Some(bid) = self.server_id_of(b) {
                        self.streams.remove(&bid);
                    }
                }
            }
            self.sessions.remove(k);
        }
        if self.sessions.is_empty() {
            self.new_session(None);
        }
        self.current = self.current.min(self.sessions.len() - 1);
        self.servers.remove(i);
    }

    /// Looks for a newer release in the background.
    fn check_update(&mut self) {
        if matches!(self.update, Update::Checking | Update::Installing(_)) {
            return;
        }
        self.update = Update::Checking;
        let (tx, ctx) = (self.update_ch.0.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let u = match update::latest() {
                Ok(Some(r)) => Update::Available(r),
                Ok(None) => Update::UpToDate,
                Err(e) => Update::Failed(e.to_string()),
            };
            let _ = tx.send(u);
            ctx.request_repaint();
        });
    }

    /// Downloads and puts in place the release found, when this copy can replace itself;
    /// otherwise says why and opens the release page.
    fn install_update(&mut self) {
        let Update::Available(rel) = self.update.clone() else { return };
        if let Some(why) = update::blocker() {
            let ctx = self.ctx.clone();
            self.notice(&ctx, format!("Can't update here: {why}"));
            open_link(rel.page);
            return;
        }
        self.update = Update::Installing(rel.version.clone());
        let (tx, ctx) = (self.update_ch.0.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let u = match update::install(&rel) {
                Ok(()) => Update::Ready(rel.version.clone()),
                Err(e) => Update::Failed(e.to_string()),
            };
            let _ = tx.send(u);
            ctx.request_repaint();
        });
    }

    /// Saves, starts the new program and closes this window; sessions come back in the new one.
    fn restart_for_update(&mut self, ctx: &egui::Context) {
        self.save();
        match update::restart() {
            Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            Err(e) => self.notice(ctx, format!("Couldn't restart: {e}")),
        }
    }

    /// Update answers, and the daily check.
    fn pump_update(&mut self, now: f64) {
        while let Ok(u) = self.update_ch.1.try_recv() {
            let ctx = self.ctx.clone();
            match &u {
                Update::Available(r) => self.notice(&ctx, format!("Kinglet {} is available: click Update in the toolbar", r.version)),
                Update::Ready(v) => self.notice(&ctx, format!("Kinglet {v} is installed: restart to use it")),
                Update::Failed(e) if matches!(self.update, Update::Installing(_)) => self.notice(&ctx, format!("Update failed: {e}")),
                _ => {}
            }
            self.update = u;
        }
        if self.settings.check_updates && self.shot.is_none() && self.update_checked.is_none_or(|t| now - t > UPDATE_EVERY_S) && !matches!(self.update, Update::Ready(_)) {
            self.update_checked = Some(now);
            self.check_update();
        }
    }

    /// Hosts the Hosts list shows: saved ones, connected servers, and ones that failed.
    fn host_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self.servers.iter().map(|s| s.name.clone()).collect();
        let session_hosts = self.sessions.iter().filter_map(|s| s.host.as_ref().map(|h| &h.name));
        for n in self.settings.hosts.iter().map(|h| &h.name).chain(session_hosts).chain(self.retry.keys()).chain(self.connecting.iter()) {
            if !out.contains(n) {
                out.push(n.clone());
            }
        }
        out
    }

    /// Connect, or try again now: a dropped connection stops waiting, a failed one retries.
    fn host_retry(&mut self, name: &str) {
        let plain_host = self.settings.hosts.iter().cloned().chain(self.sessions.iter().filter_map(|s| s.host.clone())).find(|h| h.name == name);
        let panes = self.plain_panes(name);
        if self.is_plain(name) && !panes.is_empty() {
            // Its sessions' panes whose ssh ended reconnect in place, history kept.
            let lost: Vec<BlockId> = panes.into_iter().filter(|b| self.terms.get(b).is_some_and(|t| t.exited)).collect();
            for b in lost {
                self.reconnect_pane(b);
            }
        } else if let (true, Some(h)) = (self.is_plain(name) && !self.retry.contains_key(name), plain_host) {
            self.open_host(h); // no session there yet: tries Rex first, then a plain SSH session
        } else if let Some(sv) = self.servers.iter().find(|s| s.name == name) {
            sv.ctl.retry_now();
        } else if let Some(r) = self.retry.remove(name) {
            self.retry.insert(name.to_string(), Retry { at: 0.0, ..r });
        } else if let Some(h) = self.settings.hosts.iter().find(|h| h.name == name).cloned() {
            self.cancelled.remove(name);
            self.rex_connect(h.name, rex::Target::Ssh(h.address), false);
        }
    }

    /// The panes of plain SSH sessions on a host.
    fn plain_panes(&self, name: &str) -> Vec<BlockId> {
        let mut out = Vec::new();
        for s in self.sessions.iter().filter(|s| s.host.as_ref().is_some_and(|h| h.name == name)) {
            for w in &s.windows {
                w.leaves(&mut out);
            }
        }
        out
    }

    /// Starts a pane's ssh again, keeping its screen and history (as Enter does).
    fn reconnect_pane(&mut self, b: BlockId) {
        if let Some(t) = self.terms.remove(&b) {
            self.pending.insert(b, Pending { cwd: t.cwd(), label: t.label.clone(), snapshot: t.snapshot(), resume: None, typed: None });
        }
    }

    /// Reached over plain SSH: no Rex server answered there, or its sessions are plain ones.
    fn is_plain(&self, name: &str) -> bool {
        !self.servers.iter().any(|s| s.name == name) && (self.plain.contains(name) || self.sessions.iter().any(|s| s.host.as_ref().is_some_and(|h| h.name == name)))
    }

    /// Stops using a host: its connection closes and nothing retries. Its sessions keep running there.
    fn host_disconnect(&mut self, name: &str) {
        self.retry.remove(name);
        if self.connecting.remove(name) {
            self.cancelled.insert(name.to_string());
        }
        if let Some(i) = self.servers.iter().position(|s| s.name == name) {
            self.servers[i].ctl.close();
            self.drop_server(i);
        }
    }

    /// Disconnects and forgets a saved host, so it isn't connected at start.
    fn host_forget(&mut self, name: &str) {
        self.host_disconnect(name);
        self.settings.hosts.retain(|h| h.name != name);
        self.save();
    }

    /// Retries whose time has come.
    fn run_retries(&mut self, now: f64) {
        let due: Vec<(String, rex::Target)> = self.retry.iter().filter(|(_, r)| r.at <= now).map(|(n, r)| (n.clone(), r.target.clone())).collect();
        for (name, target) in due {
            if let Some(r) = self.retry.get_mut(&name) {
                r.at = f64::INFINITY; // in flight; the answer sets the next time
            }
            self.rex_connect(name, target, false);
        }
        // Wake up for the next one even when nothing else happens.
        if let Some(next) = self.retry.values().map(|r| r.at).filter(|a| a.is_finite()).reduce(f64::min) {
            self.ctx.request_repaint_after(std::time::Duration::from_secs_f64((next - now).max(0.0)));
        }
    }

    fn rex_event(&mut self, server: &str, ev: &serde_json::Value) {
        match ev["type"].as_str() {
            Some("session_event") => {
                let sid = ev["payload"]["session_id"].as_str().unwrap_or_default().to_string();
                let inner = &ev["payload"]["event"];
                if inner["type"] == "session_view_changed" {
                    let rev = inner["payload"]["revision"].as_u64().unwrap_or(0);
                    let have = self.sessions.iter().find_map(|s| s.rex.as_ref().filter(|r| r.session_id == sid).map(|r| r.revision));
                    if have.is_none_or(|h| rev > h) {
                        self.rex_request(server, "session.view", serde_json::json!({"session_id": sid}), Req::View);
                    }
                }
            }
            Some("keymap_changed") => {
                if let Some(sv) = self.servers.iter_mut().find(|s| s.name == server) {
                    sv.request_keymap();
                }
            }
            Some("client_perform_requested") => {
                let p = &ev["payload"];
                let call_id = p["call_id"].clone();
                let ctx = self.ctx.clone();
                let ok = self.perform_client_action(&ctx, p["action"].as_str().unwrap_or_default(), &p["args"]);
                let reply = if ok {
                    serde_json::json!({"call_id": call_id, "result": null})
                } else {
                    serde_json::json!({"call_id": call_id, "error": {"code": "not_supported", "message": "Kinglet has no such action"}})
                };
                self.rex_request(server, "client.reply", reply, Req::Other);
            }
            Some("client_prompt_requested") => {
                let p = &ev["payload"];
                let prompt = p["prompt"].clone();
                let call_id = p["call_id"].as_str().unwrap_or_default().to_string();
                if !matches!(prompt["kind"].as_str(), Some("input") | Some("pick")) {
                    let reply = serde_json::json!({"call_id": call_id, "error": {"code": "not_supported", "message": "unknown prompt kind"}});
                    self.rex_request(server, "client.reply", reply, Req::Other);
                    return;
                }
                let chosen = prompt["items"].as_array().map(|it| it.iter().filter(|x| x["selected"] == true).filter_map(|x| x["id"].as_str().map(str::to_string)).collect()).unwrap_or_default();
                let action = p["action"].as_str().unwrap_or_default().to_string();
                let text = if prompt["kind"] == "input" { prompt["value"].as_str().unwrap_or_default().to_string() } else { String::new() };
                self.overlay = Overlay::Prompt { server: server.to_string(), call_id, action, prompt, text, sel: 0, chosen };
            }
            Some("client_prompt_ended") => {
                let id = ev["payload"]["call_id"].as_str().unwrap_or_default();
                if matches!(&self.overlay, Overlay::Prompt { call_id, .. } if call_id == id) {
                    self.overlay = Overlay::None;
                }
            }
            Some("session_created") => {
                let sid = ev["payload"]["session"]["session_id"].as_str().unwrap_or_default().to_string();
                self.rex_request(server, "session.attach", serde_json::json!({"session_id": sid}), Req::Attach);
            }
            Some("session_destroyed") => {
                let sid = ev["payload"]["session_id"].as_str().unwrap_or_default();
                self.empty.retain(|(_, s, _, _)| s != sid);
                if self.settings.detached.remove(sid) {
                    self.save();
                }
                let sid = sid.to_string();
                self.unshow_rex_session(&sid);
            }
            _ => {}
        }
    }

    /// Takes a Rex session off screen (it keeps running on its server).
    fn unshow_rex_session(&mut self, sid: &str) {
        let Some(i) = self.sessions.iter().position(|s| s.rex.as_ref().is_some_and(|r| r.session_id == sid)) else { return };
        for w in self.sessions[i].windows.clone() {
            let mut l = Vec::new();
            w.leaves(&mut l);
            for b in l {
                self.terms.remove(&b);
                if let Some(k) = self.server_id_of(b) {
                    self.streams.remove(&k);
                }
            }
        }
        self.sessions.remove(i);
        if self.sessions.is_empty() {
            self.new_session(None);
        }
        self.current = self.current.min(self.sessions.len() - 1);
    }

    /// Detaches this app from a Rex session: it keeps running there for other clients and is
    /// listed here to attach again, also after a restart.
    fn detach_session(&mut self, server: &str, sid: &str) {
        let label = self.sessions.iter().find(|s| s.rex.as_ref().is_some_and(|r| r.session_id == sid)).map(|s| s.name.clone()).unwrap_or_else(|| "session".into());
        self.settings.detached.insert(sid.to_string());
        self.rex_request(server, "session.detach", serde_json::json!({"session_id": sid}), Req::Other);
        self.unshow_rex_session(sid);
        self.empty.retain(|(_, s, _, _)| s != sid);
        self.empty.push((server.to_string(), sid.to_string(), label, true));
        self.save();
    }

    fn attach_session(&mut self, server: &str, sid: &str) {
        self.settings.detached.remove(sid);
        self.select_rex = Some(sid.to_string());
        self.rex_request(server, "session.attach", serde_json::json!({"session_id": sid}), Req::Attach);
        self.save();
    }

    /// Sends a split's ratio to the session's server, so the change sticks (and other clients see it).
    fn rex_ratio(&mut self, path: &[bool]) {
        let Some(link) = self.session().and_then(|s| s.rex.clone()) else { return };
        let Some((h, a, b, ratio)) = self.window().and_then(|w| w.root.split_at(path)) else { return };
        let (Some(a), Some(b)) = (self.server_id_of(a), self.server_id_of(b)) else { return };
        let payload = serde_json::json!({"session_id": link.session_id, "direction": if h { "horizontal" } else { "vertical" }, "before_block_id": a, "after_block_id": b, "ratio": ratio});
        self.rex_request(&link.server, "session.resize_pane", payload, Req::Other);
    }

    /// Runs one of this app's actions by its Rex name and arguments, for a key binding, a
    /// `rex.client.queue` or a `client.perform`. False when there's no such action.
    fn perform_client_action(&mut self, ctx: &egui::Context, name: &str, args: &serde_json::Value) -> bool {
        // `rex open` and $BROWSER (rex-open) on the server: the page opens here, on this computer.
        if name == "client.url.open" {
            let url = args["url"].as_str().filter(|u| term::openable(u));
            if let Some(u) = url {
                open_link(u.to_string());
            }
            return url.is_some();
        }
        let dir = args["direction"].as_str();
        let mapped = match (name, dir) {
            ("pane.split", d) => format!("pane.split.{}", d.unwrap_or("auto")),
            ("pane.focus" | "pane.move" | "pane.resize", Some(d)) => format!("{name}.{d}"),
            ("client.tab.goto", _) => format!("client.tab.goto:{}", args["index"].as_u64().unwrap_or(1)),
            (n, _) if ACTIONS.iter().any(|(a, _, _)| *a == n) => n.to_string(),
            _ => return false,
        };
        self.run(ctx, &mapped);
        true
    }

    /// An action that runs on the server (a plugin's `rex.action`, or a block action).
    fn rex_server_action(&mut self, action: &str, args: serde_json::Value, origin: &str) {
        let Some(link) = self.session().and_then(|s| s.rex.clone()) else { return };
        let mut payload = serde_json::json!({"action": action, "origin": origin, "session_id": link.session_id});
        // Block actions take no arguments (server docs).
        if !args.is_null() && !action.contains('.') {
            payload["args"] = args;
        }
        self.rex_request(&link.server, "client.action", payload, Req::Action);
    }

    /// Keys for a session of a Rex server go through its key map first: plugin bindings
    /// (`rex.bind` to a Lua function) are sent with `client.key`, actions bound in the
    /// configuration file run. True when the key was used.
    fn rex_key(&mut self, ctx: &egui::Context, key: Key, m: egui::Modifiers) -> bool {
        let Some(link) = self.session().and_then(|s| s.rex.clone()) else { return false };
        let Some(si) = self.servers.iter().position(|s| s.name == link.server && !s.down) else { return false };
        if rex::key_names(key).is_none() {
            return false;
        }
        let sv = &mut self.servers[si];
        let mut seq = sv.prefix.clone();
        seq.push((key, m));
        let hits = |b: &Vec<String>| b.len() >= seq.len() && seq.iter().zip(b).all(|((k, m), spec)| rex::key_matches(spec, *k, m.ctrl, m.alt, m.shift));
        let exact = sv.bindings.iter().find(|(keys, _, _)| keys.len() == seq.len() && hits(keys)).cloned();
        let Some((_, action, args)) = exact else {
            if sv.bindings.iter().any(|(keys, _, _)| keys.len() > seq.len() && hits(keys)) {
                sv.prefix = seq; // the start of a key sequence
                return true;
            }
            // An unfinished sequence's earlier keys never reach the terminal (server docs); this one does.
            sv.prefix.clear();
            return false;
        };
        sv.prefix.clear();
        let is_server_action = sv.actions.iter().any(|(n, _, _)| *n == action);
        if action == "client.key.forward" {
            let prefix: Vec<String> = seq[..seq.len() - 1].iter().map(|(k, m)| rex::spell(*k, m.ctrl, m.alt, m.shift)).collect();
            let mut payload = serde_json::json!({"session_id": link.session_id, "key": rex::key_event(key, m.ctrl, m.alt, m.shift)});
            if let Some(b) = self.focused().and_then(|f| self.server_id_of(f)) {
                payload["block_id"] = serde_json::json!(b);
            }
            if !prefix.is_empty() {
                payload["prefix"] = serde_json::json!(prefix);
            }
            self.rex_request(&link.server, "client.key", payload, Req::Other);
        } else if is_server_action {
            self.rex_server_action(&action, args, "key");
        } else if !self.perform_client_action(ctx, &action, &args) {
            return false;
        }
        true
    }

    /// Tab and pane focus chosen here go to the server, so every client agrees.
    fn sync_rex_focus(&mut self) {
        let Some(s) = self.sessions.get(self.current) else { return };
        let Some(link) = s.rex.clone() else { return };
        let Some(w) = s.windows.get(s.active) else { return };
        let (wid, bid) = (w.id, w.focused);
        if link.sent == (Some(wid), Some(bid)) {
            return;
        }
        if let Some(r) = self.sessions[self.current].rex.as_mut() {
            r.sent = (Some(wid), Some(bid));
        }
        if let Some(b) = self.server_id_of(bid) {
            self.rex_request(&link.server, "session.focus_block", serde_json::json!({"session_id": link.session_id, "block_id": b}), Req::Other);
        }
    }

    /// Actions on a session of a Rex server go to the server, which answers with a new view.
    /// Returns false for actions that stay in this app.
    fn rex_action(&mut self, name: &str) -> bool {
        let Some(link) = self.session().and_then(|s| s.rex.clone()) else { return false };
        let (server, sid) = (link.server.clone(), link.session_id.clone());
        let focused = self.focused().and_then(|f| self.server_id_of(f));
        let window = self.window().and_then(|w| self.server_id_of(w.id));
        let shell = serde_json::json!({"block": {"flavor": rex::TERMINAL_FLAVOR}});
        // Changes to tabs and panes go to the server; done only here, its next view would undo them.
        match name {
            "client.tab.move.backward" | "client.tab.move.forward" => {
                let Some(s) = self.session() else { return true };
                let (a, n) = (s.active, s.windows.len());
                let before = if name.ends_with("forward") {
                    if a + 1 >= n {
                        return true;
                    }
                    s.windows.get(a + 2).map(|w| w.id) // none: to the end
                } else {
                    if a == 0 {
                        return true;
                    }
                    Some(s.windows[a - 1].id)
                };
                let before = before.and_then(|b| self.server_id_of(b));
                self.rex_request(&server, "session.move_window", serde_json::json!({"session_id": sid, "window_id": window, "before_window_id": before}), Req::Other);
                return true;
            }
            "client.tab.move_to_previous_session" | "client.tab.move_to_next_session" => {
                // To the next session on the same server, where its blocks keep running.
                let n = self.sessions.len();
                let fwd = name.ends_with("next_session");
                let to = (1..n)
                    .map(|k| if fwd { (self.current + k) % n } else { (self.current + n - k) % n })
                    .find_map(|i| self.sessions[i].rex.as_ref().filter(|r| r.server == server).map(|r| r.session_id.clone()));
                match to {
                    Some(to) => {
                        self.select_rex = Some(to.clone());
                        let payload = serde_json::json!({"session_id": sid, "window_id": window, "to_session_id": to, "focus": true});
                        self.rex_request(&server, "session.transfer_window", payload, Req::Other);
                    }
                    None => {
                        let ctx = self.ctx.clone();
                        self.notice(&ctx, format!("No other session on {server} to move this tab to"));
                    }
                }
                return true;
            }
            "client.tab.close_others" => {
                let others: Vec<String> = self.session().map(|s| s.windows.iter().enumerate().filter(|(i, _)| *i != s.active).filter_map(|(_, w)| self.server_id_of(w.id)).collect()).unwrap_or_default();
                for w in others {
                    self.rex_request(&server, "session.close_window", serde_json::json!({"session_id": sid, "window_id": w, "undoable": true}), Req::Other);
                }
                return true;
            }
            n if n.starts_with("pane.move.") => {
                let (Some(f), Some(dir)) = (self.focused(), Dir::parse(&n[10..])) else { return true };
                if let Some(to) = layout::neighbor(&self.rects, f, dir) {
                    if let (Some(a), Some(b)) = (self.server_id_of(f), self.server_id_of(to)) {
                        self.rex_request(&server, "session.swap_blocks", serde_json::json!({"session_id": sid, "block_id": a, "other_block_id": b}), Req::Other);
                    }
                }
                return true;
            }
            n if n.starts_with("pane.resize.") => {
                let (Some(f), Some(dir)) = (self.focused(), Dir::parse(&n[12..])) else { return true };
                // Shown at once here, kept by the server.
                if let Some(path) = self.window_mut().and_then(|w| w.root.resize(f, dir, 0.05)) {
                    self.rex_ratio(&path);
                }
                return true;
            }
            // A new session goes where the current one is.
            "session.new" => {
                self.rex_request(&server, "session.create", serde_json::json!({"initial_windows": [{"layout": shell}]}), Req::Create);
                return true;
            }
            "session.detach" => {
                self.detach_session(&server, &sid);
                return true;
            }
            _ => {}
        }
        let (method, payload) = match name {
            n if n.starts_with("pane.split.") => {
                let (direction, side) = match &n[11..] {
                    "left" => ("horizontal", "before"),
                    "up" => ("vertical", "before"),
                    "down" => ("vertical", "after"),
                    "auto" => {
                        let r = self.focused().and_then(|f| self.rects.iter().find(|(id, _)| *id == f).map(|(_, r)| *r));
                        if r.is_some_and(|r| r.h > r.w * 0.6) { ("vertical", "after") } else { ("horizontal", "after") }
                    }
                    _ => ("horizontal", "after"),
                };
                ("session.new_split", serde_json::json!({"session_id": sid, "anchor_id": focused, "direction": direction, "side": side, "layout": shell, "focus": true}))
            }
            "client.tab.new" => ("session.new_window", serde_json::json!({"session_id": sid, "layout": shell})),
            "pane.close" | "client.close" => ("block.close", serde_json::json!({"session_id": sid, "block_id": focused, "undoable": true})),
            "client.tab.close" => ("session.close_window", serde_json::json!({"session_id": sid, "window_id": window, "undoable": true})),
            "session.close" => ("session.destroy", serde_json::json!({"session_id": sid, "undoable": true})),
            "session.undo_close" => ("client.undo_close", serde_json::json!({})),
            "pane.zoom" => ("session.zoom_block", serde_json::json!({"session_id": sid, "block_id": focused})),
            "pane.float" => {
                let fid = self.focused();
                let in_float = self.window().zip(fid).is_some_and(|(w, f)| w.float_of(f).is_some());
                if in_float {
                    // shortcut: docking a floating pane back into the layout isn't sent to the server yet.
                    return true;
                }
                ("session.float_block", serde_json::json!({"session_id": sid, "block_id": focused, "bounds": FLOAT_BOUNDS}))
            }
            "pane.new_floating" => ("session.new_layer", serde_json::json!({"session_id": sid, "window_id": window, "bounds": FLOAT_BOUNDS, "layout": shell, "focus": true})),
            "pane.minimize_floating" | "pane.minimize_all_floating" => {
                let Some(w) = self.window().cloned() else { return true };
                let all = name.ends_with("all_floating");
                let targets: Vec<(u64, bool)> = if all {
                    let hide = w.floats.iter().any(|x| !x.minimized);
                    w.floats.iter().map(|x| (x.id, hide)).collect()
                } else {
                    w.float_of(w.focused).or(w.floats.len().checked_sub(1)).map(|i| vec![(w.floats[i].id, !w.floats[i].minimized)]).unwrap_or_default()
                };
                for (lid, hide) in targets {
                    let layer = self.server_id_of(lid);
                    self.rex_request(&server, "session.set_layer_state", serde_json::json!({"session_id": sid, "layer_id": layer, "state": if hide { "minimized" } else { "normal" }, "focus": !hide}), Req::Other);
                }
                return true;
            }
            _ => return false,
        };
        self.rex_request(&server, method, payload, Req::Other);
        true
    }

    fn new_session_on(&mut self, host: Host) {
        self.new_session(Some(host.name.clone()));
        let s = self.sessions.last_mut().unwrap();
        let b = s.windows[0].focused;
        s.host = Some(host);
        if let Some(p) = self.pending.get_mut(&b) {
            p.cwd = "~".into(); // the remote home directory
        }
        self.remember();
    }

    fn host_of(&self, block: BlockId) -> Option<Host> {
        self.sessions.iter().find(|s| s.windows.iter().any(|w| w.contains(block))).and_then(|s| s.host.clone())
    }

    /// This computer, saved hosts, then ~/.ssh/config aliases not saved yet.
    fn host_choices(&self, remove: bool) -> Vec<Option<Host>> {
        let mut v: Vec<Option<Host>> = if remove { Vec::new() } else { vec![None] };
        v.extend(self.settings.hosts.iter().cloned().map(Some));
        if !remove {
            for a in ssh::config_hosts() {
                if !self.settings.hosts.iter().any(|h| h.address == a) {
                    v.push(Some(Host { name: a.clone(), address: a }));
                }
            }
        }
        v
    }

    fn session(&self) -> Option<&Session> {
        self.sessions.get(self.current)
    }

    fn window(&self) -> Option<&Window> {
        self.session().and_then(|s| s.windows.get(s.active))
    }

    fn window_mut(&mut self) -> Option<&mut Window> {
        let s = self.sessions.get_mut(self.current)?;
        let a = s.active;
        s.windows.get_mut(a)
    }

    fn focused(&self) -> Option<BlockId> {
        self.window().map(|w| w.focused)
    }

    fn focused_term(&mut self) -> Option<&mut Term> {
        let f = self.focused()?;
        self.terms.get_mut(&f)
    }

    fn focused_cwd(&self) -> String {
        self.focused().and_then(|f| self.terms.get(&f)).map(|t| t.cwd()).unwrap_or_else(term::home)
    }

    fn block_title(&self, id: BlockId) -> String {
        self.terms.get(&id).map(|t| t.display_title()).or_else(|| self.pending.get(&id).and_then(|p| p.label.clone())).unwrap_or_else(|| "shell".into())
    }

    fn window_title(&self, w: &Window) -> String {
        w.label.clone().unwrap_or_else(|| self.block_title(w.focused))
    }

    /// The most pressing record of every pane in a window.
    fn window_status(&self, w: &Window) -> Option<Record> {
        let mut ids = Vec::new();
        w.leaves(&mut ids);
        ids.iter()
            .filter_map(|id| self.terms.get(id))
            .filter_map(|t| t.status.headline().map(|(_, r)| r.clone()))
            .max_by_key(|r| (r.state.priority(), r.seq))
    }

    fn remember(&mut self) {
        let Some(s) = self.session() else { return };
        let Some(w) = s.windows.get(s.active) else { return };
        let entry = (s.id, w.id, w.focused);
        if self.history.last() != Some(&entry) {
            self.history.truncate(self.hist_pos);
            self.history.push(entry);
            if self.history.len() > 100 {
                self.history.remove(0);
            }
            self.hist_pos = self.history.len();
        }
    }

    fn goto(&mut self, session_id: u64, window_id: u64, block: Option<BlockId>) -> bool {
        let Some(si) = self.sessions.iter().position(|s| s.id == session_id) else { return false };
        let Some(wi) = self.sessions[si].windows.iter().position(|w| w.id == window_id) else { return false };
        self.current = si;
        self.sessions[si].active = wi;
        let w = &mut self.sessions[si].windows[wi];
        w.unread = false;
        if let Some(b) = block.filter(|b| w.contains(*b)) {
            w.focused = b;
        }
        self.acknowledge_focused();
        true
    }

    fn acknowledge_focused(&mut self) {
        if let Some(t) = self.focused_term() {
            t.status.acknowledge();
        }
    }

    fn notice(&mut self, ctx: &egui::Context, text: impl Into<String>) {
        self.notice = Some((text.into(), ctx.input(|i| i.time)));
    }

    /// A pane closed on purpose: on a remote host its kept-alive programs end too.
    fn drop_term(&mut self, id: BlockId, host: Option<&Host>) -> Option<Term> {
        self.pending.remove(&id);
        let mut t = self.terms.remove(&id);
        if let Some(t) = t.as_mut() {
            t.end();
        }
        if let Some(argv) = host.and_then(|h| ssh::kill_argv(&h.address, id)) {
            let _ = std::process::Command::new(&argv[0])
                .args(&argv[1..])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map(|mut c| std::thread::spawn(move || c.wait()));
        }
        t
    }

    fn close_block(&mut self, block: BlockId) {
        // Find where it lives.
        let mut loc = None;
        for (si, s) in self.sessions.iter().enumerate() {
            for (wi, w) in s.windows.iter().enumerate() {
                if w.contains(block) {
                    loc = Some((si, wi));
                }
            }
        }
        let Some((si, wi)) = loc else { return };
        let host = self.sessions[si].host.clone();
        if let Some(t) = self.drop_term(block, host.as_ref()) {
            self.closed.push((self.sessions[si].id, t.cwd()));
        }
        if !self.sessions[si].windows[wi].remove(block) {
            self.close_window(si, wi);
        }
    }

    fn close_window(&mut self, si: usize, wi: usize) {
        let w = self.sessions[si].windows.remove(wi);
        let mut ids = Vec::new();
        w.leaves(&mut ids);
        let host = self.sessions[si].host.clone();
        for id in ids {
            if let Some(t) = self.drop_term(id, host.as_ref()) {
                self.closed.push((self.sessions[si].id, t.cwd()));
            }
        }
        let s = &mut self.sessions[si];
        if s.windows.is_empty() {
            self.close_session(si);
        } else {
            s.active = s.active.min(s.windows.len() - 1);
        }
    }

    fn close_session(&mut self, si: usize) {
        let s = self.sessions.remove(si);
        for w in s.windows {
            let mut ids = Vec::new();
            w.leaves(&mut ids);
            for id in ids {
                self.drop_term(id, s.host.as_ref());
            }
        }
        if self.sessions.is_empty() {
            // shortcut: Rex's "Closing Last Tab" setting isn't offered; a fresh session keeps the window useful.
            self.new_session(None);
        }
        self.current = self.current.min(self.sessions.len() - 1);
    }

    // ---------- actions ----------

    fn run(&mut self, ctx: &egui::Context, action: &str) {
        if let Some(server_action) = action.strip_prefix("rex:") {
            self.rex_server_action(server_action, serde_json::Value::Null, "palette");
            return;
        }
        let (name, arg) = action.split_once(':').unwrap_or((action, ""));
        if self.rex_action(name) {
            return;
        }
        let now = ctx.input(|i| i.time);
        match name {
            "client.palette.toggle" => {
                self.overlay = match self.overlay {
                    Overlay::Palette { .. } => Overlay::None,
                    _ => Overlay::Palette { query: String::new(), sel: 0 },
                }
            }
            "client.settings" => self.settings_open = !self.settings_open,
            "client.update.check" => self.check_update(),
            "client.update.install" => self.install_update(),
            "client.update.restart" => self.restart_for_update(ctx),
            "client.key_hints.show" => self.shortcuts_open = !self.shortcuts_open,
            "client.version.copy" => {
                copy_text(VERSION.into());
                self.notice(ctx, "Copied version info");
            }
            "client.close" => {
                if let Some(b) = self.focused() {
                    self.close_block(b);
                }
            }
            "session.new" => {
                self.new_session(None);
                self.remember();
            }
            "session.new.on_host" => self.overlay = Overlay::Hosts { query: String::new(), sel: 0, remove: false },
            "client.host.add" => {
                self.overlay = Overlay::Input { title: "Add Remote Host (ssh://user@host:port)".into(), text: "ssh://".into(), what: Input::AddHost }
            }
            "client.host.remove" => {
                if self.settings.hosts.is_empty() {
                    self.notice(ctx, "No saved hosts");
                } else {
                    self.overlay = Overlay::Hosts { query: String::new(), sel: 0, remove: true };
                }
            }
            "session.switch" => self.overlay = Overlay::Sessions { query: String::new(), sel: self.current },
            "session.next" | "session.previous" => {
                let n = self.sessions.len();
                self.current = if name == "session.next" { (self.current + 1) % n } else { (self.current + n - 1) % n };
                self.acknowledge_focused();
                self.remember();
            }
            "session.detach" => self.notice(ctx, "Only sessions on a Rex server can be detached"),
            "session.rename" => {
                if let Some(s) = self.session() {
                    self.overlay = Overlay::Input { title: "Rename Session".into(), text: s.name.clone(), what: Input::RenameSession(s.id) };
                }
            }
            "session.close" => {
                let c = self.current;
                self.close_session(c);
            }
            "session.undo_close" => {
                if let Some((sid, cwd)) = self.closed.pop() {
                    let w = self.new_window(cwd);
                    let si = self.sessions.iter().position(|s| s.id == sid).unwrap_or(self.current);
                    self.sessions[si].windows.push(w);
                    self.current = si;
                    self.sessions[si].active = self.sessions[si].windows.len() - 1;
                } else {
                    self.notice(ctx, "Nothing to reopen");
                }
            }
            "session.refresh" => ctx.request_repaint(),
            "session.collapse" | "session.expand" => {
                let c = name == "session.collapse";
                if let Some(s) = self.sessions.get_mut(self.current) {
                    s.collapsed = c;
                }
            }
            "session.collapse_others" => {
                let cur = self.current;
                for (i, s) in self.sessions.iter_mut().enumerate() {
                    s.collapsed = i != cur;
                }
            }
            "client.tab.new" => {
                let w = self.new_window(self.focused_cwd());
                if let Some(s) = self.sessions.get_mut(self.current) {
                    s.windows.insert(s.active + 1, w);
                    s.active += 1;
                }
                self.remember();
            }
            "client.tab.close" => {
                if let Some(s) = self.session() {
                    let (c, a) = (self.current, s.active);
                    self.close_window(c, a);
                }
            }
            "client.tab.close_others" => {
                let c = self.current;
                while self.sessions[c].windows.len() > 1 {
                    let keep = self.sessions[c].active;
                    let victim = if keep == 0 { 1 } else { 0 };
                    self.close_window(c, victim);
                }
            }
            "client.tab.rename" => {
                if let Some(w) = self.window() {
                    let t = self.window_title(w);
                    self.overlay = Overlay::Input { title: "Rename Tab".into(), text: t, what: Input::RenameTab(w.id) };
                }
            }
            "client.tab.next" | "client.tab.previous" => {
                if let Some(s) = self.sessions.get_mut(self.current) {
                    let n = s.windows.len();
                    s.active = if name.ends_with("next") { (s.active + 1) % n } else { (s.active + n - 1) % n };
                    s.windows[s.active].unread = false;
                }
                self.acknowledge_focused();
                self.remember();
            }
            "client.tab.goto" => {
                let i: usize = arg.parse().unwrap_or(1);
                if let Some(s) = self.sessions.get_mut(self.current) {
                    // 9 is always the last tab, as in most tabbed apps.
                    let idx = if i == 9 { s.windows.len() - 1 } else { i - 1 };
                    if idx < s.windows.len() {
                        s.active = idx;
                    }
                }
                self.acknowledge_focused();
                self.remember();
            }
            "client.tab.move.backward" | "client.tab.move.forward" => {
                if let Some(s) = self.sessions.get_mut(self.current) {
                    let a = s.active;
                    let to = if name.ends_with("forward") { a + 1 } else { a.wrapping_sub(1) };
                    if to < s.windows.len() {
                        s.windows.swap(a, to);
                        s.active = to;
                    }
                }
            }
            "client.tab.move_to_previous_session" | "client.tab.move_to_next_session" => {
                let n = self.sessions.len();
                if n < 2 {
                    return;
                }
                let to = if name.ends_with("next_session") { (self.current + 1) % n } else { (self.current + n - 1) % n };
                let c = self.current;
                let a = self.sessions[c].active;
                let w = self.sessions[c].windows.remove(a);
                let wid = w.id;
                let sid = self.sessions[to].id;
                self.sessions[to].windows.push(w);
                if self.sessions[c].windows.is_empty() {
                    self.sessions.remove(c);
                } else {
                    self.sessions[c].active = self.sessions[c].active.min(self.sessions[c].windows.len() - 1);
                }
                self.goto(sid, wid, None);
            }
            "client.tab.unread" => {
                if let Some(w) = self.window_mut() {
                    w.unread = !w.unread;
                }
            }
            n if n.starts_with("pane.split.") => {
                let Some(f) = self.focused() else { return };
                let dir = match &n[11..] {
                    "auto" => {
                        let r = self.rects.iter().find(|(id, _)| *id == f).map(|(_, r)| *r);
                        match r {
                            Some(r) if r.h > r.w * 0.6 => Dir::Down,
                            _ => Dir::Right,
                        }
                    }
                    d => Dir::parse(d).unwrap_or(Dir::Right),
                };
                let nb = self.new_block(self.focused_cwd());
                if let Some(w) = self.window_mut() {
                    w.root.split(f, nb, dir);
                    w.focused = nb;
                    w.zoomed = false;
                }
                self.remember();
            }
            n if n.starts_with("pane.focus.") || n.starts_with("pane.move.") => {
                let Some(f) = self.focused() else { return };
                let dir = Dir::parse(n.rsplit('.').next().unwrap_or("")).unwrap_or(Dir::Right);
                if let Some(to) = layout::neighbor(&self.rects, f, dir) {
                    let moving = n.starts_with("pane.move.");
                    if let Some(w) = self.window_mut() {
                        if moving {
                            w.root.swap(f, to);
                        } else {
                            w.focused = to;
                        }
                    }
                    self.acknowledge_focused();
                    self.remember();
                }
            }
            "pane.focus_next" | "pane.focus_previous" => {
                let next = name == "pane.focus_next";
                if let Some(w) = self.window_mut() {
                    let mut ids = Vec::new();
                    w.leaves(&mut ids);
                    if let Some(i) = ids.iter().position(|x| *x == w.focused) {
                        let n = ids.len();
                        w.focused = ids[if next { (i + 1) % n } else { (i + n - 1) % n }];
                    }
                }
                self.acknowledge_focused();
                self.remember();
            }
            "client.navigate.back" | "client.navigate.forward" => {
                self.remember();
                let back = name.ends_with("back");
                let mut pos = self.hist_pos;
                loop {
                    if back {
                        if pos <= 1 {
                            break;
                        }
                        pos -= 1;
                    } else {
                        if pos >= self.history.len() {
                            break;
                        }
                        pos += 1;
                    }
                    let (s, w, b) = self.history[pos - 1];
                    if self.goto(s, w, Some(b)) {
                        self.hist_pos = pos;
                        break;
                    }
                }
            }
            "pane.zoom" => {
                if let Some(w) = self.window_mut() {
                    w.zoomed = !w.zoomed;
                }
            }
            "pane.float" => {
                let Some(f) = self.focused() else { return };
                let Some(w) = self.window_mut() else { return };
                match w.float_of(f) {
                    Some(i) => {
                        // Back into the layout, beside the first pane there.
                        if !w.floats[i].root.remove(f) {
                            w.floats.remove(i);
                        }
                        let mut tiled = Vec::new();
                        w.root.leaves(&mut tiled);
                        w.root.split(tiled[0], f, Dir::Right);
                    }
                    None if matches!(w.root, Node::Leaf(_)) => {
                        self.notice(ctx, "The only pane in the layout can't float");
                        return;
                    }
                    None => {
                        w.root.remove(f);
                        let id = self.next_id;
                        self.next_id += 1;
                        let w = self.window_mut().unwrap();
                        w.floats.push(Float { id, bounds: FLOAT_BOUNDS, minimized: false, root: Node::Leaf(f) });
                    }
                }
                if let Some(w) = self.window_mut() {
                    w.focused = f;
                    w.zoomed = false;
                }
            }
            "pane.new_floating" => {
                let nb = self.new_block(self.focused_cwd());
                let id = self.alloc();
                if let Some(w) = self.window_mut() {
                    w.floats.push(Float { id, bounds: FLOAT_BOUNDS, minimized: false, root: Node::Leaf(nb) });
                    w.focused = nb;
                }
            }
            "pane.minimize_floating" | "pane.minimize_all_floating" => {
                let all = name.ends_with("all_floating");
                let f = self.focused();
                if let Some(w) = self.window_mut() {
                    if all {
                        let hide = w.floats.iter().any(|x| !x.minimized);
                        w.floats.iter_mut().for_each(|x| x.minimized = hide);
                    } else if let Some(i) = f.and_then(|f| w.float_of(f)).or(w.floats.iter().rposition(|x| x.minimized).or(w.floats.len().checked_sub(1))) {
                        w.floats[i].minimized = !w.floats[i].minimized;
                    }
                    // Focus leaves a hidden pane.
                    if w.float_of(w.focused).is_some_and(|i| w.floats[i].minimized) {
                        let mut tiled = Vec::new();
                        w.root.leaves(&mut tiled);
                        w.focused = tiled[0];
                    }
                }
            }
            "pane.close" => {
                if let Some(b) = self.focused() {
                    self.close_block(b);
                }
            }
            "pane.close_others" => {
                if let Some(f) = self.focused() {
                    let mut ids = Vec::new();
                    if let Some(w) = self.window() {
                        w.leaves(&mut ids);
                    }
                    for id in ids.into_iter().filter(|i| *i != f) {
                        self.close_block(id);
                    }
                }
            }
            "pane.balance" => {
                if let Some(w) = self.window_mut() {
                    w.root.balance();
                }
            }
            n if n.starts_with("pane.resize.") => {
                let Some(f) = self.focused() else { return };
                let dir = Dir::parse(&n[12..]).unwrap_or(Dir::Right);
                if let Some(w) = self.window_mut() {
                    w.root.resize(f, dir, 0.05);
                }
            }
            "pane.move_to_new_tab" => {
                let Some(f) = self.focused() else { return };
                let only = matches!(self.window().map(|w| &w.root), Some(Node::Leaf(_)));
                if only {
                    return;
                }
                if let Some(w) = self.window_mut() {
                    w.root.remove(f);
                    let mut ids = Vec::new();
                    w.leaves(&mut ids);
                    w.focused = ids[0];
                    w.zoomed = false;
                }
                let nw = Window { id: self.alloc(), label: None, root: Node::Leaf(f), focused: f, zoomed: false, unread: false, floats: Vec::new() };
                if let Some(s) = self.sessions.get_mut(self.current) {
                    s.windows.insert(s.active + 1, nw);
                    s.active += 1;
                }
            }
            "pane.go_to_directory" => {
                self.overlay = Overlay::Input { title: "Go to Directory".into(), text: short_path(&self.focused_cwd()) + "/", what: Input::GoToDirectory }
            }
            "pane.insert_path" => {
                self.overlay = Overlay::Input { title: "Insert Path".into(), text: short_path(&self.focused_cwd()) + "/", what: Input::InsertPath }
            }
            "pane.copy_id" => {
                if let Some(f) = self.focused() {
                    copy_text(format!("{f}"));
                    self.notice(ctx, "Copied block ID");
                }
            }
            "pane.rename" => {
                if let Some(f) = self.focused() {
                    let t = self.block_title(f);
                    self.overlay = Overlay::Input { title: "Rename Pane".into(), text: t, what: Input::RenamePane(f) };
                }
            }
            "pane.paste" => {
                let text = paste_text();
                if let (Some(text), Some(t)) = (text, self.focused_term()) {
                    t.paste(&text.replace("\r\n", "\n"));
                }
            }
            "pane.copy" => {
                let text = self.focused_term().and_then(|t| t.selected_text());
                if let Some(text) = text {
                    copy_text(text);
                    self.notice(ctx, "Copied");
                }
            }
            "pane.select_all" => {
                if let Some(t) = self.focused_term() {
                    t.select_all();
                }
            }
            "client.scroll.page_up" | "client.scroll.page_down" | "client.scroll.top" | "client.scroll.bottom" => {
                if let Some(t) = self.focused_term() {
                    let page = t.size.0 as isize - 1;
                    t.scroll(match name {
                        "client.scroll.page_up" => ScrollViewport::Delta(-page),
                        "client.scroll.page_down" => ScrollViewport::Delta(page),
                        "client.scroll.top" => ScrollViewport::Top,
                        _ => ScrollViewport::Bottom,
                    });
                }
            }
            "com.superlogical.terminal.clear" => {
                if let Some(t) = self.focused_term() {
                    t.clear_screen();
                }
            }
            "client.find.open" => {
                let q = self.find.as_ref().map(|f| f.query.clone()).unwrap_or_default();
                self.find = Some(Find { query: q, result: (None, 0), focus: true });
            }
            "client.find.next" | "client.find.previous" => {
                let fwd = name.ends_with("next");
                if let Some(q) = self.find.as_ref().map(|f| f.query.clone()) {
                    let r = self.focused_term().map(|t| t.find(&q, Some(fwd))).unwrap_or((None, 0));
                    if let Some(f) = self.find.as_mut() {
                        f.result = r;
                    }
                }
            }
            "client.font.increase" => self.settings.font_size = clamp_font(self.settings.font_size + FONT_STEP_KEYS),
            "client.font.decrease" => self.settings.font_size = clamp_font(self.settings.font_size - FONT_STEP_KEYS),
            "client.font.reset" => self.settings.font_size = DEFAULT_FONT,
            "client.sidebar.toggle" => self.settings.sidebar = !self.settings.sidebar,
            "client.sidebar.activity.toggle" => self.settings.activity = !self.settings.activity,
            "client.sidebar.activity.by_session" => {
                self.settings.activity = true;
                self.settings.activity_by_priority = false;
            }
            "client.sidebar.activity.by_priority" => {
                self.settings.activity = true;
                self.settings.activity_by_priority = true;
            }
            "client.sidebar.filter.focus" => {
                self.settings.sidebar = true;
                self.focus_filter = true;
            }
            "client.tab_style.toggle" => self.settings.tabs_on_top = !self.settings.tabs_on_top,
            "client.theme.change" => {
                let cur = self.theme().id.clone();
                let sel = self.themes.iter().position(|t| t.id == cur).unwrap_or(0);
                self.overlay = Overlay::Themes { query: String::new(), sel, before: cur };
            }
            "client.appearance.switch_mode" => {
                self.settings.appearance = match self.settings.appearance {
                    Appearance::Dark => Appearance::Light,
                    Appearance::Light => Appearance::Dark,
                };
                self.apply_theme();
            }
            _ => self.notice(ctx, format!("{name} isn't available on Linux yet")),
        }
        let _ = now;
    }

    fn apply_theme(&mut self) {
        let th = self.theme().clone();
        for t in self.terms.values_mut() {
            t.set_theme(&th);
        }
    }

    fn finish_input(&mut self, what: Input, text: String) {
        let text = text.trim().to_string();
        match what {
            Input::RenameSession(id) if self.sessions.iter().any(|s| s.id == id && s.rex.is_some()) => {
                let link = self.sessions.iter().find(|s| s.id == id).and_then(|s| s.rex.clone()).unwrap();
                self.rex_request(&link.server, "session.set_label", serde_json::json!({"session_id": link.session_id, "label": text}), Req::Other);
            }
            Input::RenameTab(id) if self.sessions.iter().any(|s| s.rex.is_some() && s.windows.iter().any(|w| w.id == id)) => {
                let link = self.sessions.iter().find(|s| s.windows.iter().any(|w| w.id == id)).and_then(|s| s.rex.clone()).unwrap();
                let wid = self.server_id_of(id);
                self.rex_request(&link.server, "session.set_window_label", serde_json::json!({"session_id": link.session_id, "window_id": wid, "label": text}), Req::Other);
            }
            Input::RenameSession(id) => {
                if let Some(s) = self.sessions.iter_mut().find(|s| s.id == id) {
                    if !text.is_empty() {
                        s.name = text;
                    }
                }
            }
            Input::RenameTab(id) => {
                for s in &mut self.sessions {
                    if let Some(w) = s.windows.iter_mut().find(|w| w.id == id) {
                        w.label = (!text.is_empty()).then_some(text.clone());
                    }
                }
            }
            Input::RenamePane(id) => {
                if let Some(t) = self.terms.get_mut(&id) {
                    t.label = (!text.is_empty()).then_some(text);
                }
            }
            Input::AddHost => {
                if ssh::parse(&text).is_some() {
                    let h = Host { name: ssh::display_name(&text), address: text };
                    if !self.settings.hosts.contains(&h) {
                        self.settings.hosts.push(h.clone());
                    }
                    self.open_host(h);
                }
            }
            Input::GoToDirectory | Input::InsertPath => {
                let path = match text.strip_prefix('~') {
                    Some(r) => term::home() + r,
                    None => text,
                };
                let quoted = format!("'{}'", path.trim_end_matches('/').replace('\'', "'\\''"));
                let go = matches!(what, Input::GoToDirectory);
                if let Some(t) = self.focused_term() {
                    if go {
                        // Clear the line (ctrl+e, ctrl+u), then cd.
                        t.write(format!("\x05\x15cd {quoted}\r").as_bytes());
                    } else {
                        t.write(format!("{quoted} ").as_bytes());
                    }
                }
            }
        }
    }

    // ---------- persistence ----------

    fn save(&mut self) {
        if !self.persist {
            return;
        }
        let dir = state_dir();
        let snaps = dir.join("snapshots");
        if std::fs::create_dir_all(&snaps).is_err() {
            return;
        }
        let _ = std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let mut blocks = Vec::new();
        let mut keep = std::collections::HashSet::new();
        for (id, t) in &self.terms {
            let file = format!("{id}.snap");
            let snapshot = t.snapshot().and_then(|b| write_private(&snaps.join(&file), &b).ok()).map(|_| file.clone());
            keep.insert(file);
            blocks.push(BlockSave { id: *id, cwd: t.cwd(), label: t.label.clone(), resume: t.resume.clone(), snapshot });
        }
        for (id, p) in &self.pending {
            blocks.push(BlockSave { id: *id, cwd: p.cwd.clone(), label: p.label.clone(), resume: p.resume.clone(), snapshot: None });
        }
        // Sessions of Rex servers live on their servers.
        let own: Vec<Session> = self.sessions.iter().filter(|s| s.rex.is_none()).cloned().collect();
        let current = self.sessions.get(self.current).and_then(|c| own.iter().position(|s| s.id == c.id)).unwrap_or(0);
        // The session shown when the app closed, if it lives on a Rex server, to show it again.
        let current_rex = self.session().and_then(|s| s.rex.as_ref()).map(|r| r.session_id.clone());
        let st = SavedState { version: 1, sessions: own, current, next_id: self.next_id, blocks, settings: self.settings.clone(), current_rex };
        if let Ok(json) = serde_json::to_vec_pretty(&st) {
            let _ = write_private(&dir.join("state.json"), &json);
        }
        if let Ok(rd) = std::fs::read_dir(&snaps) {
            for e in rd.flatten() {
                if !keep.contains(&e.file_name().to_string_lossy().to_string()) {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }

    fn load(&mut self) -> bool {
        let dir = state_dir();
        let Ok(bytes) = std::fs::read(dir.join("state.json")) else { return false };
        let Ok(st) = serde_json::from_slice::<SavedState>(&bytes) else { return false };
        // Settings and saved hosts apply even when every session was on a Rex server.
        self.settings = st.settings;
        // Same clamps the original applies when it reads its settings (0x100a525fe, 0x100a4ee18).
        self.settings.font_size = clamp_font(self.settings.font_size);
        self.settings.inactive_opacity = clamp_opacity(self.settings.inactive_opacity);
        self.next_id = self.next_id.max(st.next_id);
        self.select_rex = st.current_rex;
        if st.sessions.is_empty() {
            return false;
        }
        let blocks: HashMap<BlockId, BlockSave> = st.blocks.into_iter().map(|b| (b.id, b)).collect();
        for s in &st.sessions {
            for w in &s.windows {
                let mut ids = Vec::new();
                w.leaves(&mut ids);
                for id in ids {
                    let b = blocks.get(&id);
                    let snapshot = b.and_then(|b| b.snapshot.as_ref()).and_then(|f| std::fs::read(dir.join("snapshots").join(f)).ok());
                    // Spec: a command whose reported cwd is gone is not resumed.
                    let resume = b.and_then(|b| b.resume.clone()).filter(|r| r.cwd.as_ref().is_none_or(|c| std::path::Path::new(c).is_dir()));
                    let cwd = resume.as_ref().and_then(|r| r.cwd.clone()).or_else(|| b.map(|b| b.cwd.clone())).unwrap_or_else(term::home);
                    self.pending.insert(id, Pending { cwd, label: b.and_then(|b| b.label.clone()), snapshot, resume, typed: None });
                }
            }
        }
        self.sessions = st.sessions;
        self.current = st.current.min(self.sessions.len() - 1);
        true
    }

    /// The picture taken with --screenshot: two sessions, split panes, programs reporting status.
    fn demo(&mut self) {
        let home = term::home();
        self.new_session(Some("kinglet".into()));
        let f = self.focused().unwrap();
        let nb = self.new_block(home.clone());
        if let Some(w) = self.window_mut() {
            w.root.split(f, nb, Dir::Right);
            w.label = Some("editor".into());
        }
        let report = |state: &str, app: &str, msg: &str, extra: &str| {
            use base64::Engine;
            let m = base64::engine::general_purpose::STANDARD.encode(msg);
            format!(" clear; echo '{msg}'; printf '\\033]7501;state={state}:app={app}:msg={m}{extra}\\033\\\\'; sleep 600\r")
        };
        if let Some(p) = self.pending.get_mut(&f) {
            p.typed = Some(" clear; ls -p --color=always ~ ~/projects\r".into());
        }
        let fl = self.new_block(home.clone());
        if let Some(p) = self.pending.get_mut(&fl) {
            p.label = Some("scratch".into());
            // An image, sent with the Kitty graphics protocol through a temporary file (t=t).
            let png = std::env::temp_dir().join("tty-graphics-protocol-kinglet-demo.png");
            let _ = std::fs::write(&png, include_bytes!("../assets/kinglet.png"));
            use base64::Engine;
            let path = base64::engine::general_purpose::STANDARD.encode(png.to_string_lossy().as_bytes());
            p.typed = Some(format!(" clear; echo 'A floating pane with an image:'; printf '\\033_Gf=100,a=T,t=t,c=16,r=7;{path}\\033\\\\'; echo\r"));
        }
        let fid = self.alloc();
        if let Some(w) = self.window_mut() {
            w.floats.push(Float { id: fid, bounds: [0.3, 0.55, 0.4, 0.38], minimized: false, root: Node::Leaf(fl) });
        }
        if let Some(p) = self.pending.get_mut(&nb) {
            p.label = Some("build".into());
            p.typed = Some(report("working", "cargo", "Compiling 214 crates", ":progress=62"));
        }
        // second tab: waiting on the person
        let w = self.new_window(home.clone());
        let b = w.focused;
        self.pending.get_mut(&b).unwrap().typed = Some(report("blocked", "deploy", "Approve deploy to production?", ":kind=permission"));
        let mut w = w;
        w.label = Some("deploy".into());
        self.sessions[0].windows.push(w);
        let w = self.new_window(home.clone());
        let b = w.focused;
        self.pending.get_mut(&b).unwrap().typed = Some(report("working", "tests", "Running test suite", ""));
        let mut w = w;
        w.label = Some("tests".into());
        self.sessions[0].windows.push(w);
        // another session with finished work
        self.new_session(Some("notes".into()));
        let b = self.focused().unwrap();
        self.pending.get_mut(&b).unwrap().typed = Some(report("done", "backup", "Photos synced", ""));
        self.window_mut().unwrap().label = Some("backup".into());
        self.new_session(Some("homelab".into()));
        let b = self.focused().unwrap();
        self.pending.get_mut(&b).unwrap().typed = Some(report("error", "rsync", "rsync failed", ""));
        self.window_mut().unwrap().label = Some("sync".into());
        self.current = 0;
        self.sessions[0].active = 0;
        self.settings.activity = true;
    }

    // ---------- input ----------

    fn handle_keys(&mut self, ctx: &egui::Context) {
        let events = ctx.input(|i| i.events.clone());
        // Changing a shortcut: the next keys pressed become it (Esc cancels, Backspace removes it).
        if let Some(action) = self.recording {
            for ev in &events {
                if let egui::Event::Key { key, physical_key, pressed: true, modifiers, .. } = ev {
                    let k = physical_key.unwrap_or(*key);
                    // Ctrl, Shift and Alt arrive as keys of their own: wait for the key they go with.
                    if matches!(k, Key::ShiftLeft | Key::ShiftRight | Key::ControlLeft | Key::ControlRight | Key::AltLeft | Key::AltRight | Key::SuperLeft | Key::SuperRight) {
                        continue;
                    }
                    match k {
                        Key::Escape => {}
                        Key::Backspace | Key::Delete if !modifiers.any() => self.set_shortcut(action, String::new()),
                        _ => self.set_shortcut(action, chord_name(Chord { ctrl: modifiers.ctrl, shift: modifiers.shift, alt: modifiers.alt, key: k })),
                    }
                    self.recording = None;
                    // Nothing else acts on it (the focused button would take Enter or Space).
                    ctx.input_mut(|i| i.consume_key(*modifiers, *key));
                    break;
                }
            }
            return;
        }
        // Only a text field counts; a focused button or pane must not swallow the keys.
        let typing_in_field = ctx.text_edit_focused();
        let overlay_open = !matches!(self.overlay, Overlay::None);
        let mut skip_text = false;
        for ev in events {
            match ev {
                egui::Event::Key { key, physical_key, pressed: true, modifiers, .. } => {
                    let k = physical_key.unwrap_or(key);
                    if !overlay_open && !typing_in_field && self.rex_key(ctx, k, modifiers) {
                        skip_text = true;
                        continue;
                    }
                    let chord = Chord { ctrl: modifiers.ctrl, shift: modifiers.shift, alt: modifiers.alt, key: k };
                    // Match the physical key first, then what the layout types (e.g. Plus for Shift+=).
                    let found = self.keymap.iter().find(|(c, _)| *c == chord).or_else(|| self.keymap.iter().find(|(c, _)| *c == Chord { key, ..chord }));
                    if let Some((_, action)) = found {
                        let action = *action;
                        // Palette, find and settings shortcuts work from text fields too.
                        if !typing_in_field || (matches!(action, "client.palette.toggle" | "client.find.next" | "client.find.previous" | "session.switch") || action.starts_with("client.font.")) {
                            self.run(ctx, action);
                            skip_text = true;
                            continue;
                        }
                    }
                    if overlay_open || typing_in_field || self.settings_open && ctx.egui_wants_keyboard_input() {
                        continue;
                    }
                    if k == Key::Enter && !modifiers.any() {
                        if let Some(f) = self.focused().filter(|f| self.terms.get(f).is_some_and(|t| t.remote && t.exited)) {
                            self.reconnect_pane(f);
                            continue;
                        }
                    }
                    let Some((gk, unshifted)) = term::map_key(k) else { continue };
                    let printable = unshifted.is_some();
                    if printable && !modifiers.ctrl && !modifiers.alt {
                        continue; // the Text event carries it
                    }
                    let text = if printable && modifiers.alt && !modifiers.ctrl {
                        unshifted.map(|c| if modifiers.shift { c.to_uppercase().to_string() } else { c.to_string() })
                    } else {
                        None
                    };
                    if let Some(f) = self.focused() {
                        if let Some(t) = self.terms.get_mut(&f) {
                            t.status.acknowledge();
                            t.select(None, (0, 0));
                            t.key(gk, term::mods(modifiers), text.as_deref(), unshifted);
                        }
                    }
                    if printable {
                        skip_text = true;
                    }
                }
                egui::Event::Text(text) if !overlay_open && !typing_in_field => {
                    if skip_text {
                        skip_text = false;
                        continue;
                    }
                    if let Some(t) = self.focused_term() {
                        t.status.acknowledge();
                        t.write(text.as_bytes());
                    }
                }
                _ => {}
            }
        }
    }

    // ---------- drawing ----------

    fn style_ui(&self, ctx: &egui::Context) {
        let th = self.theme();
        let mut v = if th.dark { egui::Visuals::dark() } else { egui::Visuals::light() };
        v.panel_fill = th.chrome();
        v.window_fill = th.raised();
        v.extreme_bg_color = th.bg;
        v.override_text_color = Some(th.fg);
        v.selection.bg_fill = mix(th.bg, th.accent(), 0.35);
        v.widgets.hovered.weak_bg_fill = th.raised();
        v.widgets.inactive.weak_bg_fill = Color32::TRANSPARENT;
        v.window_stroke = Stroke::new(1.0, th.line());
        ctx.set_visuals(v);
    }

    fn status_icon(&self, p: &egui::Painter, c: Pos2, r: f32, rec: &Record, time: f64) {
        let th = self.theme();
        match rec.state {
            State::Working => {
                let col = th.accent();
                p.circle_stroke(c, r, Stroke::new(1.5, mix(th.chrome(), col, 0.25)));
                let (start, sweep) = match rec.progress {
                    Some(pr) => (-std::f32::consts::FRAC_PI_2, pr as f32 / 100.0 * std::f32::consts::TAU),
                    None => ((time as f32) * 5.0, 1.8),
                };
                let pts: Vec<Pos2> = (0..=16).map(|i| {
                    let a = start + sweep * i as f32 / 16.0;
                    c + vec2(a.cos(), a.sin()) * r
                }).collect();
                p.add(egui::Shape::line(pts, Stroke::new(1.8, col)));
            }
            State::Blocked => {
                p.circle_filled(c, r, th.ansi[3]);
                let glyph = if rec.kind == Some(Kind::Question) { "?" } else { "!" };
                p.text(c, Align2::CENTER_CENTER, glyph, FontId::proportional(r * 1.6), th.bg);
            }
            State::Done => {
                p.circle_filled(c, r, th.ansi[2]);
                let s = Stroke::new(1.6, th.bg);
                p.line_segment([c + vec2(-r * 0.45, 0.0), c + vec2(-r * 0.1, r * 0.4)], s);
                p.line_segment([c + vec2(-r * 0.1, r * 0.4), c + vec2(r * 0.5, -r * 0.4)], s);
            }
            State::Error => {
                p.circle_filled(c, r, th.ansi[1]);
                let s = Stroke::new(1.6, th.bg);
                let d = r * 0.4;
                p.line_segment([c + vec2(-d, -d), c + vec2(d, d)], s);
                p.line_segment([c + vec2(-d, d), c + vec2(d, -d)], s);
            }
            State::Idle => {
                p.circle_stroke(c, r * 0.6, Stroke::new(1.2, th.muted()));
            }
        }
    }

    /// A host's connection: what to say, its colour, and whether ↻ and ✕ apply.
    fn host_state(&self, name: &str, time: f64, th: &Theme) -> (String, Color32, bool, bool) {
        if let Some(sv) = self.servers.iter().find(|s| s.name == name) {
            if sv.down { ("reconnecting…".to_string(), th.ansi[3], true, true) } else { ("connected".to_string(), th.ansi[2], false, true) }
        } else if self.connecting.contains(name) {
            ("connecting…".to_string(), th.ansi[3], false, true)
        } else if let Some(r) = self.retry.get(name) {
            let state = if r.at.is_finite() { format!("retrying in {}s", (r.at - time).max(0.0).ceil()) } else { "can't connect".to_string() };
            (state, th.ansi[1], true, r.at.is_finite())
        } else if self.is_plain(name) {
            // Plain SSH: what its panes' ssh processes say (ssh notices a dead network within a minute).
            let panes = self.plain_panes(name);
            let lost = panes.iter().filter(|b| self.terms.get(b).is_some_and(|t| t.exited)).count();
            let live = panes.iter().filter(|b| self.terms.get(b).is_some_and(|t| !t.exited)).count();
            if lost > 0 {
                ("connection lost".to_string(), th.ansi[1], true, false)
            } else if live > 0 {
                ("connected · SSH".to_string(), th.ansi[2], false, false)
            } else {
                ("SSH only · no sessions".to_string(), th.muted(), true, false)
            }
        } else {
            ("not connected".to_string(), th.muted(), true, false)
        }
    }

    /// Every host with its connection state, and buttons to retry, disconnect or forget it.
    fn hosts_list(&mut self, ui: &mut egui::Ui, th: &Theme, time: f64) {
        let names = self.host_names();
        if names.is_empty() {
            return;
        }
        ui.add_space(6.0);
        ui.label(egui::RichText::new("HOSTS").size(11.0).color(th.muted()).strong());
        if self.retry.values().any(|r| r.at.is_finite()) {
            ui.ctx().request_repaint_after(std::time::Duration::from_secs(1)); // the countdown
        }
        let mut todo: Option<(&str, String)> = None;
        for name in names {
            let server = self.servers.iter().find(|s| s.name == name);
            let (state, color, can_retry, can_close) = self.host_state(&name, time, th);
            let why = self.retry.get(&name).map(|r| r.why.clone());
            // Buttons first, from the right, so a long state cuts off instead of widening the sidebar.
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if can_close && ui.add(egui::Button::new("✕").frame(false)).on_hover_text("Disconnect (its sessions keep running there)").clicked() {
                        todo = Some(("close", name.clone()));
                    }
                    // A plain host with no session yet gets a new one (+); otherwise ↻ reconnects.
                    let plain = self.is_plain(&name) && !self.retry.contains_key(&name);
                    let new = plain && self.plain_panes(&name).is_empty();
                    let (icon, tip) = if new {
                        ("+", "New SSH session (no Rex server there)")
                    } else if plain {
                        ("↻", "Reconnect the panes that lost their connection")
                    } else if server.is_some() || self.retry.contains_key(&name) {
                        ("↻", "Retry now")
                    } else {
                        ("↻", "Connect")
                    };
                    if can_retry && ui.add(egui::Button::new(icon).frame(false)).on_hover_text(tip).clicked() {
                        todo = Some(("retry", name.clone()));
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        let (dot, _) = ui.allocate_exact_size(vec2(10.0, 18.0), Sense::hover());
                        ui.painter().circle_filled(dot.center(), 3.5, color);
                        let l = ui.add(egui::Label::new(egui::RichText::new(&name).size(12.5)).sense(Sense::click())).on_hover_text("Right-click for Connect, Disconnect, Forget");
                        let st = ui.add(egui::Label::new(egui::RichText::new(&state).size(11.0).color(color)).truncate());
                        if let Some(w) = &why {
                            st.on_hover_text(w);
                        }
                        l.context_menu(|ui| {
                            if ui.button("Connect / Retry Now").clicked() {
                                todo = Some(("retry", name.clone()));
                            }
                            if ui.button("Disconnect").clicked() {
                                todo = Some(("close", name.clone()));
                            }
                            if self.settings.hosts.iter().any(|h| h.name == name) && ui.button("Forget Host").clicked() {
                                todo = Some(("forget", name.clone()));
                            }
                        });
                    });
                });
            });
        }
        match todo {
            Some(("retry", n)) => self.host_retry(&n),
            Some(("close", n)) => self.host_disconnect(&n),
            Some(("forget", n)) => self.host_forget(&n),
            _ => {}
        }
    }

    fn sidebar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let th = self.theme().clone();
        let time = ctx.input(|i| i.time);
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("SESSIONS").size(11.0).color(th.muted()).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(egui::Button::new("+").frame(false)).on_hover_text("New Session").clicked() {
                    self.run(ctx, "session.new");
                }
            });
        });
        let fresp = ui.add(egui::TextEdit::singleline(&mut self.filter).hint_text("Filter tabs").desired_width(f32::INFINITY));
        if self.focus_filter {
            fresp.request_focus();
            self.focus_filter = false;
        }
        if fresp.has_focus() && ui.input(|i| i.key_pressed(Key::Escape)) {
            self.filter.clear();
            fresp.surrender_focus();
        }
        ui.add_space(4.0);
        // The visible way in to remote hosts (also Ctrl+Alt+N and the palette).
        let label = format!("Connect over SSH…   {}", chord_label(&shortcut_of(&self.settings.shortcuts, "session.new.on_host").unwrap_or_default()));
        if ui
            .add_sized([ui.available_width(), 26.0], egui::Button::new(egui::RichText::new(label).size(12.5)).fill(mix(th.chrome(), th.fg, 0.06)).corner_radius(6.0))
            .on_hover_text("Open a session on another computer with your ssh keys and config")
            .clicked()
        {
            self.run(ctx, "session.new.on_host");
        }
        self.hosts_list(ui, &th, time);
        ui.add_space(4.0);
        let mut action: Option<Box<dyn FnOnce(&mut RexApp)>> = None;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for (si, s) in self.sessions.iter().enumerate() {
                let titles: Vec<(usize, String, Option<Record>, bool)> = s
                    .windows
                    .iter()
                    .enumerate()
                    .map(|(wi, w)| (wi, self.window_title(w), self.window_status(w), w.unread))
                    .filter(|(_, t, _, _)| self.filter.is_empty() || fuzzy(t, &self.filter) || fuzzy(&s.name, &self.filter))
                    .collect();
                if titles.is_empty() {
                    continue;
                }
                let is_cur = si == self.current;
                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 26.0), Sense::click());
                let p = ui.painter();
                if is_cur {
                    p.rect_filled(rect, 6.0, mix(th.chrome(), th.fg, 0.07));
                } else if resp.hovered() {
                    p.rect_filled(rect, 6.0, mix(th.chrome(), th.fg, 0.04));
                }
                chevron(p, rect.left_center() + vec2(10.0, 0.0), !s.collapsed, th.muted());
                let name_r = p.text(rect.left_center() + vec2(22.0, 0.0), Align2::LEFT_CENTER, &s.name, FontId::proportional(13.5), th.fg);
                // The host's connection, as in the Hosts list; a plain SSH pane whose ssh ended lost it.
                if let Some(host) = s.rex.as_ref().map(|r| r.server.clone()).or(s.host.as_ref().map(|h| h.name.clone())) {
                    let (mut state, mut color, ..) = self.host_state(&host, time, &th);
                    let lost = s.host.is_some() && s.windows.iter().any(|w| {
                        let mut l = Vec::new();
                        w.leaves(&mut l);
                        l.iter().any(|b| self.terms.get(b).is_some_and(|t| t.remote && t.exited))
                    });
                    if lost {
                        (state, color) = ("connection lost".to_string(), th.ansi[1]);
                    }
                    let fine = matches!(state.as_str(), "connected" | "connected · SSH");
                    let on = if host == s.name { String::new() } else { format!("on {host}") };
                    let txt = match (on.is_empty(), fine) {
                        (_, true) => on,
                        (true, false) => state,
                        (false, false) => format!("{on} · {state}"),
                    };
                    p.text(pos2(name_r.right() + 6.0, rect.center().y), Align2::LEFT_CENTER, txt, FontId::proportional(11.5), if fine { th.muted() } else { color });
                }
                // Sessions with finished or blocked work show an indicator.
                let needs: Option<Record> = titles.iter().filter_map(|t| t.2.clone()).filter(|r| matches!(r.state, State::Blocked | State::Done | State::Error)).max_by_key(|r| r.state.priority());
                if let Some(r) = needs {
                    self.status_icon(p, rect.right_center() - vec2(12.0, 0.0), 5.0, &r, time);
                }
                if resp.clicked() {
                    let sid = s.id;
                    let collapse_hit = resp.interact_pointer_pos().is_some_and(|pp| pp.x < rect.left() + 18.0);
                    action = Some(Box::new(move |a: &mut RexApp| {
                        if let Some(i) = a.sessions.iter().position(|x| x.id == sid) {
                            if collapse_hit {
                                a.sessions[i].collapsed = !a.sessions[i].collapsed;
                            } else {
                                a.current = i;
                                a.acknowledge_focused();
                                a.remember();
                            }
                        }
                    }));
                }
                if resp.double_clicked() {
                    let (sid, name) = (s.id, s.name.clone());
                    action = Some(Box::new(move |a: &mut RexApp| {
                        a.overlay = Overlay::Input { title: "Rename Session".into(), text: name, what: Input::RenameSession(sid) };
                    }));
                }
                let sid = s.id;
                // Each runs on this session, as if it were the current one: on a Rex server the
                // server does it (a new window, destroying the session), so every client sees it.
                let on_session = |act: &'static str| -> Box<dyn FnOnce(&mut RexApp)> {
                    Box::new(move |a: &mut RexApp| {
                        if let Some(i) = a.sessions.iter().position(|x| x.id == sid) {
                            a.current = i;
                            let ctx = a.ctx.clone();
                            a.run(&ctx, act);
                        }
                    })
                };
                resp.context_menu(|ui| {
                    if ui.button("New Tab").clicked() {
                        action = Some(on_session("client.tab.new"));
                    }
                    if ui.button("Rename Session").clicked() {
                        let name = s.name.clone();
                        action = Some(Box::new(move |a: &mut RexApp| a.overlay = Overlay::Input { title: "Rename Session".into(), text: name, what: Input::RenameSession(sid) }));
                    }
                    if s.rex.is_some() && ui.button("Detach Session").on_hover_text("Keep it running on the server, hidden here").clicked() {
                        action = Some(on_session("session.detach"));
                    }
                    if ui.button("Close Session").clicked() {
                        action = Some(on_session("session.close"));
                    }
                });
                if s.collapsed && self.filter.is_empty() {
                    continue;
                }
                for (wi, title, st, unread) in titles {
                    let active = is_cur && wi == s.active;
                    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 24.0), Sense::click());
                    let p = ui.painter();
                    if active {
                        p.rect_filled(rect.shrink2(vec2(0.0, 1.0)), 6.0, mix(th.chrome(), th.accent(), 0.18));
                    } else if resp.hovered() {
                        p.rect_filled(rect.shrink2(vec2(0.0, 1.0)), 6.0, mix(th.chrome(), th.fg, 0.05));
                    }
                    let icon_c = rect.left_center() + vec2(30.0, 0.0);
                    match &st {
                        Some(r) if !active || r.state != State::Idle => self.status_icon(p, icon_c, 5.0, r, time),
                        _ => {
                            p.text(icon_c, Align2::CENTER_CENTER, "›", FontId::monospace(12.0), th.muted());
                        }
                    }
                    let col = if active { th.fg } else { mix(th.chrome(), th.fg, 0.78) };
                    let galley_w = rect.width() - 60.0;
                    let mut t = title.clone();
                    while t.chars().count() > 3 && t.chars().count() as f32 * 7.0 > galley_w {
                        t.pop();
                    }
                    if t.len() < title.len() {
                        t.push('…');
                    }
                    p.text(rect.left_center() + vec2(42.0, 0.0), Align2::LEFT_CENTER, t, FontId::proportional(13.0), col);
                    if unread {
                        p.circle_filled(rect.right_center() - vec2(12.0, 0.0), 3.5, th.accent());
                    }
                    if resp.clicked() {
                        let (sid, wid) = (s.id, s.windows[wi].id);
                        action = Some(Box::new(move |a: &mut RexApp| {
                            a.goto(sid, wid, None);
                            a.remember();
                        }));
                    }
                }
                ui.add_space(4.0);
            }
            // Rex sessions without a tab: click for a terminal, right-click to close.
            for (server, rsid, label, detached) in &self.empty {
                if !self.filter.is_empty() && !fuzzy(label, &self.filter) {
                    continue;
                }
                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 26.0), Sense::click());
                let p = ui.painter();
                if resp.hovered() {
                    p.rect_filled(rect, 6.0, mix(th.chrome(), th.fg, 0.04));
                }
                let name_r = p.text(rect.left_center() + vec2(22.0, 0.0), Align2::LEFT_CENTER, label, FontId::proportional(13.5), th.muted());
                let what = if *detached { "detached" } else { "no tabs" };
                p.text(pos2(name_r.right() + 6.0, rect.center().y), Align2::LEFT_CENTER, format!("on {server} · {what}"), FontId::proportional(11.5), th.muted());
                if *detached {
                    let attach = |server: String, rsid: String| -> Box<dyn FnOnce(&mut RexApp)> { Box::new(move |a: &mut RexApp| a.attach_session(&server, &rsid)) };
                    let resp = resp.on_hover_text("Click to attach; right-click to close it");
                    if resp.clicked() {
                        action = Some(attach(server.clone(), rsid.clone()));
                    }
                    resp.context_menu(|ui| {
                        if ui.button("Attach").clicked() {
                            action = Some(attach(server.clone(), rsid.clone()));
                        }
                        if ui.button("Close Session").clicked() {
                            let (server, rsid) = (server.clone(), rsid.clone());
                            action = Some(Box::new(move |a: &mut RexApp| {
                                a.rex_request(&server, "session.destroy", serde_json::json!({"session_id": rsid, "undoable": true}), Req::Other);
                            }));
                        }
                    });
                    continue;
                }
                let new_terminal = |server: String, rsid: String| -> Box<dyn FnOnce(&mut RexApp)> {
                    Box::new(move |a: &mut RexApp| {
                        a.select_rex = Some(rsid.clone());
                        let shell = serde_json::json!({"block": {"flavor": rex::TERMINAL_FLAVOR}});
                        a.rex_request(&server, "session.new_window", serde_json::json!({"session_id": rsid, "layout": shell}), Req::Other);
                    })
                };
                let resp = resp.on_hover_text("Click for a terminal in this session; right-click to close it");
                if resp.clicked() {
                    action = Some(new_terminal(server.clone(), rsid.clone()));
                }
                resp.context_menu(|ui| {
                    if ui.button("New Terminal").clicked() {
                        action = Some(new_terminal(server.clone(), rsid.clone()));
                    }
                    if ui.button("Close Session").clicked() {
                        let (server, rsid) = (server.clone(), rsid.clone());
                        action = Some(Box::new(move |a: &mut RexApp| {
                            a.rex_request(&server, "session.destroy", serde_json::json!({"session_id": rsid, "undoable": true}), Req::Other);
                        }));
                    }
                });
            }
        });
        if let Some(f) = action {
            f(self);
        }
    }

    fn activity(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let th = self.theme().clone();
        let time = ctx.input(|i| i.time);
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("ACTIVITY").size(11.0).color(th.muted()).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let lbl = if self.settings.activity_by_priority { "By priority" } else { "By session" };
                if ui.add(egui::Button::new(egui::RichText::new(lbl).size(11.0)).frame(false)).clicked() {
                    self.settings.activity_by_priority = !self.settings.activity_by_priority;
                }
            });
        });
        ui.add_space(4.0);
        // (session idx, session, window, block, record id, record)
        let mut items = Vec::new();
        for (si, s) in self.sessions.iter().enumerate() {
            for w in &s.windows {
                let mut ids = Vec::new();
                w.leaves(&mut ids);
                for id in ids {
                    if let Some(t) = self.terms.get(&id) {
                        // What the shell's marks and output tell is only shown when the program itself says nothing.
                        let synthetic = |k: &str| matches!(k, "command" | "output");
                        let reported = t.status.map.iter().any(|(k, r)| !synthetic(k) && r.state != State::Idle);
                        for (rid, r) in &t.status.map {
                            if r.state == State::Idle && !self.settings.idle_in_activity || reported && synthetic(rid) {
                                continue;
                            }
                            let app = t.status.app_of(rid).unwrap_or_default();
                            items.push((si, s.id, w.id, id, s.name.clone(), self.window_title(w), app, r.clone()));
                        }
                    }
                }
            }
        }
        if self.settings.activity_by_priority {
            items.sort_by_key(|i| (std::cmp::Reverse(i.7.state.priority()), std::cmp::Reverse(i.7.seq)));
        }
        let mut go = None;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            if items.is_empty() {
                ui.add_space(12.0);
                ui.label(egui::RichText::new("Nothing running. Programs that report their status show up here.").size(12.0).color(th.muted()));
            }
            let mut last_session = None;
            for (si, sid, wid, bid, sname, wtitle, app, rec) in items {
                if !self.settings.activity_by_priority && last_session != Some(si) {
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new(&sname).size(11.5).color(th.muted()));
                    last_session = Some(si);
                }
                let h = if rec.msg.is_some() { 46.0 } else { 30.0 };
                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::click());
                let p = ui.painter();
                p.rect_filled(rect.shrink(1.0), 8.0, if resp.hovered() { mix(th.chrome(), th.fg, 0.08) } else { mix(th.chrome(), th.fg, 0.04) });
                self.status_icon(p, pos2(rect.left() + 16.0, rect.top() + 15.0), 6.0, &rec, time);
                let head = match (&rec.title, app.is_empty()) {
                    (Some(t), _) => t.clone(),
                    (None, false) => app.clone(),
                    (None, true) => wtitle.clone(),
                };
                p.text(pos2(rect.left() + 30.0, rect.top() + 15.0), Align2::LEFT_CENTER, format!("{head} · {}", rec.state.label()), FontId::proportional(12.5), th.fg);
                if let Some(m) = &rec.msg {
                    let m: String = m.chars().filter(|c| !matches!(*c as u32, 0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069)).take(48).collect();
                    p.text(pos2(rect.left() + 30.0, rect.top() + 32.0), Align2::LEFT_CENTER, m, FontId::proportional(11.5), th.muted());
                }
                // Say which terminal it came from (spec: a program can't pose as another).
                resp.clone().on_hover_text(format!("{sname} › {wtitle}"));
                if resp.clicked() {
                    go = Some((sid, wid, bid));
                }
            }
        });
        if let Some((s, w, b)) = go {
            self.goto(s, w, Some(b));
            self.remember();
        }
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let th = self.theme().clone();
        let time = ctx.input(|i| i.time);
        let Some(s) = self.session() else { return };
        let mut act: Option<String> = None;
        let mut pick = None;
        let mut close = None;
        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            if self.settings.tabs_on_top {
                for (wi, w) in s.windows.iter().enumerate() {
                    let active = wi == s.active;
                    let title = self.window_title(w);
                    let width = (title.chars().count() as f32 * 7.2 + 56.0).clamp(90.0, 220.0);
                    let (rect, resp) = ui.allocate_exact_size(vec2(width, 28.0), Sense::click());
                    let p = ui.painter();
                    if active {
                        p.rect_filled(rect, 7.0, th.bg);
                        p.rect_stroke(rect, 7.0, Stroke::new(1.0, th.line()), StrokeKind::Inside);
                    } else if resp.hovered() {
                        p.rect_filled(rect, 7.0, mix(th.chrome(), th.fg, 0.05));
                    }
                    let st = self.window_status(w);
                    // Unfocused tabs show the program's status.
                    match (&st, active) {
                        (Some(r), false) if r.state != State::Idle => self.status_icon(p, rect.left_center() + vec2(14.0, 0.0), 5.0, r, time),
                        _ => {
                            p.text(rect.left_center() + vec2(14.0, 0.0), Align2::CENTER_CENTER, format!("{}", wi + 1), FontId::monospace(10.5), th.muted());
                        }
                    }
                    let mut t = title.clone();
                    let maxc = ((width - 52.0) / 7.2) as usize;
                    if t.chars().count() > maxc {
                        t = t.chars().take(maxc.saturating_sub(1)).collect::<String>() + "…";
                    }
                    p.text(rect.left_center() + vec2(26.0, 0.0), Align2::LEFT_CENTER, t, FontId::proportional(13.0), if active { th.fg } else { th.muted() });
                    if w.unread {
                        p.circle_filled(rect.right_center() - vec2(12.0, 0.0), 3.0, th.accent());
                    }
                    let xr = Rect::from_center_size(rect.right_center() - vec2(12.0, 0.0), vec2(16.0, 16.0));
                    if resp.hovered() {
                        p.text(xr.center(), Align2::CENTER_CENTER, "×", FontId::proportional(14.0), th.muted());
                    }
                    if resp.clicked() {
                        if resp.interact_pointer_pos().is_some_and(|pp| xr.contains(pp)) {
                            close = Some(wi);
                        } else {
                            pick = Some(wi);
                        }
                    }
                    if resp.double_clicked() {
                        act = Some("client.tab.rename".into());
                    }
                }
                if ui.add(egui::Button::new(egui::RichText::new("+").size(16.0)).frame(false)).on_hover_text("New Tab").clicked() {
                    act = Some("client.tab.new".into());
                }
            } else {
                ui.label(egui::RichText::new(&s.name).strong());
                if let Some(w) = s.windows.get(s.active) {
                    ui.label(egui::RichText::new(format!("›  {}", self.window_title(w))).color(th.muted()));
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(egui::Button::new(egui::RichText::new("Settings").size(12.0)).frame(false)).on_hover_text("Settings (Ctrl+,): font, size, theme").clicked() {
                    act = Some("client.settings".into());
                }
                if ui.add(egui::Button::new(egui::RichText::new("Shortcuts").size(12.0)).frame(false)).on_hover_text("Keyboard shortcuts (F1)").clicked() {
                    act = Some("client.key_hints.show".into());
                }
                if ui.add(egui::Button::new(egui::RichText::new("Activity").size(12.0)).selected(self.settings.activity).frame(false)).clicked() {
                    act = Some("client.sidebar.activity.toggle".into());
                }
                let label = format!("Search actions   {}", chord_label(&shortcut_of(&self.settings.shortcuts, "client.palette.toggle").unwrap_or_default()));
                if ui.add(egui::Button::new(egui::RichText::new(label).size(12.0).color(th.muted())).fill(mix(th.chrome(), th.fg, 0.05)).corner_radius(6.0)).clicked() {
                    act = Some("client.palette.toggle".into());
                }
                let (text, tip) = match &self.update {
                    Update::Available(r) => (format!("Update to {}", r.version), "Download and install the new release"),
                    Update::Installing(v) => (format!("Installing {v}…"), "Downloading the new release"),
                    Update::Ready(_) => ("Restart to update".to_string(), "Restart Kinglet; your sessions come back"),
                    _ => (String::new(), ""),
                };
                if !text.is_empty() && ui.add(egui::Button::new(egui::RichText::new(text).size(12.0).color(th.ansi[4])).frame(false)).on_hover_text(tip).clicked() {
                    match self.update {
                        Update::Available(_) => act = Some("client.update.install".into()),
                        Update::Ready(_) => act = Some("client.update.restart".into()),
                        _ => {}
                    }
                }
            });
        });
        if let Some(wi) = pick {
            if let Some(s) = self.sessions.get_mut(self.current) {
                s.active = wi;
                s.windows[wi].unread = false;
            }
            self.acknowledge_focused();
            self.remember();
        }
        if let Some(wi) = close {
            let c = self.current;
            self.close_window(c, wi);
        }
        if let Some(a) = act {
            self.run(ctx, &a);
        }
    }

    fn panes(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let th = self.theme().clone();
        let time = ctx.input(|i| i.time);
        let area = ui.max_rect();
        let mut menu: Option<(BlockId, &'static str)> = None;
        let font = FontId::monospace(self.settings.font_size);
        let (cw, ch) = ctx.fonts_mut(|f| (f.glyph_width(&font, 'M'), f.row_height(&font)));
        self.cell = vec2(cw, ch);
        let Some(win) = self.window().cloned() else { return };
        let mut rects = Vec::new();
        let full = layout::Rect { x: area.left() + GAP, y: area.top() + GAP, w: area.width() - 2.0 * GAP, h: area.height() - 2.0 * GAP };
        let mut float_frames = Vec::new();
        if win.zoomed {
            rects.push((win.focused, full));
        } else {
            win.root.rects(full, GAP, &mut rects);
            // Floating panes go over the layout, back to front.
            for f in win.floats.iter().filter(|f| !f.minimized) {
                let [x, y, w, h] = f.bounds;
                let fr = layout::Rect { x: full.x + x * full.w, y: full.y + y * full.h, w: w * full.w, h: h * full.h };
                let mut first = Vec::new();
                f.root.leaves(&mut first);
                float_frames.push((first[0], Rect::from_min_size(pos2(fr.x, fr.y), vec2(fr.w, fr.h))));
                f.root.rects(fr, GAP, &mut rects);
            }
        }
        self.rects = rects.clone();
        let multi = rects.len() > 1;

        // Divider drags.
        if !win.zoomed {
            let mut divs = Vec::new();
            win.root.dividers(full, GAP, Vec::new(), &mut divs);
            for (i, (path, d, horiz, parent)) in divs.into_iter().enumerate() {
                let r = Rect::from_min_size(pos2(d.x, d.y), vec2(d.w, d.h)).expand2(if horiz { vec2(2.0, 0.0) } else { vec2(0.0, 2.0) });
                let resp = ui.interact(r, ui.scope_id().with(("div", i)), Sense::drag());
                if resp.hovered() || resp.dragged() {
                    ctx.set_cursor_icon(if horiz { egui::CursorIcon::ResizeHorizontal } else { egui::CursorIcon::ResizeVertical });
                }
                if resp.dragged() {
                    if let Some(pp) = resp.interact_pointer_pos() {
                        let v = if horiz { (pp.x - parent.x) / parent.w } else { (pp.y - parent.y) / parent.h };
                        if let Some(w) = self.window_mut() {
                            w.root.set_ratio(&path, v);
                        }
                    }
                }
                if resp.drag_stopped() {
                    self.rex_ratio(&path);
                }
            }
        }

        for (id, r) in rects {
            let rect = Rect::from_min_size(pos2(r.x, r.y), vec2(r.w, r.h));
            if let Some((_, fr)) = float_frames.iter().find(|(first, _)| *first == id) {
                // A floating window: a shadow and a frame so it reads as above the layout.
                let pf = ui.painter();
                pf.add(egui::epaint::Shadow { offset: [0, 10], blur: 30, spread: 2, color: Color32::from_black_alpha(140) }.as_shape(*fr, 10.0));
                pf.rect_filled(fr.expand(2.0), 10.0, th.chrome());
                pf.rect_stroke(fr.expand(2.0), 10.0, Stroke::new(1.0, th.line()), StrokeKind::Outside);
            }
            let focused = id == win.focused;
            let p = ui.painter_at(rect);
            p.rect_filled(rect, 8.0, th.bg);
            let mut body = rect;
            if multi {
                let hr = Rect::from_min_size(rect.min, vec2(rect.width(), HEADER_H));
                body.min.y += HEADER_H;
                let title = self.block_title(id);
                let cwd = self.terms.get(&id).map(|t| short_path(&t.cwd())).unwrap_or_default();
                let col = if focused { th.fg } else { th.muted() };
                let mut x = hr.left() + 10.0;
                if let Some(rec) = self.terms.get(&id).and_then(|t| t.status.headline().map(|(_, r)| r.clone())) {
                    self.status_icon(&p, pos2(x + 4.0, hr.center().y), 4.5, &rec, time);
                    x += 14.0;
                }
                p.text(pos2(x, hr.center().y), Align2::LEFT_CENTER, &title, FontId::proportional(12.0), col);
                p.text(hr.right_center() - vec2(10.0, 0.0), Align2::RIGHT_CENTER, cwd, FontId::proportional(11.0), th.muted());
                p.line_segment([pos2(hr.left() + 8.0, hr.bottom()), pos2(hr.right() - 8.0, hr.bottom())], Stroke::new(1.0, th.line()));
            }
            let inner = body.shrink(PAD);
            let cols = ((inner.width() / cw).floor() as u16).max(2);
            let rows = ((inner.height() / ch).floor() as u16).max(2);
            self.last_term_size = (rows, cols);

            if let Err(e) = self.spawn_pending(ctx, id, rows, cols) {
                p.text(inner.center(), Align2::CENTER_CENTER, format!("Couldn't start the shell: {e}"), FontId::proportional(13.0), th.ansi[1]);
                continue;
            }
            if let (Some(link), Some(bid)) = (self.session().and_then(|s| s.rex.clone()), self.server_id_of(id)) {
                if self.terms.contains_key(&id) && self.owned.insert(bid.clone()) {
                    // The block follows its owner's size and colours (server docs, session.own_block).
                    self.rex_request(&link.server, "session.own_block", serde_json::json!({"session_id": link.session_id, "block_ids": [bid], "mode": "take"}), Req::Other);
                }
            }
            let Some(t) = self.terms.get_mut(&id) else {
                if self.session().is_some_and(|s| s.rex.is_some()) {
                    p.text(inner.center(), Align2::CENTER_CENTER, "Connecting…", FontId::proportional(13.0), th.muted());
                }
                continue;
            };
            t.resize(rows, cols, cw as u32, ch as u32);

            // Mouse: focus, selection, scrolling.
            let resp = ui.interact(rect, ui.scope_id().with(("pane", id)), Sense::CLICK | Sense::DRAG);
            let cell_at = |pp: Pos2| -> (u16, u32) {
                let x = ((pp.x - inner.left()) / cw).floor().clamp(0.0, cols as f32 - 1.0) as u16;
                let y = ((pp.y - inner.top()) / ch).floor().clamp(0.0, rows as f32 - 1.0) as u32;
                (x, y)
            };
            // A program that asked for the mouse gets clicks, drags and motion; Shift keeps
            // them for selecting text, as in Ghostty.
            let grabbed = t.mouse_tracking() && !ui.input(|i| i.modifiers.shift);
            // Ctrl+click opens a link in the default browser, whether or not a program has the mouse.
            let link = if ui.input(|i| i.modifiers.ctrl) { resp.hover_pos().map(cell_at).and_then(|(x, y)| t.link_at(x, y)) } else { None };
            if link.is_some() {
                ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
                if resp.clicked() {
                    open_link(link.clone().unwrap());
                }
            }
            if grabbed {
                use ghostty_vt::mouse::{Action, Button};
                for e in ui.input(|i| i.events.clone()) {
                    match e {
                        egui::Event::PointerButton { pos, button, pressed, modifiers } => {
                            let b = match button {
                                egui::PointerButton::Primary => Button::Left,
                                egui::PointerButton::Secondary => Button::Right,
                                egui::PointerButton::Middle => Button::Middle,
                                _ => continue,
                            };
                            let (x, y) = cell_at(pos);
                            if pressed && resp.hovered() && link.is_none() {
                                self.mouse_down = Some((id, b));
                                t.mouse(Action::Press, Some(b), term::mods(modifiers), x, y as u16, true);
                            } else if !pressed && self.mouse_down.is_some_and(|(d, _)| d == id) {
                                self.mouse_down = None;
                                t.mouse(Action::Release, Some(b), term::mods(modifiers), x, y as u16, false);
                            }
                        }
                        egui::Event::PointerMoved(pos) => {
                            let held = self.mouse_down.filter(|(d, _)| *d == id).map(|(_, b)| b);
                            let cell = cell_at(pos);
                            if (held.is_some() || resp.hovered()) && self.mouse_cell != Some((id, cell)) {
                                self.mouse_cell = Some((id, cell));
                                let m = term::mods(ui.input(|i| i.modifiers));
                                t.mouse(Action::Motion, held, m, cell.0, cell.1 as u16, held.is_some());
                            }
                        }
                        _ => {}
                    }
                }
            }
            // Selecting, as in Ghostty: press to anchor (two clicks for words, three for lines),
            // drag to grow it, Shift+click to extend it, Ctrl+Alt+drag for a rectangle. Dragging past
            // the top or bottom scrolls. The selection goes to the primary selection (middle
            // click pastes it) and, with Copy on Selection, to the clipboard.
            let frac_at = |pp: Pos2| ((pp.x - inner.left()) / cw).rem_euclid(1.0);
            let now = ui.input(|i| i.time);
            if !grabbed && link.is_none() {
                for e in ui.input(|i| i.events.clone()) {
                    if let egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed: true, modifiers } = e {
                        if !resp.hovered() || !rect.contains(pos) {
                            continue;
                        }
                        let cell = cell_at(pos);
                        let clicks = match self.last_click {
                            Some((b, c, at, n)) if b == id && c == cell && now - at < CLICK_REPEAT_S => n % 3 + 1,
                            _ => 1,
                        };
                        self.last_click = Some((id, cell, now, clicks));
                        // Over a program that has the mouse, Shift is what lets the selection start.
                        let extend = modifiers.shift && !t.mouse_tracking();
                        t.select_begin(cell.0, cell.1, frac_at(pos), clicks, extend);
                        self.selecting = Some(id);
                    }
                }
            }
            if self.selecting == Some(id) {
                // Ctrl+Alt makes a rectangle, as in Ghostty on Linux (window managers often take Alt+drag).
                let (down, pos, rect_sel) = ui.input(|i| (i.pointer.primary_down(), i.pointer.latest_pos(), i.modifiers.ctrl && i.modifiers.alt));
                if let Some(pp) = pos {
                    let edge = if pp.y < inner.top() { 1 } else if pp.y > inner.bottom() { -1 } else { 0 };
                    if down && edge != 0 && now - self.edge_scrolled > EDGE_SCROLL_S {
                        self.edge_scrolled = now;
                        t.scroll_view(edge);
                    }
                    if edge != 0 && down {
                        ctx.request_repaint_after(std::time::Duration::from_secs_f64(EDGE_SCROLL_S));
                    }
                    let (x, y) = cell_at(pp);
                    let frac = if pp.x < inner.left() { 0.0 } else if pp.x > inner.right() { 1.0 } else { frac_at(pp) };
                    t.drag_to(x, y, frac, rect_sel);
                }
                if !down {
                    self.selecting = None;
                    if let Some(text) = t.select_end() {
                        copy_primary(text.clone());
                        if self.settings.copy_on_select {
                            copy_text(text);
                        }
                    }
                }
            }
            if resp.middle_clicked() && !grabbed {
                if let Some(text) = paste_primary() {
                    t.paste(&text);
                }
            }
            if resp.hovered() {
                let dy = ui.input(|i| i.smooth_scroll_delta.y);
                if dy != 0.0 {
                    self.scroll_acc += dy / ch;
                    let lines = self.scroll_acc.trunc() as isize;
                    if lines != 0 {
                        self.scroll_acc -= lines as f32;
                        let (cx, cy) = resp.hover_pos().map(cell_at).unwrap_or((0, 0));
                        t.wheel(lines, cx, cy as u16);
                    }
                }
            }
            let clicked_here = resp.clicked() || resp.drag_started();
            // Right-click menu: the everyday pane and tab actions, with their shortcuts
            // (Shift+right-click while a program has the mouse).
            // An open menu stays open after Shift is let go.
            if !grabbed || egui::Popup::is_any_open(ctx) { resp.context_menu(|ui| {
                for (a, t) in [
                    ("pane.split.right", "Split Right"),
                    ("pane.split.down", "Split Down"),
                    ("client.tab.new", "New Tab"),
                    ("", ""),
                    ("pane.copy", "Copy"),
                    ("pane.paste", "Paste"),
                    ("", ""),
                    ("pane.zoom", "Zoom Pane"),
                    ("pane.close", "Close Pane"),
                ] {
                    if a.is_empty() {
                        ui.separator();
                        continue;
                    }
                    let k = shortcut_of(&self.settings.shortcuts, a).map(|k| chord_label(&k)).unwrap_or_default();
                    if ui.add(egui::Button::new(t).shortcut_text(k)).clicked() {
                        menu = Some((id, a));
                        ui.close();
                    }
                }
            }); }

            // Paint the grid: backgrounds, images below the text, text, images above it.
            let fv = t.frame(|k| self.textures.contains_key(&(id, k.0, k.1)));
            let bgc = c32(fv.bg);
            p.rect_filled(body.shrink(1.0), 6.0, bgc);
            let shown: std::collections::HashSet<(u32, u64)> = fv.images.iter().map(|i| i.key).collect();
            self.textures.retain(|(b, i, g), _| *b != id || shown.contains(&(*i, *g)));
            for im in &fv.images {
                if let Some((w, h, px)) = &im.pixels {
                    let tex = ctx.load_texture(format!("kitty-{id}-{}-{}", im.key.0, im.key.1), egui::ColorImage::from_rgba_unmultiplied([*w, *h], px), egui::TextureOptions::LINEAR);
                    self.textures.insert((id, im.key.0, im.key.1), tex);
                }
            }
            // Image pixels are in the cell size given to libghostty (whole pixels); scale to ours.
            let (sx, sy) = (cw / (cw as u32).max(1) as f32, ch / (ch as u32).max(1) as f32);
            let draw_images = |above: bool| {
                for im in fv.images.iter().filter(|i| i.above_text == above) {
                    let Some(tex) = self.textures.get(&(id, im.key.0, im.key.1)) else { continue };
                    let x = inner.left() + im.col as f32 * cw + im.offset.0 as f32 * sx;
                    let y = inner.top() + im.row as f32 * ch + im.offset.1 as f32 * sy;
                    let r = Rect::from_min_size(pos2(x, y), vec2(im.draw.0 as f32 * sx, im.draw.1 as f32 * sy));
                    let (iw, ih) = (im.size.0.max(1) as f32, im.size.1.max(1) as f32);
                    let (s0, s1, s2, s3) = im.source;
                    let (s2, s3) = (if s2 == 0 { iw } else { s2 as f32 }, if s3 == 0 { ih } else { s3 as f32 });
                    let uv = Rect::from_min_max(pos2(s0 as f32 / iw, s1 as f32 / ih), pos2((s0 as f32 + s2) / iw, (s1 as f32 + s3) / ih));
                    p.image(tex.id(), r.intersect(inner.expand(PAD)), uv, Color32::WHITE);
                }
            };
            for (y, row) in fv.rows.iter().enumerate() {
                let top = inner.top() + y as f32 * ch;
                if top + ch > inner.bottom() + 0.5 {
                    break;
                }
                let mut x = 0;
                while x < row.len() {
                    if let Some(bg) = row[x].bg {
                        let start = x;
                        while x < row.len() && row[x].bg.map(|b| (b.r, b.g, b.b)) == Some((bg.r, bg.g, bg.b)) {
                            x += 1;
                        }
                        p.rect_filled(Rect::from_min_size(pos2(inner.left() + start as f32 * cw, top), vec2((x - start) as f32 * cw, ch)), 0.0, c32(bg));
                    } else {
                        x += 1;
                    }
                }
            }
            draw_images(false);
            for (y, row) in fv.rows.iter().enumerate() {
                let top = inner.top() + y as f32 * ch;
                if top + ch > inner.bottom() + 0.5 {
                    break;
                }
                // text, in runs of one colour; non-ASCII cells are placed one by one
                let mut x = 0;
                while x < row.len() {
                    let c = &row[x];
                    if c.text.is_empty() || c.text == " " {
                        x += 1;
                        continue;
                    }
                    let start = x;
                    let mut run = String::new();
                    if c.text.is_ascii() {
                        while x < row.len() && row[x].text.is_ascii() && row[x].fg == c.fg && row[x].bold == c.bold && row[x].underline == c.underline {
                            run.push_str(if row[x].text.is_empty() { " " } else { &row[x].text });
                            x += 1;
                        }
                    } else {
                        run = c.text.clone();
                        x += 1;
                    }
                    let pos = pos2(inner.left() + start as f32 * cw, top);
                    let col = c32(c.fg);
                    let run_trim = run.trim_end().to_string();
                    p.text(pos, Align2::LEFT_TOP, &run_trim, font.clone(), col);
                    if c.bold {
                        p.text(pos + vec2(0.6, 0.0), Align2::LEFT_TOP, &run_trim, font.clone(), col);
                    }
                    if c.underline || c.strike {
                        let yy = if c.strike { top + ch * 0.55 } else { top + ch - 1.5 };
                        let cells = if c.text.is_ascii() { run_trim.len() } else { 1 + c.wide as usize };
                        p.line_segment([pos2(pos.x, yy), pos2(pos.x + cells as f32 * cw, yy)], Stroke::new(1.0, col));
                    }
                }
            }
            draw_images(true);
            if let Some((cx, cy, block)) = fv.cursor {
                let wide = fv.rows.get(cy as usize).and_then(|r| r.get(cx as usize)).is_some_and(|c| c.wide);
                let cr = Rect::from_min_size(pos2(inner.left() + cx as f32 * cw, inner.top() + cy as f32 * ch), vec2(if wide { 2.0 * cw } else { cw }, ch));
                let ccol = fv.cursor_color.map(c32).unwrap_or(th.cursor);
                if focused && ctx.input(|i| i.focused) || self.shot.is_some() && focused {
                    if block {
                        p.rect_filled(cr, 1.0, ccol);
                        if let Some(cell) = fv.rows.get(cy as usize).and_then(|r| r.get(cx as usize)) {
                            p.text(cr.min, Align2::LEFT_TOP, &cell.text, font.clone(), bgc);
                        }
                    } else {
                        p.rect_filled(Rect::from_min_size(cr.min, vec2(2.0, ch)), 0.0, ccol);
                    }
                } else {
                    p.rect_stroke(cr, 1.0, Stroke::new(1.0, ccol), StrokeKind::Inside);
                }
            }
            if t.exited {
                let msg = if t.remote { "Disconnected. Programs keep running there (with dtach). Press Enter to reconnect." } else { "Process exited" };
                p.text(inner.center_bottom() - vec2(0.0, 10.0), Align2::CENTER_BOTTOM, msg, FontId::proportional(12.0), th.muted());
            }
            if multi {
                if focused {
                    p.rect_stroke(rect, 8.0, Stroke::new(1.5, mix(th.bg, th.accent(), 0.8)), StrokeKind::Inside);
                } else {
                    let a = ((1.0 - self.settings.inactive_opacity) * 255.0) as u8;
                    p.rect_filled(rect, 8.0, Color32::from_rgba_unmultiplied(th.bg.r(), th.bg.g(), th.bg.b(), a));
                }
            }
            if clicked_here && !focused {
                if let Some(w) = self.window_mut() {
                    w.focused = id;
                }
                self.acknowledge_focused();
                self.remember();
            }
        }
        if let Some((id, a)) = menu {
            if let Some(w) = self.window_mut() {
                w.focused = id;
            }
            self.run(ctx, a);
        }
    }

    fn spawn_pending(&mut self, ctx: &egui::Context, id: BlockId, rows: u16, cols: u16) -> std::io::Result<()> {
        let Some(pend) = self.pending.remove(&id) else { return Ok(()) };
        let th = self.theme().clone();
        let mut t = Term::spawn(Spawn {
            id,
            cwd: &pend.cwd,
            rows,
            cols,
            command: Some(self.settings.startup_command.as_str()),
            ssh: match self.host_of(id) {
                Some(h) => Some(ssh::argv(&h.address, Some(&pend.cwd), id).ok_or_else(|| std::io::Error::other(format!("“{}” isn't an SSH address", h.address)))?),
                None => None,
            },
            hold: self.persist,
            snapshot: pend.snapshot.as_deref(),
            resume: pend.resume.as_ref(),
            theme: &th,
            ctx: ctx.clone(),
        })?;
        t.label = pend.label;
        if t.reattached() {
            t.nudge_redraw();
        }
        if let Some(typed) = pend.typed {
            t.type_at_prompt(typed.as_bytes());
        }
        self.terms.insert(id, t);
        Ok(())
    }

    fn overlay(&mut self, ctx: &egui::Context) {
        let th = self.theme().clone();
        let esc = ctx.input(|i| i.key_pressed(Key::Escape));
        let up = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::ArrowUp));
        let down = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::ArrowDown));
        let enter = ctx.input(|i| i.key_pressed(Key::Enter));
        let overlay = std::mem::replace(&mut self.overlay, Overlay::None);
        let screen = ctx.content_rect();
        let width = 560.0_f32.min(screen.width() - 40.0);
        let frame = egui::Frame::new().fill(th.raised()).stroke(Stroke::new(1.0, th.line())).corner_radius(12.0).inner_margin(10.0).shadow(egui::epaint::Shadow { offset: [0, 8], blur: 24, spread: 0, color: Color32::from_black_alpha(90) });
        let area = egui::Area::new(egui::Id::unique("overlay")).order(egui::Order::Foreground).fixed_pos(pos2(screen.center().x - width / 2.0, screen.top() + 70.0));
        let mut next = None;
        let mut run_action = None;
        let mut input_done = None;
        match overlay {
            Overlay::None => return,
            Overlay::Palette { mut query, mut sel } => {
                // This app's actions, then the current server's (plugins: rex.action, block actions).
                let mut all: Vec<(String, String, String)> = ACTIONS.iter().map(|(n, t, g)| (n.to_string(), t.to_string(), g.to_string())).collect();
                if let Some(sv) = self.session().and_then(|s| s.rex.as_ref()).and_then(|r| self.servers.iter().find(|x| x.name == r.server)) {
                    all.extend(sv.actions.iter().map(|(n, t, c)| (format!("rex:{n}"), t.clone(), c.clone())));
                }
                let items: Vec<(String, String, String)> = all.into_iter().filter(|(n, t, g)| query.is_empty() || fuzzy(&format!("{g} {t} {n}"), &query)).collect();
                sel = sel.min(items.len().saturating_sub(1));
                if up { sel = sel.saturating_sub(1) }
                if down { sel = (sel + 1).min(items.len().saturating_sub(1)) }
                let mut clicked = None;
                area.show(ctx, |ui| {
                    frame.show(ui, |ui| {
                        ui.set_width(width - 20.0);
                        let r = ui.add(egui::TextEdit::singleline(&mut query).hint_text("Type an action…").desired_width(f32::INFINITY).font(FontId::proportional(15.0)).frame(egui::Frame::NONE));
                        r.request_focus();
                        ui.separator();
                        egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                            for (i, (n, t, g)) in items.iter().enumerate() {
                                let (n, t, g) = (n.as_str(), t.as_str(), g.as_str());
                                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::click());
                                if i == sel {
                                    ui.painter().rect_filled(rect, 6.0, mix(th.raised(), th.accent(), 0.22));
                                    resp.scroll_to_me(None);
                                }
                                ui.painter().text(rect.left_center() + vec2(8.0, 0.0), Align2::LEFT_CENTER, t, FontId::proportional(13.5), th.fg);
                                let right = shortcut_of(&self.settings.shortcuts, n).map(|k| chord_label(&k)).unwrap_or_else(|| g.to_string());
                                ui.painter().text(rect.right_center() - vec2(8.0, 0.0), Align2::RIGHT_CENTER, right, FontId::proportional(12.0), th.muted());
                                if resp.clicked() {
                                    clicked = Some(i);
                                }
                            }
                        });
                    });
                });
                if let Some(i) = clicked.or(enter.then_some(sel)) {
                    if let Some(it) = items.get(i) {
                        run_action = Some(it.0.to_string());
                    }
                } else if !esc {
                    next = Some(Overlay::Palette { query, sel });
                }
            }
            Overlay::Sessions { mut query, mut sel } => {
                let items: Vec<(usize, String, Option<Record>, usize)> = self
                    .sessions
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| query.is_empty() || fuzzy(&s.name, &query))
                    .map(|(i, s)| (i, s.name.clone(), s.windows.iter().filter_map(|w| self.window_status(w)).filter(|r| r.state != State::Idle).max_by_key(|r| r.state.priority()), s.windows.len()))
                    .collect();
                sel = sel.min(items.len().saturating_sub(1));
                if up { sel = sel.saturating_sub(1) }
                if down { sel = (sel + 1).min(items.len().saturating_sub(1)) }
                let mut clicked = None;
                let time = ctx.input(|i| i.time);
                area.show(ctx, |ui| {
                    frame.show(ui, |ui| {
                        ui.set_width(width - 20.0);
                        ui.add(egui::TextEdit::singleline(&mut query).hint_text("Change session…").desired_width(f32::INFINITY).font(FontId::proportional(15.0)).frame(egui::Frame::NONE)).request_focus();
                        ui.separator();
                        for (k, (i, name, st, n)) in items.iter().enumerate() {
                            let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 30.0), Sense::click());
                            if k == sel {
                                ui.painter().rect_filled(rect, 6.0, mix(th.raised(), th.accent(), 0.22));
                            }
                            if let Some(r) = st {
                                self.status_icon(ui.painter(), rect.left_center() + vec2(14.0, 0.0), 5.0, r, time);
                            }
                            ui.painter().text(rect.left_center() + vec2(28.0, 0.0), Align2::LEFT_CENTER, name, FontId::proportional(13.5), th.fg);
                            let right = if *i == self.current { "current".to_string() } else { format!("{n} tab{}", if *n == 1 { "" } else { "s" }) };
                            ui.painter().text(rect.right_center() - vec2(8.0, 0.0), Align2::RIGHT_CENTER, right, FontId::proportional(12.0), th.muted());
                            if resp.clicked() {
                                clicked = Some(k);
                            }
                        }
                        if items.is_empty() && !query.trim().is_empty() {
                            ui.label(egui::RichText::new(format!("Enter creates “{}”", query.trim())).color(th.muted()));
                        }
                    });
                });
                if let Some(k) = clicked.or(enter.then_some(sel)) {
                    match items.get(k) {
                        Some((i, ..)) => {
                            self.current = *i;
                            self.acknowledge_focused();
                            self.remember();
                        }
                        None if !query.trim().is_empty() => self.new_session(Some(query.trim().to_string())),
                        None => {}
                    }
                } else if !esc {
                    next = Some(Overlay::Sessions { query, sel });
                }
            }
            Overlay::Themes { mut query, mut sel, before } => {
                let dark = self.settings.appearance == Appearance::Dark;
                let items: Vec<(String, String)> = self.themes.iter().filter(|t| t.dark == dark && (query.is_empty() || fuzzy(&t.name, &query))).map(|t| (t.id.clone(), t.name.clone())).collect();
                if let Some(cur) = items.iter().position(|(id, _)| *id == self.theme().id) {
                    if !up && !down && sel >= items.len() {
                        sel = cur;
                    }
                }
                sel = sel.min(items.len().saturating_sub(1));
                if up { sel = sel.saturating_sub(1) }
                if down { sel = (sel + 1).min(items.len().saturating_sub(1)) }
                if let Some((id, _)) = items.get(sel) {
                    // live preview
                    let slot = if dark { &mut self.settings.theme_dark } else { &mut self.settings.theme_light };
                    if slot != id {
                        *slot = id.clone();
                        self.apply_theme();
                    }
                }
                let mut clicked = None;
                area.show(ctx, |ui| {
                    frame.show(ui, |ui| {
                        ui.set_width(width - 20.0);
                        ui.add(egui::TextEdit::singleline(&mut query).hint_text("Change theme…").desired_width(f32::INFINITY).font(FontId::proportional(15.0)).frame(egui::Frame::NONE)).request_focus();
                        ui.separator();
                        egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                            for (k, (id, name)) in items.iter().enumerate() {
                                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::click());
                                if k == sel {
                                    ui.painter().rect_filled(rect, 6.0, mix(th.raised(), th.accent(), 0.22));
                                    resp.scroll_to_me(None);
                                }
                                if let Some(t) = self.themes.iter().find(|t| &t.id == id) {
                                    for (j, c) in [t.bg, t.ansi[1], t.ansi[2], t.ansi[4], t.cursor].iter().enumerate() {
                                        ui.painter().circle_filled(rect.left_center() + vec2(12.0 + j as f32 * 9.0, 0.0), 4.5, *c);
                                    }
                                }
                                ui.painter().text(rect.left_center() + vec2(62.0, 0.0), Align2::LEFT_CENTER, name, FontId::proportional(13.5), th.fg);
                                if resp.clicked() {
                                    clicked = Some(k);
                                }
                            }
                        });
                    });
                });
                if let Some(k) = clicked {
                    sel = k;
                    if let Some((id, _)) = items.get(sel) {
                        let slot = if dark { &mut self.settings.theme_dark } else { &mut self.settings.theme_light };
                        *slot = id.clone();
                        self.apply_theme();
                    }
                } else if esc {
                    let slot = if dark { &mut self.settings.theme_dark } else { &mut self.settings.theme_light };
                    *slot = before;
                    self.apply_theme();
                } else if !enter {
                    next = Some(Overlay::Themes { query, sel, before });
                }
            }
            Overlay::Hosts { mut query, mut sel, remove } => {
                let items: Vec<Option<Host>> = self
                    .host_choices(remove)
                    .into_iter()
                    .filter(|h| query.is_empty() || fuzzy(&h.as_ref().map(|h| format!("{} {}", h.name, h.address)).unwrap_or_else(|| "This computer".into()), &query))
                    .collect();
                sel = sel.min(items.len().saturating_sub(1));
                if up { sel = sel.saturating_sub(1) }
                if down { sel = (sel + 1).min(items.len().saturating_sub(1)) }
                let mut clicked = None;
                area.show(ctx, |ui| {
                    frame.show(ui, |ui| {
                        ui.set_width(width - 20.0);
                        let hint = if remove { "Remove host…" } else { "New session on host… (or type ssh://user@host)" };
                        ui.add(egui::TextEdit::singleline(&mut query).hint_text(hint).desired_width(f32::INFINITY).font(FontId::proportional(15.0)).frame(egui::Frame::NONE)).request_focus();
                        ui.separator();
                        for (k, h) in items.iter().enumerate() {
                            let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 30.0), Sense::click());
                            if k == sel {
                                ui.painter().rect_filled(rect, 6.0, mix(th.raised(), th.accent(), 0.22));
                            }
                            let (name, addr) = h.as_ref().map(|h| (h.name.clone(), h.address.clone())).unwrap_or(("This computer".into(), "local".into()));
                            ui.painter().text(rect.left_center() + vec2(10.0, 0.0), Align2::LEFT_CENTER, name, FontId::proportional(13.5), th.fg);
                            ui.painter().text(rect.right_center() - vec2(8.0, 0.0), Align2::RIGHT_CENTER, addr, FontId::proportional(12.0), th.muted());
                            if resp.clicked() {
                                clicked = Some(k);
                            }
                        }
                        if !remove && ssh::parse(&query).is_some() && query.contains(['@', ':', '.']) {
                            ui.label(egui::RichText::new(format!("Enter connects to {}", query.trim())).color(th.muted()));
                        }
                    });
                });
                let typed = (!remove && enter && ssh::parse(&query).is_some() && query.contains(['@', ':', '.']) && items.is_empty()).then(|| query.trim().to_string());
                if let Some(addr) = typed {
                    let h = Host { name: ssh::display_name(&addr), address: addr };
                    self.settings.hosts.push(h.clone());
                    self.open_host(h);
                } else if let Some(k) = clicked.or(enter.then_some(sel)) {
                    match (items.get(k).cloned(), remove) {
                        (Some(Some(h)), true) => self.settings.hosts.retain(|x| *x != h),
                        (Some(Some(h)), false) => self.open_host(h),
                        (Some(None), false) => {
                            self.new_session(None);
                            self.remember();
                        }
                        _ => {}
                    }
                } else if !esc {
                    next = Some(Overlay::Hosts { query, sel, remove });
                }
            }
            Overlay::Prompt { server, call_id, action, prompt, mut text, mut sel, mut chosen } => {
                let pick = prompt["kind"] == "pick";
                let multiple = prompt["multiple"] == true;
                let allow_other = prompt["allow_other"] == true;
                let items: Vec<serde_json::Value> = prompt["items"]
                    .as_array()
                    .map(|it| it.iter().filter(|x| text.is_empty() || !pick || multiple || fuzzy(&format!("{} {}", x["title"].as_str().unwrap_or_default(), x["subtitle"].as_str().unwrap_or_default()), &text)).cloned().collect())
                    .unwrap_or_default();
                sel = sel.min(items.len().saturating_sub(1));
                if up { sel = sel.saturating_sub(1) }
                if down { sel = (sel + 1).min(items.len().saturating_sub(1)) }
                let mut clicked = None;
                let space = multiple && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::Space));
                area.show(ctx, |ui| {
                    frame.show(ui, |ui| {
                        ui.set_width(width - 20.0);
                        let head = if action.is_empty() { prompt["title"].as_str().unwrap_or_default().to_string() } else { format!("{} · {}", prompt["title"].as_str().unwrap_or_default(), action) };
                        ui.label(egui::RichText::new(head).size(12.0).color(th.muted()));
                        let hint = prompt["placeholder"].as_str().unwrap_or(if pick { "Filter" } else { "" });
                        ui.add(egui::TextEdit::singleline(&mut text).hint_text(hint).desired_width(f32::INFINITY).font(FontId::proportional(15.0))).request_focus();
                        if pick {
                            ui.separator();
                            egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                                for (k, it) in items.iter().enumerate() {
                                    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), if it["subtitle"].is_string() { 40.0 } else { 28.0 }), Sense::click());
                                    if k == sel {
                                        ui.painter().rect_filled(rect, 6.0, mix(th.raised(), th.accent(), 0.22));
                                    }
                                    let id = it["id"].as_str().unwrap_or_default();
                                    let mut x = rect.left() + 10.0;
                                    if multiple {
                                        let c = pos2(x + 6.0, rect.center().y);
                                        ui.painter().rect_stroke(Rect::from_center_size(c, vec2(12.0, 12.0)), 3.0, Stroke::new(1.2, th.muted()), StrokeKind::Inside);
                                        if chosen.contains(id) {
                                            ui.painter().rect_filled(Rect::from_center_size(c, vec2(7.0, 7.0)), 2.0, th.accent());
                                        }
                                        x += 20.0;
                                    }
                                    let top = if it["subtitle"].is_string() { rect.top() + 13.0 } else { rect.center().y };
                                    ui.painter().text(pos2(x, top), Align2::LEFT_CENTER, it["title"].as_str().unwrap_or(id), FontId::proportional(13.5), th.fg);
                                    if let Some(sub) = it["subtitle"].as_str() {
                                        ui.painter().text(pos2(x, rect.top() + 29.0), Align2::LEFT_CENTER, sub, FontId::proportional(11.5), th.muted());
                                    }
                                    if let Some(d) = it["detail"].as_str() {
                                        ui.painter().text(rect.right_center() - vec2(8.0, 0.0), Align2::RIGHT_CENTER, d, FontId::proportional(12.0), th.muted());
                                    }
                                    if resp.clicked() {
                                        clicked = Some(k);
                                    }
                                }
                            });
                        }
                        let confirm = prompt["confirm"].as_str().map(str::to_string).unwrap_or_else(|| if pick && !multiple { "Choose".into() } else { "OK".into() });
                        ui.label(egui::RichText::new(format!("Enter: {confirm}   Esc: cancel{}", if multiple { "   Space: select" } else { "" })).size(11.0).color(th.muted()));
                    });
                });
                let toggle = |chosen: &mut std::collections::HashSet<String>, it: Option<&serde_json::Value>| {
                    if let Some(id) = it.and_then(|x| x["id"].as_str()) {
                        if !chosen.remove(id) {
                            chosen.insert(id.to_string());
                        }
                    }
                };
                let answer = if esc {
                    Some(serde_json::json!({"cancelled": true}))
                } else if !pick {
                    enter.then(|| serde_json::json!({"text": text}))
                } else if multiple {
                    if space {
                        toggle(&mut chosen, items.get(sel));
                    }
                    if let Some(k) = clicked {
                        sel = k;
                        toggle(&mut chosen, items.get(k));
                    }
                    // Keep the prompt's item order in the answer.
                    let all = prompt["items"].as_array().cloned().unwrap_or_default();
                    enter.then(|| serde_json::json!({"ids": all.iter().filter_map(|x| x["id"].as_str()).filter(|id| chosen.contains(*id)).collect::<Vec<_>>()}))
                } else {
                    match clicked.or(enter.then_some(sel)).and_then(|k| items.get(k)) {
                        Some(it) => Some(serde_json::json!({"ids": [it["id"]]})),
                        None if enter && allow_other && !text.trim().is_empty() => Some(serde_json::json!({"text": text})),
                        None => None,
                    }
                };
                match answer {
                    Some(result) => self.rex_request(&server, "client.reply", serde_json::json!({"call_id": call_id, "result": result}), Req::Other),
                    None => next = Some(Overlay::Prompt { server, call_id, action, prompt, text, sel, chosen }),
                }
            }
            Overlay::Input { title, mut text, what } => {
                area.show(ctx, |ui| {
                    frame.show(ui, |ui| {
                        ui.set_width(width - 20.0);
                        ui.label(egui::RichText::new(&title).size(12.0).color(th.muted()));
                        ui.add(egui::TextEdit::singleline(&mut text).desired_width(f32::INFINITY).font(FontId::proportional(15.0))).request_focus();
                    });
                });
                if enter {
                    input_done = Some((what, text));
                } else if !esc {
                    next = Some(Overlay::Input { title, text, what });
                }
            }
        }
        if let Some(n) = next {
            self.overlay = n;
        }
        if let Some((what, text)) = input_done {
            self.finish_input(what, text);
        }
        if let Some(a) = run_action {
            self.run(ctx, &a);
        }
    }

    /// Gives an action new keys ("" for none); other actions that had them lose them.
    fn set_shortcut(&mut self, action: &'static str, keys: String) {
        if !keys.is_empty() {
            let chord = parse_chord(&keys);
            let others: Vec<&'static str> = self.keymap.iter().filter(|(c, a)| *c == chord && *a != action).map(|(_, a)| *a).collect();
            for o in others {
                self.settings.shortcuts.insert(o.into(), String::new());
                let ctx = self.ctx.clone();
                self.notice(&ctx, format!("{} no longer has {}", action_title(o), chord_label(&keys)));
            }
        }
        let default = KEYMAP.iter().find(|(_, a)| *a == action).map(|(k, _)| *k);
        if default == Some(keys.as_str()) {
            self.settings.shortcuts.remove(action);
        } else {
            self.settings.shortcuts.insert(action.into(), keys);
        }
        self.keymap = build_keymap(&self.settings.shortcuts);
        self.save();
    }

    /// Every action with its shortcut, grouped as in the palette.
    fn shortcuts_window(&mut self, ctx: &egui::Context) {
        let mut open = self.shortcuts_open;
        let mut run = None;
        egui::Window::new("Keyboard Shortcuts").open(&mut open).default_size([460.0, 520.0]).collapsible(false).show(ctx, |ui| {
            ui.add(egui::TextEdit::singleline(&mut self.shortcut_filter).hint_text("Filter").desired_width(f32::INFINITY));
            ui.add_space(4.0);
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.label(egui::RichText::new("Click a shortcut, then press the new keys. Backspace removes it, Esc cancels.").weak());
                let mut group = "";
                let mut record = None;
                let mut reset = None;
                for name in bindable() {
                    let (title, g) = (action_title(name), action_group(name));
                    let k = shortcut_of(&self.settings.shortcuts, name);
                    let label = k.as_deref().map(chord_label).unwrap_or_default();
                    if !self.shortcut_filter.is_empty() && !fuzzy(&format!("{g} {title} {label}"), &self.shortcut_filter) {
                        continue;
                    }
                    if group != g {
                        group = g;
                        ui.add_space(6.0);
                        ui.label(egui::RichText::new(g).strong());
                    }
                    ui.horizontal(|ui| {
                        if ui.add(egui::Label::new(&title).sense(Sense::click())).on_hover_text("Run").clicked() {
                            run = Some(name.to_string());
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if self.settings.shortcuts.contains_key(name) && ui.small_button("↺").on_hover_text("Back to the default").clicked() {
                                reset = Some(name);
                            }
                            let text = if self.recording == Some(name) { "Press keys…".to_string() } else if label.is_empty() { "Add".to_string() } else { label.clone() };
                            let b = egui::Button::new(egui::RichText::new(text).monospace()).selected(self.recording == Some(name));
                            if ui.add(b).on_hover_text("Change").clicked() {
                                record = Some(name);
                            }
                        });
                    });
                }
                if let Some(n) = record {
                    self.recording = Some(n);
                }
                if let Some(n) = reset {
                    self.settings.shortcuts.remove(n);
                    self.keymap = build_keymap(&self.settings.shortcuts);
                    self.save();
                }
                ui.add_space(6.0);
                ui.label(egui::RichText::new("Every action is also in the command palette (Ctrl+Shift+P). Key bindings in a Rex server's init.lua work too, and come first.").weak());
            });
        });
        self.shortcuts_open = open;
        if !open {
            self.recording = None;
        }
        if let Some(a) = run {
            self.run(ctx, &a);
        }
    }

    fn settings_window(&mut self, ctx: &egui::Context) {
        let mut open = self.settings_open;
        let mut changed_theme = false;
        let mut check_now = false;
        egui::Window::new("Settings").open(&mut open).resizable(false).collapsible(false).show(ctx, |ui| {
            egui::Grid::new("settings").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
                ui.label("Color Scheme");
                ui.horizontal(|ui| {
                    changed_theme |= ui.radio_value(&mut self.settings.appearance, Appearance::Dark, "Dark").changed();
                    changed_theme |= ui.radio_value(&mut self.settings.appearance, Appearance::Light, "Light").changed();
                });
                ui.end_row();
                for dark in [true, false] {
                    ui.label(if dark { "Dark Theme" } else { "Light Theme" });
                    let names: Vec<(String, String)> = self.themes.iter().filter(|t| t.dark == dark).map(|t| (t.id.clone(), t.name.clone())).collect();
                    let slot = if dark { &mut self.settings.theme_dark } else { &mut self.settings.theme_light };
                    let cur = names.iter().find(|(id, _)| id == slot).map(|(_, n)| n.clone()).unwrap_or_default();
                    egui::ComboBox::from_id_salt(dark).selected_text(cur).show_ui(ui, |ui| {
                        for (id, n) in names {
                            changed_theme |= ui.selectable_value(slot, id, n).changed();
                        }
                    });
                    ui.end_row();
                }
                ui.label("Terminal Font");
                let fams = self.families.get_or_insert_with(Self::font_families).clone();
                let shown = if self.settings.font_family.is_empty() { "System default".to_string() } else { self.settings.font_family.clone() };
                let before = self.settings.font_family.clone();
                egui::ComboBox::from_id_salt("font").selected_text(shown).width(220.0).show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.settings.font_family, String::new(), "System default");
                    for f in fams {
                        ui.selectable_value(&mut self.settings.font_family, f.clone(), f);
                    }
                });
                if self.settings.font_family != before {
                    install_fonts(ui.ctx(), &self.settings.font_family);
                }
                ui.end_row();
                ui.label("Terminal Font Size");
                // Typeable field plus a stepper of ±0.5, as in the original (0x100606bd2 / 0x100606cbd).
                ui.horizontal(|ui| {
                    let fs = &mut self.settings.font_size;
                    if ui.button("−").on_hover_text("Smaller (Ctrl+-)").clicked() {
                        *fs = clamp_font(*fs - FONT_STEP_SETTINGS);
                    }
                    ui.add(egui::DragValue::new(fs).range(FONT_MIN..=FONT_MAX).speed(0.1).fixed_decimals(1).suffix(" pt"))
                        .on_hover_text("Click to type a size, or drag; arrow keys change it");
                    if ui.button("+").on_hover_text("Larger (Ctrl+=)").clicked() {
                        *fs = clamp_font(*fs + FONT_STEP_SETTINGS);
                    }
                    if ui.button("Reset").on_hover_text("Ctrl+0").clicked() {
                        *fs = DEFAULT_FONT;
                    }
                });
                ui.end_row();
                ui.label("Startup Command");
                ui.add(egui::TextEdit::singleline(&mut self.settings.startup_command).hint_text("your login shell"));
                ui.end_row();
                ui.label("Copy on Selection");
                ui.checkbox(&mut self.settings.copy_on_select, "");
                ui.end_row();
                ui.label("Tabs in Toolbar");
                ui.checkbox(&mut self.settings.tabs_on_top, "");
                ui.end_row();
                ui.label("Include Idle Processes in Activity");
                ui.checkbox(&mut self.settings.idle_in_activity, "");
                ui.end_row();
                ui.label("Inactive Pane Content Opacity");
                ui.add(egui::Slider::new(&mut self.settings.inactive_opacity, OPACITY_MIN..=OPACITY_MAX)); // clamp 0x101ded548..0x101ded4a8 in 0x100a4ee18
                ui.end_row();
                ui.label("Updates");
                ui.vertical(|ui| {
                    ui.checkbox(&mut self.settings.check_updates, "Check GitHub for new releases daily");
                    ui.horizontal(|ui| {
                        if ui.add_enabled(!matches!(self.update, Update::Checking | Update::Installing(_)), egui::Button::new("Check Now")).clicked() {
                            check_now = true;
                        }
                        let state = match &self.update {
                            Update::None => String::new(),
                            Update::Checking => "Checking…".into(),
                            Update::UpToDate => "Up to date".into(),
                            Update::Available(r) => format!("{} is available", r.version),
                            Update::Installing(v) => format!("Installing {v}…"),
                            Update::Ready(v) => format!("{v} installed: restart to use it"),
                            Update::Failed(e) => e.clone(),
                        };
                        ui.label(egui::RichText::new(state).weak());
                    });
                });
                ui.end_row();
            });
            ui.add_space(6.0);
            ui.label(egui::RichText::new(VERSION).size(11.0).weak());
        });
        self.settings_open = open;
        if check_now {
            self.check_update();
        }
        if changed_theme {
            self.apply_theme();
        }
    }

    fn find_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut close = false;
        let mut step = None;
        let mut changed = false;
        if let Some(f) = self.find.as_mut() {
            ui.horizontal_centered(|ui| {
                ui.label("Find");
                let r = ui.add(egui::TextEdit::singleline(&mut f.query).desired_width(260.0));
                if f.focus {
                    r.request_focus();
                    f.focus = false;
                }
                changed = r.changed();
                if r.has_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    step = Some(!ui.input(|i| i.modifiers.shift));
                    r.request_focus();
                }
                if r.has_focus() && ui.input(|i| i.key_pressed(Key::Escape)) {
                    close = true;
                }
                let (idx, total) = f.result;
                ui.label(match (idx, total) {
                    (_, 0) if !f.query.is_empty() => "No matches".to_string(),
                    (Some(i), t) => format!("{} of {t}", i + 1),
                    (None, t) if t > 0 => format!("{t} matches"),
                    _ => String::new(),
                });
                if ui.button("▲").clicked() {
                    step = Some(true);
                }
                if ui.button("▼").clicked() {
                    step = Some(false);
                }
                if ui.button("Done").clicked() {
                    close = true;
                }
            });
        }
        if changed || step.is_some() {
            let q = self.find.as_ref().map(|f| f.query.clone()).unwrap_or_default();
            let r = self.focused_term().map(|t| t.find(&q, step)).unwrap_or((None, 0));
            if let Some(f) = self.find.as_mut() {
                f.result = r;
            }
        }
        if close {
            self.find = None;
            if let Some(t) = self.focused_term() {
                t.find("", None);
            }
        }
        let _ = ctx;
    }
}

impl eframe::App for RexApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let now = ctx.input(|i| i.time);

        self.run_retries(now);
        self.pump_rex();
        self.pump_update(now);

        // Output from every shell, then panes whose shell ended close (as in most terminals).
        let mut exited = Vec::new();
        let current_win: Option<u64> = self.window().map(|w| w.id);
        let mut became_unread = Vec::new();
        // Panes on screen while the window has focus are watched; output anywhere else is activity.
        let mut on_screen = Vec::new();
        if ctx.input(|i| i.focused) {
            if let Some(w) = self.window() {
                if w.zoomed {
                    on_screen.push(w.focused);
                } else {
                    w.root.leaves(&mut on_screen);
                    for f in w.floats.iter().filter(|f| !f.minimized) {
                        f.root.leaves(&mut on_screen);
                    }
                }
            }
        }
        for (id, t) in self.terms.iter_mut() {
            t.watched = on_screen.contains(id);
            if t.pump(now) && t.exited {
                exited.push(*id);
            }
            if let Some(text) = t.clipboard.take() {
                copy_text(text);
            }
            if t.status_changed_at == now {
                became_unread.push(*id);
            }
        }
        for id in became_unread {
            for s in &mut self.sessions {
                for w in &mut s.windows {
                    if Some(w.id) != current_win && w.contains(id) {
                        w.unread = true;
                    }
                }
            }
        }
        if self.shot.is_none() {
            for id in exited {
                if self.terms.get(&id).is_some_and(|t| t.remote || t.rex.is_some()) {
                    continue; // decided below once ssh's exit code is known
                }
                self.close_block(id);
            }
            // A remote shell that ended (exit, Ctrl+D) closes its pane; a lost connection
            // (ssh exits with 255) keeps it, and Enter reattaches to the programs left running.
            let ended: Vec<BlockId> = self
                .terms
                .iter_mut()
                .filter(|(_, t)| t.remote && t.exited)
                .filter_map(|(id, t)| t.exit_code().filter(|c| *c != 255).map(|_| *id))
                .collect();
            for id in ended {
                self.close_block(id);
            }
        }
        if now - self.last_check > RESUME_CHECK_S {
            self.last_check = now;
            for t in self.terms.values_mut() {
                t.check_resume_owner();
            }
            self.retry_streams();
        }
        if self.persist && now - self.last_save > SAVE_EVERY_S {
            self.last_save = now;
            self.save();
        }

        self.style_ui(&ctx);
        let terminal_has_keys = matches!(self.overlay, Overlay::None) && !self.settings_open && !self.shortcuts_open && !ctx.text_edit_focused();
        if terminal_has_keys {
            // egui moves focus between its widgets on Tab, Shift+Tab and arrows; here they
            // are the shell's (completion, history), so no widget takes focus from them.
            ctx.memory_mut(|m| {
                m.move_focus(egui::FocusDirection::None);
                if let Some(f) = m.focused() {
                    m.surrender_focus(f);
                }
            });
        }
        self.handle_keys(&ctx);
        let th = self.theme().clone();
        let title = self.session().map(|s| format!("{} — Kinglet", s.name)).unwrap_or_else(|| "Kinglet".into());
        if ctx.input(|i| i.viewport().title.as_deref() != Some(title.as_str())) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title));
        }

        egui::Panel::top("toolbar")
            .exact_size(40.0)
            .frame(egui::Frame::new().fill(th.chrome()).inner_margin(egui::Margin::symmetric(8, 4)))
            .show(ui, |ui| self.toolbar(ui, &ctx));
        if self.settings.sidebar {
            egui::Panel::left("sidebar")
                .resizable(true)
                .default_size(SIDEBAR_W)
                .size_range(160.0..=420.0)
                .frame(egui::Frame::new().fill(th.chrome()).inner_margin(egui::Margin::symmetric(10, 4)))
                .show(ui, |ui| self.sidebar(ui, &ctx));
        }
        if self.settings.activity {
            egui::Panel::right("activity")
                .resizable(true)
                .default_size(270.0)
                .frame(egui::Frame::new().fill(th.chrome()).inner_margin(egui::Margin::symmetric(10, 4)))
                .show(ui, |ui| self.activity(ui, &ctx));
        }
        if self.find.is_some() {
            egui::Panel::bottom("find")
                .exact_size(36.0)
                .frame(egui::Frame::new().fill(th.chrome()).inner_margin(egui::Margin::symmetric(10, 4)))
                .show(ui, |ui| self.find_bar(ui, &ctx));
        }
        egui::CentralPanel::no_frame().frame(egui::Frame::new().fill(th.chrome())).show(ui, |ui| self.panes(ui, &ctx));

        // Panes that aren't on screen still run (sessions keep going while you look elsewhere).
        let (rows, cols) = self.last_term_size;
        for id in self.pending.keys().copied().collect::<Vec<_>>() {
            let _ = self.spawn_pending(&ctx, id, rows, cols);
        }
        self.overlay(&ctx);
        if self.shortcuts_open {
            self.shortcuts_window(&ctx);
        }
        if self.settings_open {
            self.settings_window(&ctx);
        }
        if let Some((text, at)) = self.notice.clone() {
            if now - at > 3.0 {
                self.notice = None;
            } else {
                let screen = ctx.content_rect();
                egui::Area::new(egui::Id::unique("notice")).order(egui::Order::Tooltip).fixed_pos(pos2(screen.center().x - 140.0, screen.bottom() - 60.0)).show(&ctx, |ui| {
                    egui::Frame::new().fill(th.raised()).corner_radius(8.0).inner_margin(10.0).stroke(Stroke::new(1.0, th.line())).show(ui, |ui| {
                        ui.label(text);
                    });
                });
                ctx.request_repaint_after(std::time::Duration::from_millis(200));
            }
        }
        // Spinners animate while something is working.
        if self.terms.values().any(|t| t.status.map.values().any(|r| r.state == State::Working && r.progress.is_none())) {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        }

        if let Some(shot) = self.shot.as_mut() {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
            shot.frames += 1;
            if shot.done.load(Ordering::SeqCst) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else if shot.frames >= 120 && !shot.requested {
                shot.requested = true;
                let (path, done) = (shot.path.clone(), shot.done.clone());
                let c2 = ctx.clone();
                ctx.request_screenshot(move |img| {
                    let [w, h] = img.resolution();
                    let mut buf = Vec::with_capacity(w * h * 4);
                    for p in img.pixels() {
                        buf.extend_from_slice(&p.to_srgba_unmultiplied());
                    }
                    if let Some(d) = path.parent() {
                        let _ = std::fs::create_dir_all(d);
                    }
                    if let Err(e) = image::save_buffer(&path, &buf, w as u32, h as u32, image::ColorType::Rgba8) {
                        eprintln!("screenshot failed: {e}");
                    }
                    done.store(true, Ordering::SeqCst);
                    c2.request_repaint();
                });
            }
            ctx.request_repaint();
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.save();
        // A close frame ends this client on each server at once; its sessions keep running there.
        for sv in &self.servers {
            sv.ctl.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn font_keys_parse() {
        assert_eq!(parse_chord("ctrl+0").key, Key::Num0);
        assert_eq!(parse_chord("ctrl+plus").key, Key::Plus);
        assert_eq!(parse_chord("ctrl+equals").key, Key::Equals);
        assert!(KEYMAP.iter().all(|(k, _)| parse_chord(k).key != Key::Escape), "every shortcut names a real key");
    }
}

/// The system clipboard, kept open for the whole run: on X11 (and Wayland without data-control)
/// copied text is only offered while the clipboard that set it is alive.
static CLIPBOARD: std::sync::Mutex<Option<arboard::Clipboard>> = std::sync::Mutex::new(None);

fn with_clipboard<T>(f: impl FnOnce(&mut arboard::Clipboard) -> Option<T>) -> Option<T> {
    let mut c = CLIPBOARD.lock().ok()?;
    if c.is_none() {
        *c = arboard::Clipboard::new().ok();
    }
    f(c.as_mut()?)
}

/// Opens a link with the desktop's default handler (a browser for web links).
fn open_link(url: String) {
    // Waited for on its own thread so the finished process doesn't linger.
    std::thread::spawn(move || {
        let _ = std::process::Command::new("xdg-open").arg(&url).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    });
}

fn copy_text(text: String) {
    with_clipboard(|c| c.set_text(text).ok());
}

/// The primary selection (what middle click pastes on Linux), where Ghostty puts selections.
fn copy_primary(text: String) {
    use arboard::{LinuxClipboardKind, SetExtLinux};
    with_clipboard(|c| c.set().clipboard(LinuxClipboardKind::Primary).text(text).ok());
}

/// What middle click pastes: the primary selection, else the clipboard.
fn paste_primary() -> Option<String> {
    use arboard::{GetExtLinux, LinuxClipboardKind};
    with_clipboard(|c| c.get().clipboard(LinuxClipboardKind::Primary).text().ok()).filter(|t| !t.is_empty()).or_else(paste_text)
}

fn paste_text() -> Option<String> {
    with_clipboard(|c| c.get_text().ok())
}

#[cfg(test)]
#[test]
#[ignore = "needs a desktop session"]
fn primary_selection_round_trips() {
    copy_primary("kinglet primary test".into());
    assert_eq!(paste_primary().as_deref(), Some("kinglet primary test"));
}

#[cfg(test)]
#[test]
#[ignore = "needs a desktop session"]
fn copy_then_paste_round_trips() {
    copy_text("kinglet clipboard test".into());
    assert_eq!(paste_text().as_deref(), Some("kinglet clipboard test"));
}

/// `REX_TEST_HOST=<ssh host> cargo test live_panes -- --ignored --nocapture`
#[cfg(test)]
mod live_stream_tests {
    use super::*;

    fn pump_until(app: &mut RexApp, secs: u64, mut done: impl FnMut(&RexApp) -> bool) -> bool {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
        while std::time::Instant::now() < end {
            app.pump_rex();
            app.retry_streams(); // what the app does every RESUME_CHECK_S
            if done(app) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        false
    }

    #[test]
    fn ctrl_q_does_not_quit() {
        let ctx = egui::Context::default();
        let _app = RexApp::new(&ctx, Some(std::env::temp_dir().join("kinglet-unused.png")));
        assert!(ctx.options(|o| o.quit_shortcuts.is_empty()), "Ctrl+Q goes to the terminal");
    }

    #[test]
    fn hosts_without_rex_are_listed() {
        let mut app = RexApp::new(&egui::Context::default(), Some(std::env::temp_dir().join("kinglet-unused.png")));
        // Reached over SSH, but no Rex server answered: a plain session, and the host is kept.
        let _ = app.ctl_ch.0.send(("pi".into(), rex::Target::Ssh("pi.lan".into()), true, Err(std::io::Error::other("no Rex server answered"))));
        app.pump_rex();
        assert!(app.sessions.iter().any(|s| s.host.as_ref().is_some_and(|h| h.name == "pi")), "plain session opened");
        assert!(app.settings.hosts.iter().any(|h| h.name == "pi" && h.address == "pi.lan"), "saved");
        assert!(app.host_names().contains(&"pi".to_string()), "listed");
        assert!(app.is_plain("pi"));
        let th = app.theme().clone();
        // Its pane's ssh ends (as when the network drops): the host says so, and ↻ reconnects
        // that pane in place instead of opening another session.
        let pane = app.plain_panes("pi")[0];
        app.pending.remove(&pane);
        let mut t = Term::spawn(Spawn { id: pane, cwd: "/", rows: 5, cols: 20, command: Some("exit 255"), ssh: None, hold: false, snapshot: None, resume: None, theme: &th, ctx: egui::Context::default() }).unwrap();
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !t.exited && std::time::Instant::now() < end {
            t.pump(0.0);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        app.terms.insert(pane, t);
        assert_eq!(app.host_state("pi", 0.0, &th).0, "connection lost");
        let n = app.sessions.len();
        app.host_retry("pi");
        assert_eq!(app.sessions.len(), n, "no new session");
        assert!(!app.terms.contains_key(&pane) && app.pending.contains_key(&pane), "the pane starts again");
        // At the next start, the saved host is found to be plain again, without a session.
        app.plain.clear();
        let _ = app.ctl_ch.0.send(("pi".into(), rex::Target::Ssh("pi.lan".into()), false, Err(std::io::Error::other("no Rex server answered"))));
        let n = app.sessions.len();
        app.pump_rex();
        assert!(app.is_plain("pi") && app.sessions.len() == n);
    }

    #[test]
    fn unreachable_hosts_say_so() {
        let mut app = RexApp::new(&egui::Context::default(), Some(std::env::temp_dir().join("kinglet-unused.png")));
        let sessions = app.sessions.len();
        let host = "kinglet-test.invalid".to_string();
        // Asked for by the person: a clear message, and no plain SSH session that would fail too.
        app.rex_connect(host.clone(), rex::Target::Ssh(host.clone()), true);
        assert!(pump_until(&mut app, 30, |a| a.notice.as_ref().is_some_and(|n| n.0.starts_with("Can't connect"))), "told");
        assert_eq!(app.sessions.len(), sessions, "no session opened");
        assert!(!app.connecting.contains(&host));
        assert!(app.retry.get(&host).is_some_and(|r| r.at.is_infinite()), "waits for Retry");
        // Retry now tries again, without retrying by itself afterwards.
        app.host_retry(&host);
        app.run_retries(app.ctx.input(|i| i.time));
        assert!(app.connecting.contains(&host), "trying");
        assert!(pump_until(&mut app, 30, |a| !a.connecting.contains(&host)), "answered");
        assert!(app.retry.get(&host).is_some_and(|r| r.attempt == 2));
        // A saved host: tried again in the background, until disconnected.
        app.retry.clear();
        app.rex_connect(host.clone(), rex::Target::Ssh(host.clone()), false);
        assert!(pump_until(&mut app, 30, |a| a.notice.as_ref().is_some_and(|n| n.0.contains("keeps trying"))), "told it keeps trying");
        assert!(app.retry.get(&host).is_some_and(|r| r.at.is_finite()), "tries again by itself");
        app.host_disconnect(&host);
        assert!(app.retry.is_empty() && !app.connecting.contains(&host), "stopped");
    }

    /// `REX_TEST_HOST=<ssh host> cargo test live_session_changes -- --ignored`
    #[test]
    #[ignore]
    fn live_session_changes_reach_the_server() {
        let Ok(host) = std::env::var("REX_TEST_HOST") else { return };
        let mut app = RexApp::new(&egui::Context::default(), Some(std::env::temp_dir().join("kinglet-unused.png")));
        let ctx = app.ctx.clone();
        app.rex_connect(host.clone(), rex::Target::Ssh(host.clone()), false);
        assert!(pump_until(&mut app, 60, |a| !a.servers.is_empty()), "connected");
        let cur_sid = |a: &RexApp| a.session().and_then(|s| s.rex.as_ref()).map(|r| r.session_id.clone());
        let shell = serde_json::json!({"block": {"flavor": rex::TERMINAL_FLAVOR}});
        app.rex_request(&host, "session.create", serde_json::json!({"label": "kinglet-sync-a", "initial_windows": [{"layout": shell}, {"layout": shell}]}), Req::Create);
        assert!(pump_until(&mut app, 60, |a| a.select_rex.is_none() && a.session().is_some_and(|s| s.name == "kinglet-sync-a" && s.windows.len() == 2)), "test session shown");
        let sa = cur_sid(&app).unwrap();
        let mut ids: Vec<u64> = app.session().unwrap().windows.iter().map(|w| w.id).collect();
        let at = |a: &RexApp| a.sessions.iter().position(|s| s.rex.as_ref().is_some_and(|r| r.session_id == sa)).unwrap();
        let go_a = |a: &mut RexApp| a.current = at(a);
        // Reads the session back from the server, so a change made only here wouldn't pass.
        let reread = |a: &mut RexApp| {
            a.rex_request(&host, "session.view", serde_json::json!({"session_id": sa}), Req::View);
            pump_until(a, 2, |_| false);
        };

        // Move the first tab forward: the server reorders.
        go_a(&mut app);
        app.sessions[app.current].active = 0;
        app.run(&ctx, "client.tab.move.forward");
        ids.swap(0, 1);
        assert!(pump_until(&mut app, 30, |a| a.sessions[at(a)].windows.iter().map(|w| w.id).collect::<Vec<_>>() == ids), "tab moved on the server");
        reread(&mut app);
        assert_eq!(app.sessions[at(&app)].windows.iter().map(|w| w.id).collect::<Vec<_>>(), ids, "and the server keeps it");

        // Close Other Tabs closes them on the server.
        go_a(&mut app);
        app.run(&ctx, "client.tab.new");
        assert!(pump_until(&mut app, 30, |a| a.sessions[at(a)].windows.len() == 3));
        go_a(&mut app);
        app.run(&ctx, "client.tab.close_others");
        assert!(pump_until(&mut app, 30, |a| a.sessions[at(a)].windows.len() == 1), "others closed");
        reread(&mut app);
        assert_eq!(app.sessions[at(&app)].windows.len(), 1, "closed on the server");

        // Split, then resize and move panes: the server keeps both.
        go_a(&mut app);
        app.run(&ctx, "pane.split.right");
        assert!(pump_until(&mut app, 30, |a| { let mut l = Vec::new(); a.sessions[at(a)].windows[0].leaves(&mut l); l.len() == 2 }));
        go_a(&mut app);
        let w = &app.sessions[app.current].windows[0];
        let mut leaves = Vec::new();
        w.leaves(&mut leaves);
        app.sessions[app.current].windows[0].focused = leaves[0];
        app.rects.clear();
        let mut r = Vec::new();
        app.sessions[app.current].windows[0].root.rects(layout::Rect { x: 0.0, y: 0.0, w: 100.0, h: 100.0 }, 0.0, &mut r);
        app.rects = r;
        app.run(&ctx, "pane.resize.right");
        let ratio = |a: &RexApp| match &a.sessions[at(a)].windows[0].root { Node::Split { ratio, .. } => *ratio, _ => 0.0 };
        if let Node::Split { ratio, .. } = &mut app.sessions[app.current].windows[0].root {
            *ratio = 0.5; // forget the local change: only the server's view may bring it back
        }
        app.rex_request(&host, "session.view", serde_json::json!({"session_id": sa}), Req::View);
        assert!(pump_until(&mut app, 30, |a| (ratio(a) - 0.55).abs() < 0.02), "resize kept by the server");
        go_a(&mut app);
        app.run(&ctx, "pane.move.right");
        assert!(pump_until(&mut app, 30, |a| { let mut l = Vec::new(); a.sessions[at(a)].windows[0].leaves(&mut l); l == vec![leaves[1], leaves[0]] }), "panes swapped on the server");

        // New Session while in a server session: a new session on that server.
        go_a(&mut app);
        app.run(&ctx, "session.new");
        assert!(pump_until(&mut app, 60, |a| a.select_rex.is_none() && cur_sid(a).is_some_and(|s| s != sa)), "new session on the server");
        let sb = cur_sid(&app).unwrap();

        // Move its tab to the next session, made to be the test one.
        let a_i = at(&app);
        let sess = app.sessions.remove(a_i);
        let b_i = app.sessions.iter().position(|s| s.rex.as_ref().is_some_and(|r| r.session_id == sb)).unwrap();
        app.sessions.insert(b_i + 1, sess);
        app.current = b_i;
        app.run(&ctx, "client.tab.move_to_next_session");
        assert!(pump_until(&mut app, 30, |a| a.sessions[at(a)].windows.len() == 2), "tab moved to the other session");

        // Detach and attach again.
        go_a(&mut app);
        app.run(&ctx, "session.detach");
        assert!(!app.sessions.iter().any(|s| s.rex.as_ref().is_some_and(|r| r.session_id == sa)), "hidden");
        assert!(app.empty.iter().any(|e| e.1 == sa && e.3) && app.settings.detached.contains(&sa), "listed as detached");
        std::thread::sleep(std::time::Duration::from_secs(1));
        app.rex_request(&host, "session.view", serde_json::json!({"session_id": sa}), Req::View);
        pump_until(&mut app, 3, |_| false);
        assert!(!app.sessions.iter().any(|s| s.rex.as_ref().is_some_and(|r| r.session_id == sa)), "stays hidden when its view comes");
        app.attach_session(&host, &sa);
        assert!(pump_until(&mut app, 30, |a| cur_sid(a).as_deref() == Some(sa.as_str())), "attached again");

        let ctl = app.servers[0].ctl.clone();
        for s in [sa, sb] {
            ctl.request("session.destroy", serde_json::json!({"session_id": s}));
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        ctl.close();
    }

    /// `REX_TEST_HOST=<ssh host> cargo test live_empty -- --ignored`
    #[test]
    #[ignore]
    fn live_empty_sessions_get_terminals_and_close() {
        let Ok(host) = std::env::var("REX_TEST_HOST") else { return };
        let mut app = RexApp::new(&egui::Context::default(), Some(std::env::temp_dir().join("kinglet-unused.png")));
        app.rex_connect(host.clone(), rex::Target::Ssh(host.clone()), false);
        assert!(pump_until(&mut app, 60, |a| !a.servers.is_empty()), "connected");
        // A session with no tab, as other clients can leave behind.
        app.rex_request(&host, "session.create", serde_json::json!({"label": "kinglet-empty-test", "initial_windows": []}), Req::Other);
        assert!(pump_until(&mut app, 60, |a| a.empty.iter().any(|e| e.2 == "kinglet-empty-test")), "listed though empty");
        let sid = app.empty.iter().find(|e| e.2 == "kinglet-empty-test").unwrap().1.clone();
        // Clicking it: a terminal there, and it becomes the current session.
        app.select_rex = Some(sid.clone());
        app.rex_request(&host, "session.new_window", serde_json::json!({"session_id": sid, "layout": {"block": {"flavor": rex::TERMINAL_FLAVOR}}}), Req::Other);
        assert!(pump_until(&mut app, 60, |a| a.session().and_then(|s| s.rex.as_ref()).is_some_and(|r| r.session_id == sid)), "current, with a terminal");
        assert!(!app.empty.iter().any(|e| e.1 == sid), "no longer listed as empty");
        // Close Session from its menu: destroyed on the server.
        let ctx = app.ctx.clone();
        app.run(&ctx, "session.close");
        assert!(pump_until(&mut app, 60, |a| !a.sessions.iter().any(|s| s.rex.as_ref().is_some_and(|r| r.session_id == sid))), "closed");
        app.servers[0].ctl.close();
    }

    #[test]
    #[ignore]
    fn live_panes_get_their_terminal_back() {
        let Ok(host) = std::env::var("REX_TEST_HOST") else {
            eprintln!("skipped: set REX_TEST_HOST to an ssh host that runs a Rex server");
            return;
        };
        let mut app = RexApp::new(&egui::Context::default(), Some(std::env::temp_dir().join("kinglet-unused.png")));
        app.rex_connect(host.clone(), rex::Target::Ssh(host.clone()), true);
        // The created session becomes current; its pane gets a terminal.
        assert!(pump_until(&mut app, 60, |a| a.select_rex.is_some()), "session created");
        assert!(pump_until(&mut app, 60, |a| a.select_rex.is_none()), "session shown");
        let sid = app.session().and_then(|s| s.rex.clone()).expect("a Rex session").session_id;
        let block = app.focused().expect("a pane");
        let bid = app.server_id_of(block).unwrap();
        assert!(pump_until(&mut app, 60, |a| a.terms.contains_key(&block)), "terminal opened");

        // A terminal connection that failed is asked for again.
        app.terms.remove(&block);
        app.streams.remove(&bid);
        assert!(pump_until(&mut app, 60, |a| a.terms.contains_key(&block)), "terminal reopened after a failure");

        // The control connection drops while the terminal is being asked for: the answer is
        // lost, and after reconnecting the pane asks again instead of waiting forever.
        app.terms.remove(&block);
        app.streams.remove(&bid);
        app.retry_streams();
        app.servers[0].ctl.cut();
        assert!(pump_until(&mut app, 90, |a| a.terms.contains_key(&block)), "terminal reopened after reconnecting");

        let ctl = app.servers[0].ctl.clone();
        ctl.request("session.destroy", serde_json::json!({"session_id": sid}));
        std::thread::sleep(std::time::Duration::from_millis(500));
        ctl.close();
    }
}

#[cfg(test)]
#[test]
fn changed_shortcuts_replace_the_defaults() {
    // Every key a shortcut can use survives being saved and read back.
    for &key in Key::ALL {
        let c = Chord { ctrl: true, shift: true, alt: false, key };
        assert!(parse_chord(&chord_name(c)) == c, "{key:?} -> {}", chord_name(c));
    }
    let mut changed = std::collections::BTreeMap::new();
    let split = parse_chord("ctrl+shift+d");
    assert!(build_keymap(&changed).iter().any(|(c, a)| *c == split && *a == "pane.split.right"));
    changed.insert("pane.split.right".to_string(), "ctrl+alt+r".to_string());
    changed.insert("client.palette.toggle".to_string(), String::new());
    let km = build_keymap(&changed);
    assert!(km.iter().any(|(c, a)| *c == parse_chord("ctrl+alt+r") && *a == "pane.split.right"));
    assert!(!km.iter().any(|(c, a)| *c == split && *a == "pane.split.right"), "the old keys are gone");
    assert!(!km.iter().any(|(_, a)| *a == "client.palette.toggle"), "a removed shortcut is gone");
    assert_eq!(shortcut_of(&changed, "pane.split.right").as_deref(), Some("ctrl+alt+r"));
}

#[cfg(test)]
mod font_tests {
    use super::*;

    #[test]
    fn charsets_are_read() {
        let set = "20-7e a0 3041-3096 1f600";
        assert!(['a', '\u{a0}', 'あ', '😀'].iter().all(|c| in_charset(set, *c)));
        assert!(!in_charset(set, '日') && !in_charset("", 'a'));
    }

    #[test]
    fn mono_bitmaps_are_hidden_in_every_font_of_a_collection() {
        let table = |tag: &[u8; 4]| [&tag[..], &[0; 12]].concat();
        let font = [&[0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0][..], &table(b"EBDT"), &table(b"glyf")].concat();
        let mut one = font.clone();
        hide_mono_bitmaps(&mut one);
        assert_eq!((&one[12..16], &one[28..32]), (&b"EBDS"[..], &b"glyf"[..]));
        let second = 20 + font.len();
        let mut ttc = [&b"ttcf"[..], &[0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 20, 0, 0, 0, second as u8], &font, &font].concat();
        hide_mono_bitmaps(&mut ttc);
        assert!(!ttc.windows(4).any(|w| w == b"EBDT"));
        hide_mono_bitmaps(&mut b"ttcf\0\x01\0\0\xff\xff\xff\xff\xff\xff\xff\xf0".to_vec()); // damaged: no panic
    }

    /// `cargo test system_fonts -- --ignored` (needs fonts for these scripts).
    #[test]
    #[ignore = "depends on the fonts installed"]
    fn system_fonts_cover_other_scripts() {
        for c in ["日", "あ", "中", "한", "ส", "ש", "ع", "ह", "😀"] {
            let req = egui::epaint::text::FallbackRequest { cluster: c, family: &egui::FontFamily::Monospace };
            assert!(fallback_font(&req).is_some(), "{c}");
        }
    }
}
