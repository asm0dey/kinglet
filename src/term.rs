//! One block (pane): a shell on a pseudo-terminal, emulated by libghostty-vt (the same
//! terminal core the original Rex uses), plus this pane's protocol records.
//!
//! libghostty handles are not thread-safe, so the terminal lives on the UI thread: a reader
//! thread only moves pty bytes into a channel and wakes the UI.

use crate::layout::BlockId;
use crate::resume::{self, Outcome, ResumeRecord};
use crate::status::{self, Records};
use crate::theme::Theme;
use ghostty_vt::key::{self, Mods};
use ghostty_vt::mouse;
use ghostty_vt::render::{CellIterator, RowIterator};
use ghostty_vt::style::{Palette, RgbColor};
use ghostty_vt::selection::Order;
use ghostty_vt::terminal::{Mode, Point, PointCoordinate, PointSpace, ScrollViewport};
use ghostty_vt::{RenderState, Terminal, TerminalOptions};
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::mpsc::{Receiver, TryRecvError};

/// Leave the alternate screen; Kitty keyboard flags 0; modifyOtherKeys off; mouse reporting,
/// bracketed paste, application cursor/keypad, synchronized output off; cursor shown, default shape.
pub const INPUT_MODES_RESET: &[u8] = b"\x1b[?1049l\x1b[=0;1u\x1b[>4m\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l\x1b[?2004l\x1b[?1l\x1b>\x1b[?2026l\x1b[?25h\x1b[0 q";

/// A command that ran at least this long stays in Activity as done or failed (estimated).
pub const LONG_COMMAND_S: f64 = 5.0;
/// A background pane counts as working while it printed within this many seconds (estimated).
pub const OUTPUT_QUIET_S: f64 = 3.0;

pub const SCROLLBACK_BYTES: usize = 10_000_000; // Ghostty's default scrollback-limit

/// What the side scanner found in the output stream that libghostty doesn't report.
#[derive(Debug)]
enum Found {
    Status(String),
    Resume(String),
    PromptStart,
    /// OSC 133;C: the shell started a command.
    CommandStart,
    /// OSC 133;D[;code]: the command finished.
    CommandEnd(Option<i32>),
    FullReset,
}

/// Finds OSC 7501 / 7577 / 133;A and RIS in the raw byte stream (whole sequences only).
#[derive(Default)]
struct Scanner {
    state: u8, // 0 ground, 1 esc, 2 osc, 3 osc-esc
    buf: Vec<u8>,
    overflow: bool,
}

impl Scanner {
    fn feed(&mut self, bytes: &[u8], out: &mut Vec<Found>) {
        for &b in bytes {
            match self.state {
                0 => {
                    if b == 0x1b {
                        self.state = 1;
                    }
                }
                1 => match b {
                    b']' => {
                        self.state = 2;
                        self.buf.clear();
                        self.overflow = false;
                    }
                    b'c' => {
                        out.push(Found::FullReset);
                        self.state = 0;
                    }
                    0x1b => {}
                    _ => self.state = 0,
                },
                2 => match b {
                    0x07 => {
                        self.finish(out);
                        self.state = 0;
                    }
                    0x1b => self.state = 3,
                    0x18 | 0x1a => self.state = 0, // CAN/SUB abort
                    _ => {
                        if self.buf.len() < resume::MAX_LEN {
                            self.buf.push(b);
                        } else {
                            self.overflow = true;
                        }
                    }
                },
                _ => {
                    if b == b'\\' {
                        self.finish(out);
                        self.state = 0;
                    } else {
                        // ESC inside an OSC that isn't ST: the OSC is cut short.
                        self.state = if b == b']' { 2 } else { 0 };
                        self.buf.clear();
                        self.overflow = false;
                    }
                }
            }
        }
    }

    fn finish(&mut self, out: &mut Vec<Found>) {
        if self.overflow {
            return; // never verify or apply a cut-short report
        }
        let Ok(s) = std::str::from_utf8(&self.buf) else { return };
        if let Some(body) = s.strip_prefix("7501;") {
            if body.len() + 9 <= status::MAX_SEQUENCE {
                out.push(Found::Status(body.to_string()));
            }
        } else if let Some(body) = s.strip_prefix("7577;") {
            out.push(Found::Resume(body.to_string()));
        } else if s == "133;A" || s.starts_with("133;A;") {
            out.push(Found::PromptStart);
        } else if s == "133;C" || s.starts_with("133;C;") {
            out.push(Found::CommandStart);
        } else if let Some(rest) = s.strip_prefix("133;D") {
            out.push(Found::CommandEnd(rest.strip_prefix(';').and_then(|r| r.split(';').next()).and_then(|c| c.parse().ok())));
        }
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// One cell, ready to paint.
pub struct CellView {
    pub text: String,
    /// Takes two cells (Japanese, Chinese, Korean, emoji); the next one is empty.
    pub wide: bool,
    pub fg: RgbColor,
    pub bg: Option<RgbColor>,
    pub bold: bool,
    pub underline: bool,
    pub strike: bool,
}

/// One image placement (Kitty graphics protocol) to draw over the grid.
pub struct ImageView {
    /// (image id, generation): changes whenever the pixels do.
    pub key: (u32, u64),
    /// RGBA pixels and size, sent only when the app doesn't have this image yet.
    pub pixels: Option<(usize, usize, Vec<u8>)>,
    pub size: (u32, u32),
    pub above_text: bool,
    pub z: i32,
    pub col: i32,
    pub row: i32,
    /// Offset into the top-left cell, drawn size, and the part of the image shown, in pixels.
    pub offset: (u32, u32),
    pub draw: (u32, u32),
    pub source: (u32, u32, u32, u32),
}

pub struct FrameView {
    pub images: Vec<ImageView>,
    pub rows: Vec<Vec<CellView>>,
    pub bg: RgbColor,
    pub cursor: Option<(u16, u16, bool)>, // x, y, block style
    pub cursor_color: Option<RgbColor>,
}

pub struct Term {
    vt: Terminal,
    render: RenderState,
    rows_it: RowIterator,
    images_it: ghostty_vt::render::ImageIterator,
    cells_it: CellIterator,
    keys: key::Encoder,
    search: Option<ghostty_vt::search::Search>,
    rx: Receiver<Vec<u8>>,
    scanner: Scanner,
    writer: Box<dyn Write + Send>,
    master: Option<Box<dyn MasterPty + Send>>,
    child: Option<Box<dyn Child + Send + Sync>>,
    held: Option<crate::hold::Client>,
    token: String,
    pub size: (u16, u16),
    pub label: Option<String>,
    pub start_cwd: String,
    pub shell: String,
    pub remote: bool,
    cell_px: (u32, u32),
    pub title: String,
    pub pwd: Option<String>,
    pub exited: bool,
    pub status: Records,
    status_seq: u64,
    pub status_changed_at: f64,
    pub resume: Option<ResumeRecord>,
    resume_times: HashMap<u32, i64>,
    /// A block on a Rex server: output comes from its data stream, typing and size go to the server.
    pub rex: Option<RexIo>,
    /// Input to type once the shell shows its first prompt; typed earlier, its startup can eat it.
    at_prompt: Option<Vec<u8>>,
    /// When the first output arrived, for shells that don't mark their prompt.
    first_output: Option<f64>,
    /// A program sent OSC 7501: OSC 9;4 progress isn't mapped any more (spec), until a reset.
    seen_7501: bool,
    /// When the running command started (OSC 133;C), for its duration.
    command_started: Option<f64>,
    last_output: f64,
    /// The app says whether the person is looking at this pane; output elsewhere is activity.
    pub watched: bool,
    /// Text the program put on the clipboard (OSC 52), for the app to copy locally.
    pub clipboard: Option<String>,
    /// A selection being made with the mouse.
    drag: Option<Drag>,
}

pub struct RexIo {
    pub ctl: std::sync::Arc<crate::rex::Control>,
    pub session: String,
    pub block: String,
    conn: crate::rex::DataConn,
    /// The stream starts with a Ghostty snapshot; bytes collect here until it decodes.
    snap: Option<Vec<u8>>,
    apc: crate::rex::ApcScanner,
}

fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn new_token() -> String {
    let mut b = [0u8; 32];
    let _ = getrandom::fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ioe(e: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

pub fn default_shell() -> String {
    std::env::var("SHELL").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "/bin/bash".into())
}

pub fn home() -> String {
    dirs::home_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| "/".into())
}

fn rgb(c: egui::Color32) -> RgbColor {
    RgbColor { r: c.r(), g: c.g(), b: c.b() }
}

pub struct Spawn<'a> {
    pub id: BlockId,
    pub cwd: &'a str,
    pub rows: u16,
    pub cols: u16,
    /// Startup command from settings (run with `shell -c`), or the shell itself.
    pub command: Option<&'a str>,
    /// Run this ssh command instead of a local shell (a pane on a remote host).
    pub ssh: Option<Vec<String>>,
    /// Run a local shell under a keeper process so it outlives the app (like screen).
    pub hold: bool,
    /// A libghostty snapshot of the pane before the restart (screen and full history).
    pub snapshot: Option<&'a [u8]>,
    pub resume: Option<&'a ResumeRecord>,
    pub theme: &'a Theme,
    pub ctx: egui::Context,
}

/// Ghostty's own terminfo and shell integration (prompt marks, working directory).
fn integrate(cmd: &mut CommandBuilder, shell: &str) -> Vec<String> {
    let mut args = Vec::new();
    match ghostty_vt::terminfo::dir() {
        Ok(dir) => {
            cmd.env("TERM", ghostty_vt::terminfo::TERM);
            cmd.env("TERMINFO", dir);
        }
        Err(_) => cmd.env("TERM", "xterm-256color"),
    }
    let Ok(res) = ghostty_vt::shell_integration::resources_dir() else { return args };
    cmd.env("GHOSTTY_RESOURCES_DIR", &res);
    cmd.env("GHOSTTY_SHELL_FEATURES", "cursor,title");
    let si = res.join("shell-integration");
    match std::path::Path::new(shell).file_name().and_then(|s| s.to_str()) {
        Some("bash") => {
            // Ghostty's method: bash in POSIX mode reads $ENV, the script restores normal startup.
            if let Ok(env) = std::env::var("ENV") {
                cmd.env("GHOSTTY_BASH_ENV", env);
            }
            if std::env::var_os("HISTFILE").is_none() {
                cmd.env("HISTFILE", format!("{}/.bash_history", home()));
                cmd.env("GHOSTTY_BASH_UNEXPORT_HISTFILE", "1");
            }
            cmd.env("GHOSTTY_BASH_INJECT", "1");
            cmd.env("ENV", si.join("bash/ghostty.bash"));
            args.push("--posix".into());
        }
        Some("zsh") => {
            if let Ok(z) = std::env::var("ZDOTDIR") {
                cmd.env("GHOSTTY_ZSH_ZDOTDIR", z);
            }
            cmd.env("ZDOTDIR", si.join("zsh"));
        }
        Some("fish") => {
            let xdg = std::env::var("XDG_DATA_DIRS").unwrap_or_else(|_| "/usr/local/share:/usr/share".into());
            cmd.env("XDG_DATA_DIRS", format!("{}:{xdg}", si.display()));
        }
        _ => {}
    }
    args
}

impl Term {
    pub fn spawn(s: Spawn) -> std::io::Result<Term> {
        let (rows, cols) = (s.rows.max(2), s.cols.max(2));
        let shell = default_shell();
        let remote = s.ssh.is_some();
        let mut cmd;
        if let Some(argv) = &s.ssh {
            cmd = CommandBuilder::new(&argv[0]);
            cmd.args(&argv[1..]);
            // The remote machine may not know xterm-ghostty; ssh forwards TERM.
            cmd.env("TERM", "xterm-256color");
        } else {
            cmd = CommandBuilder::new(&shell);
            let extra = integrate(&mut cmd, &shell);
            match s.command.filter(|c| !c.trim().is_empty()) {
                Some(c) => {
                    cmd.arg("-c");
                    cmd.arg(c);
                }
                None => cmd.args(&extra),
            }
        }
        let cwd = if !remote && std::path::Path::new(s.cwd).is_dir() { s.cwd.to_string() } else { home() };
        cmd.cwd(&cwd);
        cmd.env("COLORTERM", "truecolor");
        cmd.env("TERM_PROGRAM", "rex");
        let mut token = new_token();
        // An elevated terminal must not accept resume reports (spec), so it offers no token.
        let is_root = std::fs::metadata("/proc/self").map(|m| std::os::unix::fs::MetadataExt::uid(&m) == 0).unwrap_or(false);
        if !is_root {
            cmd.env("OSC7577_TOKEN", &token);
        }
        let (mut reader, writer, master, child, held) = if s.hold && !remote {
            let (c, r, w) = crate::hold::attach_or_start(s.id, cmd, rows, cols, &token)?;
            token = c.token.clone();
            (r, w, None, None, Some(c))
        } else {
            let pair = native_pty_system().openpty(PtySize { rows, cols, pixel_width: 0, pixel_height: 0 }).map_err(ioe)?;
            let child = pair.slave.spawn_command(cmd).map_err(ioe)?;
            drop(pair.slave);
            let r = pair.master.try_clone_reader().map_err(ioe)?;
            let w = pair.master.take_writer().map_err(ioe)?;
            (r, w, Some(pair.master), Some(child), None)
        };
        // Its programs kept running: nothing restarts, so their modes and screen stay as they are.
        let reattached = held.as_ref().is_some_and(|c| c.reattached);

        let restored = s.snapshot.and_then(|b| ghostty_vt::snapshot::Decoder::from_slice(b).decode().ok());
        let restored_any = restored.is_some();
        let mut vt = match restored {
            Some(t) => t,
            None => Terminal::new(TerminalOptions { cols, rows, max_scrollback: SCROLLBACK_BYTES }).map_err(ioe)?,
        };
        // Matches cell_px below until the first draw gives the real cell size.
        let _ = vt.resize(cols, rows, 8, 16);
        if restored_any && !reattached {
            // The restored screen ends where the old shell was; the new shell starts below it.
            vt.vt_write(b"\x1b[0m\r\n");
            // A new process starts with default input modes; the snapshot may hold the old
            // program's (Kitty keyboard, mouse, bracketed paste...), which would garble keys for
            // the new shell, e.g. Ctrl+W arriving as CSI 119;5u.
            vt.vt_write(INPUT_MODES_RESET);
            let _ = vt.events().count();
        }
        apply_theme(&mut vt, s.theme);
        enable_images(&mut vt);

        // The resume command is typed at the shell's first prompt (spec: after its startup files).
        let at_prompt = s.resume.filter(|_| !remote && !reattached).and_then(|rec| resume::resume_line(rec, &shell)).map(String::into_bytes);

        let (tx, rx) = std::sync::mpsc::channel();
        let ctx = s.ctx.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            return;
                        }
                    }
                }
                ctx.request_repaint();
            }
            drop(tx); // the UI sees the channel close: the shell exited
            ctx.request_repaint();
        });

        let mut keys = key::Encoder::new().map_err(ioe)?;
        keys.set_alt_esc_prefix(true);
        Ok(Term {
            vt,
            render: RenderState::new().map_err(ioe)?,
            rows_it: RowIterator::new().map_err(ioe)?,
            images_it: ghostty_vt::render::ImageIterator::new().map_err(ioe)?,
            cells_it: CellIterator::new().map_err(ioe)?,
            keys,
            search: None,
            rx,
            scanner: Scanner::default(),
            writer,
            master,
            child,
            held,
            token,
            size: (rows, cols),
            label: None,
            start_cwd: cwd.clone(),
            shell,
            title: String::new(),
            pwd: (!remote).then_some(cwd),
            remote,
            cell_px: (8, 16),
            exited: false,
            status: Records::default(),
            status_seq: 0,
            status_changed_at: 0.0,
            resume: None,
            resume_times: HashMap::new(),
            rex: None,
            at_prompt,
            first_output: None,
            seen_7501: false,
            command_started: None,
            last_output: 0.0,
            watched: false,
            clipboard: None,
            drag: None,
        })
    }

    /// A pane showing a block of a Rex server, fed by its terminal data stream.
    pub fn rex(ctl: std::sync::Arc<crate::rex::Control>, session: String, block: String, mut conn: crate::rex::DataConn, theme: &Theme) -> std::io::Result<Term> {
        let mut vt = Terminal::new(TerminalOptions { cols: 80, rows: 24, max_scrollback: SCROLLBACK_BYTES }).map_err(ioe)?;
        let _ = vt.resize(80, 24, 8, 16);
        apply_theme(&mut vt, theme);
        enable_images(&mut vt);
        let (tx, rx) = std::sync::mpsc::channel();
        let data = std::mem::replace(&mut conn.rx, std::sync::mpsc::channel().1);
        // Bytes keep coming until the stream ends; the channel closing marks the end.
        std::thread::spawn(move || {
            while let Ok(crate::rex::Data::Bytes(b)) = data.recv() {
                if tx.send(b).is_err() {
                    return;
                }
            }
        });
        let mut keys = key::Encoder::new().map_err(ioe)?;
        keys.set_alt_esc_prefix(true);
        Ok(Term {
            vt,
            render: RenderState::new().map_err(ioe)?,
            rows_it: RowIterator::new().map_err(ioe)?,
            images_it: ghostty_vt::render::ImageIterator::new().map_err(ioe)?,
            cells_it: CellIterator::new().map_err(ioe)?,
            keys,
            search: None,
            rx,
            scanner: Scanner::default(),
            writer: Box::new(std::io::sink()),
            master: None,
            child: None,
            held: None,
            token: String::new(),
            size: (0, 0),
            label: None,
            start_cwd: "~".into(),
            shell: "shell".into(),
            remote: false,
            cell_px: (8, 16),
            title: String::new(),
            pwd: None,
            exited: false,
            status: Records::default(),
            status_seq: 0,
            status_changed_at: 0.0,
            resume: None,
            resume_times: HashMap::new(),
            at_prompt: None,
            first_output: None,
            seen_7501: false,
            command_started: None,
            last_output: 0.0,
            watched: false,
            clipboard: None,
            drag: None,
            rex: Some(RexIo { ctl, session, block, conn, snap: Some(Vec::new()), apc: crate::rex::ApcScanner::default() }),
        })
    }

    /// Stream bytes of a Rex block: the snapshot first, then output; the server's own messages
    /// (resize, child_exited) are read here. Returns the bytes to feed the terminal.
    fn rex_bytes(&mut self, bytes: Vec<u8>) -> Vec<u8> {
        let Some(io) = self.rex.as_mut() else { return bytes };
        let mut out = bytes;
        if let Some(buf) = io.snap.as_mut() {
            buf.extend_from_slice(&out);
            let mut dec = ghostty_vt::snapshot::Decoder::from_slice(buf);
            if dec.ready().is_err() {
                return Vec::new(); // not all of it yet
            }
            while let Ok(Some(_)) = dec.next_page() {}
            let Some(off) = dec.source_offset().ok().flatten() else { return Vec::new() };
            let rest = buf[off..].to_vec();
            if let Some(mut t) = dec.into_terminal() {
                let _ = t.events().count();
                enable_images(&mut t);
                std::mem::swap(&mut self.vt, &mut t);
                self.search = None;
            }
            io.snap = None;
            out = rest;
        }
        let mut msgs = Vec::new();
        io.apc.feed(&out, io.conn.nonce, &mut msgs);
        for m in msgs {
            match m["type"].as_str() {
                Some("resize") => {
                    let (c, r) = (m["cols"].as_u64().unwrap_or(80) as u16, m["rows"].as_u64().unwrap_or(24) as u16);
                    let (cw, ch) = (m["cell_width_px"].as_u64().unwrap_or(0) as u32, m["cell_height_px"].as_u64().unwrap_or(0) as u32);
                    let _ = self.vt.resize(c.max(1), r.max(1), cw.max(1), ch.max(1));
                }
                Some("child_exited") => self.status.drop_transient(),
                _ => {}
            }
        }
        out
    }

    /// Types `bytes` at the shell's first prompt (OSC 133;A from shell integration), or 3 s after
    /// its first output for a shell that doesn't mark prompts; right away if the prompt was seen.
    pub fn type_at_prompt(&mut self, bytes: &[u8]) {
        match &mut self.at_prompt {
            Some(b) => b.extend_from_slice(bytes),
            None if self.first_output.is_none() => self.at_prompt = Some(bytes.to_vec()),
            None => self.write(bytes),
        }
    }

    /// Feeds everything the shell wrote since the last frame. Returns true when something arrived.
    pub fn pump(&mut self, now: f64) -> bool {
        if self.first_output.is_some_and(|t| now - t > 3.0) {
            if let Some(b) = self.at_prompt.take() {
                let _ = self.writer.write_all(&b);
            }
        }
        let mut any = false;
        let mut found = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(bytes) => {
                    any = true;
                    self.first_output.get_or_insert(now);
                    self.last_output = now;
                    let bytes = self.rex_bytes(bytes);
                    self.scanner.feed(&bytes, &mut found);
                    self.vt.vt_write(&bytes);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if !self.exited {
                        self.exited = true;
                        self.status.drop_transient();
                        any = true;
                    }
                    break;
                }
            }
        }
        // Anything printing in a pane nobody is looking at is alive: show it as working.
        let busy = self.status.map.values().any(|r| matches!(r.state, status::State::Working | status::State::Blocked));
        if any && !self.watched && !busy && !self.exited {
            self.status_seq += 1;
            let record = status::Record { state: status::State::Working, kind: None, progress: None, app: None, title: None, msg: Some("Printing output".into()), seq: self.status_seq };
            if !self.status.map.contains_key("output") {
                self.status_changed_at = now;
            }
            self.status.apply(status::Report::Set { id: "output".into(), record });
        }
        if self.status.map.contains_key("output") && (now - self.last_output > OUTPUT_QUIET_S || self.watched) {
            self.status.apply(status::Report::Clear { id: "output".into() });
        }
        let mut replies = Vec::new();
        for ev in self.vt.events() {
            match ev {
                ghostty_vt::Event::PtyWrite(b) => replies.extend(b),
                ghostty_vt::Event::TitleChanged(t) => self.title = t.chars().filter(|c| !c.is_control()).collect(),
                // OSC 9;4 progress, which many tools send (Claude Code among them), becomes the
                // root status record, as the Program Status spec allows, until OSC 7501 is seen.
                ghostty_vt::Event::ProgressReport { state, progress } if !self.seen_7501 => {
                    use ghostty_vt::terminal::ProgressState as P;
                    self.status_seq += 1;
                    let st = match state {
                        P::Remove => None,
                        P::Set | P::Indeterminate => Some(status::State::Working),
                        P::Pause => Some(status::State::Blocked),
                        P::Error => Some(status::State::Error),
                    };
                    let report = match st {
                        None => status::Report::Clear { id: String::new() },
                        Some(state) => status::Report::Set {
                            id: String::new(),
                            record: status::Record { state, kind: None, progress: if matches!(state, status::State::Working) { progress } else { None }, app: None, title: None, msg: None, seq: self.status_seq },
                        },
                    };
                    self.status.apply(report);
                    self.status_changed_at = now;
                }
                // A desktop notification (OSC 9, OSC 777) means the program wants a look: it
                // shows as done until the pane gets a key.
                ghostty_vt::Event::DesktopNotification { title, body } => {
                    self.status_seq += 1;
                    let clean = |t: String| Some(t.chars().filter(|c| !c.is_control()).take(200).collect::<String>()).filter(|t: &String| !t.is_empty());
                    let record = status::Record { state: status::State::Done, kind: None, progress: None, app: None, title: clean(title), msg: clean(body), seq: self.status_seq };
                    self.status.apply(status::Report::Set { id: "notification".into(), record });
                    self.status_changed_at = now;
                }
                // OSC 52 and friends: what Claude Code, vim, tmux and others use to copy, also
                // over SSH. shortcut: the primary/selection clipboards are ignored; add them if asked.
                ghostty_vt::Event::ClipboardWrite(w) if w.location == ghostty_vt::terminal::ClipboardLocation::Standard => {
                    let text = w.contents.iter().find(|c| c.mime.starts_with("text/plain")).or(w.contents.first());
                    if let Some(text) = text.map(|c| String::from_utf8_lossy(&c.data).into_owned()).filter(|t| !t.is_empty()) {
                        self.clipboard = Some(text);
                    }
                }
                ghostty_vt::Event::PwdChanged(p) => {
                    let p = p.strip_prefix("file://").map(|r| r.find('/').map(|i| percent_decode(&r[i..])).unwrap_or_default()).unwrap_or(p);
                    if !p.is_empty() {
                        self.pwd = Some(p);
                    }
                }
                _ => {}
            }
        }
        for f in found {
            self.handle(f, now, &mut replies);
        }
        // A Rex server's own terminal answers the program's queries; answering here too would double them.
        if !replies.is_empty() && self.rex.is_none() {
            let _ = self.writer.write_all(&replies);
        }
        any
    }

    fn handle(&mut self, f: Found, now: f64, replies: &mut Vec<u8>) {
        match f {
            Found::Status(body) => {
                self.seen_7501 = true;
                self.status_seq += 1;
                match status::parse(&body, self.status_seq) {
                    Some(status::Report::Query) => replies.extend_from_slice(status::FEATURE_REPLY),
                    Some(r) => {
                        self.status.apply(r);
                        self.status_changed_at = now;
                    }
                    None => {}
                }
            }
            Found::Resume(body) => {
                let times = &self.resume_times;
                match resume::check(&body, &self.token, now_secs(), |p| times.get(&p).copied()) {
                    Outcome::Ignored => {}
                    Outcome::Rejected { pid } => {
                        if pid.is_some() && self.resume.as_ref().map(|r| Some(r.pid)) == Some(pid) {
                            self.resume = None;
                        }
                    }
                    Outcome::Clear { pid, time } => {
                        self.resume_times.insert(pid, time);
                        if self.resume.as_ref().is_some_and(|r| r.pid == pid) {
                            self.resume = None;
                        }
                    }
                    Outcome::Accept(mut rec) => {
                        self.resume_times.insert(rec.pid, rec.time);
                        rec.start_ticks = resume::start_ticks(rec.pid);
                        if rec.cwd.is_none() {
                            rec.cwd = std::fs::read_link(format!("/proc/{}/cwd", rec.pid)).ok().map(|p| p.to_string_lossy().into_owned());
                        }
                        self.resume = Some(rec); // last write wins
                    }
                }
            }
            Found::PromptStart => {
                self.status.drop_transient();
                if let Some(b) = self.at_prompt.take() {
                    let _ = self.writer.write_all(&b);
                }
            }
            Found::CommandStart => {
                self.command_started = Some(now);
                self.status_seq += 1;
                let title = Some(self.title.clone()).filter(|t| !t.trim().is_empty());
                let record = status::Record { state: status::State::Working, kind: None, progress: None, app: None, title, msg: Some("Running".into()), seq: self.status_seq };
                self.status.apply(status::Report::Set { id: "command".into(), record });
                self.status.apply(status::Report::Clear { id: "output".into() });
                self.status_changed_at = now;
            }
            Found::CommandEnd(code) => {
                let took = self.command_started.take().map(|t| now - t).unwrap_or(0.0);
                let title = self.status.map.get("command").and_then(|r| r.title.clone());
                self.status.apply(status::Report::Clear { id: "command".into() });
                if took >= LONG_COMMAND_S {
                    self.status_seq += 1;
                    let (state, msg) = match code {
                        Some(c) if c != 0 => (status::State::Error, format!("Failed (exit {c}) after {}", human(took))),
                        _ => (status::State::Done, format!("Finished after {}", human(took))),
                    };
                    let record = status::Record { state, kind: None, progress: None, app: None, title, msg: Some(msg), seq: self.status_seq };
                    self.status.apply(status::Report::Set { id: "command".into(), record });
                    self.status_changed_at = now;
                }
            }
            Found::FullReset => {
                self.status.reset();
                self.seen_7501 = false;
            }
        }
    }

    pub fn set_theme(&mut self, theme: &Theme) {
        apply_theme(&mut self.vt, theme);
    }

    pub fn write(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        match &self.rex {
            Some(io) => io.ctl.write(&io.session, &io.block, bytes),
            None => {
                let _ = self.writer.write_all(bytes);
            }
        }
        self.vt.scroll_viewport(ScrollViewport::Bottom);
    }

    /// Encodes a key press with libghostty's encoder (legacy, modifyOtherKeys or Kitty, as the
    /// program asked for). `text` is what the key types, if anything.
    pub fn key(&mut self, k: key::Key, mods: Mods, text: Option<&str>, unshifted: Option<char>) {
        let Ok(mut ev) = key::Event::new() else { return };
        ev.set_action(key::Action::Press).set_key(k).set_mods(mods).set_utf8(text);
        if let Some(c) = unshifted {
            ev.set_unshifted_codepoint(c);
        }
        self.keys.set_options_from_terminal(&self.vt);
        let mut out = Vec::new();
        if self.keys.encode_to_vec(&ev, &mut out).is_ok() {
            self.write(&out);
        }
    }

    pub fn paste(&mut self, text: &str) {
        let bracketed = self.vt.mode(Mode::BRACKETED_PASTE).unwrap_or(false);
        let mut data = text.as_bytes().to_vec();
        let mut buf = vec![0u8; data.len() * 2 + 16];
        if let Ok(n) = ghostty_vt::paste::encode(&mut data, bracketed, &mut buf) {
            self.write(&buf[..n]);
        }
    }

    pub fn resize(&mut self, rows: u16, cols: u16, cell_w: u32, cell_h: u32) {
        let (cell_w, cell_h) = (cell_w.max(1), cell_h.max(1));
        let (rows, cols) = (rows.max(2), cols.max(2));
        // The cell size matters too: images are sized in pixels.
        if (rows, cols) == self.size && (cell_w, cell_h) == self.cell_px {
            return;
        }
        self.cell_px = (cell_w, cell_h);
        self.size = (rows, cols);
        if let Some(m) = &self.master {
            // Pixel sizes let image programs (kitten icat, chafa, timg) fit pictures to the pane.
            let (pw, ph) = ((cols as u32 * cell_w).min(65535) as u16, (rows as u32 * cell_h).min(65535) as u16);
            let _ = m.resize(PtySize { rows, cols, pixel_width: pw, pixel_height: ph });
        }
        if let Some(c) = &mut self.held {
            c.resize(rows, cols);
        }
        if let Some(io) = &self.rex {
            // The server applies it (we own the block) and answers with a resize message.
            io.ctl.request(
                "com.superlogical.terminal.resize",
                serde_json::json!({"session_id": io.session, "block_id": io.block, "args": {"columns": cols, "rows": rows, "cell_width_px": cell_w.clamp(1, 65535), "cell_height_px": cell_h.clamp(1, 65535)}}),
            );
            return;
        }
        let _ = self.vt.resize(cols, rows, cell_w, cell_h);
    }

    pub fn alt_screen(&self) -> bool {
        self.vt.mode(Mode::ALT_SCREEN).unwrap_or(false) || self.vt.mode(Mode::ALT_SCREEN_SAVE).unwrap_or(false)
    }

    /// Mouse wheel over cell (col, row); `lines` > 0 is up.
    /// Like Ghostty: a program that asked for the mouse (TUIs such as Claude Code, vim, htop)
    /// gets wheel events; on the alternate screen without that, arrow keys only when the program
    /// left alternate-scroll mode (1007) on; otherwise the history scrolls.
    pub fn wheel(&mut self, lines: isize, col: u16, row: u16) {
        let n = lines.unsigned_abs();
        if self.mouse_tracking() {
            // Buttons 4 and 5 are the wheel, up and down.
            let btn = if lines > 0 { mouse::Button::Four } else { mouse::Button::Five };
            for _ in 0..n {
                self.mouse(mouse::Action::Press, Some(btn), Mods::empty(), col, row, false);
            }
        } else if self.alt_screen() {
            if self.vt.mode(Mode::ALT_SCROLL).unwrap_or(false) {
                let k = if lines > 0 { key::Key::ArrowUp } else { key::Key::ArrowDown };
                for _ in 0..n {
                    self.key(k, Mods::empty(), None, None);
                }
            }
        } else {
            self.vt.scroll_viewport(ScrollViewport::Delta(-lines * 3));
        }
    }

    /// Whether the program asked for mouse events (htop, mc, vim, Claude Code...).
    pub fn mouse_tracking(&self) -> bool {
        self.vt.is_mouse_tracking().unwrap_or(false)
    }

    /// Reports a mouse event over cell (col, row) to the program, in the format and tracking
    /// mode it asked for (the encoder drops what that mode doesn't report, e.g. plain motion).
    pub fn mouse(&mut self, action: mouse::Action, button: Option<mouse::Button>, mods: Mods, col: u16, row: u16, any_pressed: bool) {
        let (cw, ch) = self.cell_px;
        let (Ok(mut enc), Ok(mut ev)) = (mouse::Encoder::new(), mouse::Event::new()) else { return };
        enc.set_options_from_terminal(&self.vt).set_any_button_pressed(any_pressed).set_size(mouse::EncoderSize {
            screen_width: self.size.1 as u32 * cw,
            screen_height: self.size.0 as u32 * ch,
            cell_width: cw,
            cell_height: ch,
            padding_top: 0,
            padding_bottom: 0,
            padding_right: 0,
            padding_left: 0,
        });
        ev.set_action(action).set_button(button).set_mods(mods).set_position(mouse::Position { x: (col as u32 * cw + cw / 2) as f32, y: (row as u32 * ch + ch / 2) as f32 });
        let mut out = Vec::new();
        let _ = enc.encode_to_vec(&ev, &mut out);
        if !out.is_empty() {
            self.write(&out);
        }
    }

    /// Closing the pane on purpose: its programs end, held or not.
    pub fn end(&mut self) {
        if let Some(c) = &mut self.held {
            c.end();
        }
    }

    /// A reattached pane whose programs should redraw for this window.
    pub fn nudge_redraw(&mut self) {
        if let Some(c) = &mut self.held {
            let (r, cl) = self.size;
            // Same-size resizes send no SIGWINCH, so step one column away and back.
            c.resize(r, cl.saturating_sub(1).max(2));
            c.resize(r, cl);
        }
    }

    pub fn reattached(&self) -> bool {
        self.held.as_ref().is_some_and(|c| c.reattached)
    }

    /// How the pane's process ended, once it has (ssh uses 255 for a lost connection).
    pub fn exit_code(&mut self) -> Option<u32> {
        self.child.as_mut()?.try_wait().ok().flatten().map(|s| s.exit_code())
    }

    pub fn scroll(&mut self, s: ScrollViewport) {
        self.vt.scroll_viewport(s);
    }

    /// Selection from viewport cell `a` to `b` (inclusive), or none.
    pub fn select(&mut self, a: Option<(u16, u32)>, b: (u16, u32)) {
        let pt = |(x, y): (u16, u32)| Point::Viewport(PointCoordinate { x, y });
        match a {
            None => {
                let _ = self.vt.set_selection(None);
            }
            Some(a) => {
                if let (Ok(ra), Ok(rb)) = (self.vt.grid_ref(pt(a)), self.vt.grid_ref(pt(b))) {
                    let sel = ghostty_vt::selection::Selection::new(ra, rb, false);
                    let _ = self.vt.set_selection(Some(&sel));
                }
            }
        }
    }

    /// Starts a mouse selection at viewport cell (x, y), `frac` of the way across it, the way
    /// Ghostty does: one click anchors a cell (nothing is selected until the pointer crosses 60%
    /// of a cell), two select the word and three the line, and dragging then grows the
    /// selection by that unit. `extend` (Shift) grows the current selection to the click.
    pub fn select_begin(&mut self, x: u16, y: u32, frac: f32, clicks: u32, extend: bool) {
        let here = Point::Viewport(PointCoordinate { x, y });
        if extend && clicks == 1 {
            // From the start of the current selection, which stays put.
            let start = self.vt.selection().ok().flatten().and_then(|sel| sel.to_ordered(&self.vt, Order::Forward).ok()).and_then(|sel| self.vt.point_from_grid_ref(&sel.start(), PointSpace::Screen).ok().flatten());
            if let Some(anchor) = start.and_then(|p| self.vt.track_grid_ref(Point::Screen(p)).ok()) {
                self.drag = Some(Drag { anchor, frac: 0.0, by: SelectBy::Cell });
                self.drag_to(x, y, frac, false);
                return;
            }
        }
        let Ok(anchor) = self.vt.track_grid_ref(here) else { return };
        let by = match clicks {
            1 => SelectBy::Cell,
            2 => SelectBy::Word,
            _ => SelectBy::Line,
        };
        match by {
            SelectBy::Cell => {
                let _ = self.vt.set_selection(None);
            }
            _ => {
                self.select_at(x, y, by == SelectBy::Line);
            }
        }
        self.drag = Some(Drag { anchor, frac, by });
    }

    /// Moves the end of a mouse selection to viewport cell (x, y); `rect` (Alt) selects a
    /// rectangle.
    pub fn drag_to(&mut self, x: u16, y: u32, frac: f32, rect: bool) {
        use ghostty_vt::selection::{SelectLineOptions, SelectWordBetweenOptions, Selection};
        let Some(d) = &self.drag else { return };
        let Ok(Some(ar)) = d.anchor.snapshot(&self.vt) else { return };
        let Ok(cr) = self.vt.grid_ref(Point::Viewport(PointCoordinate { x, y })) else { return };
        let (Ok(Some(a)), Ok(Some(c))) = (d.anchor.point(PointSpace::Screen), self.vt.point_from_grid_ref(&cr, PointSpace::Screen)) else { return };
        let cols = u64::from(self.size.1.max(1));
        let (ia, ic) = (u64::from(a.y) * cols + u64::from(a.x), u64::from(c.y) * cols + u64::from(c.x));
        let sel = match d.by {
            SelectBy::Cell if rect => Some(Selection::new(ar, cr, true)),
            SelectBy::Cell => {
                // Ghostty's rule: the anchor cell counts once the drag starts on its near side
                // of 60%, the pointer's cell once the pointer is past 60% of it.
                const EDGE: f32 = 0.6;
                let range = if ic == ia {
                    ((d.frac < EDGE) != (frac < EDGE)).then_some((ia, ia))
                } else if ic > ia {
                    let s = if d.frac < EDGE { ia } else { ia + 1 };
                    (if frac >= EDGE { Some(ic) } else { ic.checked_sub(1) }).filter(|e| *e >= s).map(|e| (s, e))
                } else {
                    let e = if d.frac >= EDGE { Some(ia) } else { ia.checked_sub(1) };
                    let s = if frac < EDGE { ic } else { ic + 1 };
                    e.filter(|e| *e >= s).map(|e| (s, e))
                };
                let Some((s, e)) = range else {
                    let _ = self.vt.set_selection(None);
                    return;
                };
                let at = |i: u64| self.vt.grid_ref(Point::Screen(PointCoordinate { x: (i % cols) as u16, y: (i / cols) as u32 })).ok();
                at(s).zip(at(e)).map(|(s, e)| Selection::new(s, e, false))
            }
            SelectBy::Word => {
                // The words nearest each end, looking toward the other end (as Ghostty does).
                let near_a = self.vt.select_word_between(SelectWordBetweenOptions::new(ar, cr)).ok().flatten();
                // Grid refs are used up by each call: fresh ones for the reverse search.
                let (Ok(Some(ar2)), Ok(cr2)) = (d.anchor.snapshot(&self.vt), self.vt.grid_ref(Point::Viewport(PointCoordinate { x, y }))) else { return };
                let near_c = self.vt.select_word_between(SelectWordBetweenOptions::new(cr2, ar2)).ok().flatten();
                match (near_a, near_c) {
                    (Some(wa), Some(wc)) => Some(if ic < ia { Selection::new(wc.start(), wa.end(), false) } else { Selection::new(wa.start(), wc.end(), false) }),
                    (Some(w), None) | (None, Some(w)) => Some(w),
                    (None, None) => None,
                }
            }
            SelectBy::Line => {
                let la = self.vt.select_line(SelectLineOptions::new(ar)).ok().flatten();
                let lc = self.vt.select_line(SelectLineOptions::new(cr)).ok().flatten();
                la.zip(lc).map(|(la, lc)| if ic < ia { Selection::new(lc.start(), la.end(), false) } else { Selection::new(la.start(), lc.end(), false) })
            }
        };
        if let Some(sel) = sel {
            let _ = self.vt.set_selection(Some(&sel));
        }
    }

    /// Ends a mouse selection; the text selected, if any.
    pub fn select_end(&mut self) -> Option<String> {
        self.drag.take().and_then(|_| self.selected_text())
    }

    /// Scrolls the history `lines` up (> 0) or down, as dragging a selection past the edge does.
    pub fn scroll_view(&mut self, lines: isize) {
        self.vt.scroll_viewport(ScrollViewport::Delta(-lines));
    }

    /// Selects the word (double click) or line (triple click) at viewport cell (x, y), the way
    /// Ghostty does. Returns the selected text, for copy-on-select.
    pub fn select_at(&mut self, x: u16, y: u32, line: bool) -> Option<String> {
        use ghostty_vt::selection::{SelectLineOptions, SelectWordOptions};
        let r = self.vt.grid_ref(Point::Viewport(PointCoordinate { x, y })).ok()?;
        let sel = if line { self.vt.select_line(SelectLineOptions::new(r)) } else { self.vt.select_word(SelectWordOptions::new(r)) };
        let sel = sel.ok()??;
        self.vt.set_selection(Some(&sel)).ok()?;
        self.selected_text()
    }

    /// The link at viewport cell (x, y): one a program marked (OSC 8), else a URL in the text.
    pub fn link_at(&self, x: u16, y: u32) -> Option<String> {
        let at = |col: u16| self.vt.grid_ref(Point::Viewport(PointCoordinate { x: col, y })).ok();
        let r = at(x)?;
        let mut buf = vec![0u8; 2048];
        let n = match r.hyperlink_uri(&mut buf) {
            Err(ghostty_vt::Error::OutOfSpace { required }) => {
                buf.resize(required, 0);
                r.hyperlink_uri(&mut buf).unwrap_or(0)
            }
            n => n.unwrap_or(0),
        };
        let link = if n > 0 {
            String::from_utf8_lossy(&buf[..n]).into_owned()
        } else {
            // shortcut: a URL wrapped onto the next row isn't joined; join wrapped rows if it matters.
            let (mut line, mut cols) = (Vec::new(), Vec::new());
            let mut g = ['\0'; 16];
            for c in 0..self.size.1 {
                let n = at(c).and_then(|r| r.graphemes(&mut g).ok()).unwrap_or(0);
                for ch in if n == 0 { &[' '][..] } else { &g[..n] } {
                    line.push(*ch);
                    cols.push(c);
                }
            }
            url_in(&line, cols.iter().position(|c| *c == x)?)?
        };
        openable(&link).then_some(link)
    }

    pub fn select_all(&mut self) {
        if let Ok(Some(sel)) = self.vt.select_all() {
            let _ = self.vt.set_selection(Some(&sel));
        }
    }

    pub fn selected_text(&self) -> Option<String> {
        let opts = ghostty_vt::selection::FormatOptions::new().with_trim(true).with_unwrap(true);
        let bytes = self.vt.format_selection_alloc(opts).ok()??;
        let s = String::from_utf8_lossy(&bytes).into_owned();
        (!s.is_empty()).then_some(s)
    }

    pub fn clear_screen(&mut self) {
        // Erase scrollback and screen, then let the shell redraw its prompt.
        self.vt.vt_write(b"\x1b[3J\x1b[2J\x1b[H");
        let _ = self.vt.events().count();
        let _ = self.writer.write_all(b"\x0c");
    }

    /// Finds `needle` across the screen and scrollback; `forward` picks the next match.
    /// Returns (selected index, total).
    pub fn find(&mut self, needle: &str, forward: Option<bool>) -> (Option<usize>, usize) {
        use ghostty_vt::search::Search;
        if needle.is_empty() {
            self.search = None;
            let _ = self.vt.set_selection(None);
            return (None, 0);
        }
        if self.search.is_none() {
            self.search = Search::new(&self.vt).ok();
        }
        let Some(search) = self.search.as_mut() else { return (None, 0) };
        if search.needle().ok().flatten() != Some(needle) {
            let _ = search.set_needle(&self.vt, Some(needle));
        }
        let _ = search.run(&self.vt);
        match forward {
            Some(true) => {
                let _ = search.select_prev(&self.vt); // older output is above: "next" walks upward
            }
            Some(false) => {
                let _ = search.select_next(&self.vt);
            }
            None => {}
        }
        let total = search.total_matches().unwrap_or(0);
        let idx = search.selected_index().ok().flatten();
        if let Ok(Some(m)) = search.selected_match(&self.vt) {
            let _ = self.vt.set_selection(Some(&m));
        }
        (idx, total)
    }

    /// A snapshot of the whole terminal (screen and history) for session restore.
    pub fn snapshot(&self) -> Option<Vec<u8>> {
        ghostty_vt::snapshot::encode(&self.vt).ok().map(|b| b.to_vec())
    }

    /// What to draw. `has_image` says which images the app already holds, so their pixels
    /// aren't converted and sent again.
    pub fn frame(&mut self, has_image: impl Fn((u32, u64)) -> bool) -> FrameView {
        let mut rows = Vec::new();
        let mut out = FrameView { images: Vec::new(), rows: Vec::new(), bg: RgbColor { r: 0, g: 0, b: 0 }, cursor: None, cursor_color: None };
        let Ok(snap) = self.render.update(&self.vt) else { return out };
        let colors = snap.colors().ok();
        let (dfg, dbg) = colors.as_ref().map(|c| (c.foreground, c.background)).unwrap_or((RgbColor { r: 220, g: 220, b: 220 }, out.bg));
        out.bg = dbg;
        out.cursor_color = colors.as_ref().and_then(|c| c.cursor);
        if let Ok(c) = snap.cursor() {
            if c.visible {
                if let Some(v) = c.viewport {
                    let block = matches!(c.visual_style, ghostty_vt::render::CursorVisualStyle::Block);
                    // On the second half of a wide character, the cursor covers all of it.
                    out.cursor = Some((v.x - u16::from(v.at_wide_tail && v.x > 0), v.y, block));
                }
            }
        }
        if let Ok(mut it) = self.rows_it.update(&snap) {
            while let Some(row) = it.next() {
                let mut line = Vec::new();
                if let Ok(mut cells) = self.cells_it.update(row) {
                    while let Some(c) = cells.next() {
                        let st = c.style().unwrap_or_default();
                        let mut text = String::new();
                        let _ = c.graphemes_utf8(&mut text);
                        let mut fg = c.fg_color().ok().flatten().unwrap_or(dfg);
                        let mut bg = c.bg_color().ok().flatten();
                        if st.inverse {
                            let f = fg;
                            fg = bg.unwrap_or(dbg);
                            bg = Some(f);
                        }
                        if st.faint {
                            fg = RgbColor { r: ((fg.r as u16 + dbg.r as u16) / 2) as u8, g: ((fg.g as u16 + dbg.g as u16) / 2) as u8, b: ((fg.b as u16 + dbg.b as u16) / 2) as u8 };
                        }
                        // Selected cells take the theme's selection colours, text included, as in
                        // Ghostty: whatever colour the text had, it stays readable.
                        if c.is_selected().unwrap_or(false) {
                            let (sb, sf) = self_sel();
                            bg = Some(sb);
                            fg = sf;
                        }
                        if st.invisible {
                            text.clear();
                        }
                        line.push(CellView {
                            text,
                            wide: c.raw_cell().and_then(|r| r.wide()).is_ok_and(|w| w == ghostty_vt::screen::CellWide::Wide),
                            fg,
                            bg,
                            bold: st.bold,
                            underline: !matches!(st.underline, ghostty_vt::style::Underline::None),
                            strike: st.strikethrough,
                        });
                    }
                }
                rows.push(line);
            }
        }
        // Kitty graphics placements in view.
        if let (Ok(mut it), Ok(gfx)) = (self.images_it.update(&snap), self.vt.kitty_graphics()) {
            use ghostty_vt::render::ImageLayer;
            while let Some(Ok(p)) = it.next() {
                let Some(img) = gfx.image(p.image_id) else { continue };
                let (w, h) = (img.width().unwrap_or(0), img.height().unwrap_or(0));
                if w == 0 || h == 0 {
                    continue;
                }
                let key = (p.image_id, p.image_generation);
                let pixels = if has_image(key) { None } else { to_rgba(&img, w as usize, h as usize).map(|px| (w as usize, h as usize, px)) };
                if pixels.is_none() && !has_image(key) {
                    continue; // still arriving, or a format we can't read
                }
                out.images.push(ImageView {
                    key,
                    pixels,
                    size: (w, h),
                    above_text: matches!(p.layer, ImageLayer::AboveText),
                    z: p.z,
                    col: p.viewport_col,
                    row: p.viewport_row,
                    offset: (p.cell_offset_x, p.cell_offset_y),
                    draw: (p.pixel_width, p.pixel_height),
                    source: (p.source_x, p.source_y, p.source_width, p.source_height),
                });
            }
            out.images.sort_by_key(|i| (i.above_text, i.z));
        }
        let _ = snap.clean();
        out.rows = rows;
        out
    }

    pub fn cwd(&self) -> String {
        if self.remote {
            // Only what the remote shell reported (OSC 7); "~" means its home directory.
            return self.pwd.clone().unwrap_or_else(|| "~".into());
        }
        // The shell's real directory is the most reliable source on Linux.
        if let Some(pid) = self.child.as_ref().and_then(|c| c.process_id()).or(self.held.as_ref().and_then(|c| c.pid)) {
            if let Ok(p) = std::fs::read_link(format!("/proc/{pid}/cwd")) {
                return p.to_string_lossy().into_owned();
            }
        }
        self.pwd.clone().unwrap_or_else(|| self.start_cwd.clone())
    }

    pub fn display_title(&self) -> String {
        if let Some(l) = &self.label {
            return l.clone();
        }
        if !self.title.trim().is_empty() {
            return self.title.clone();
        }
        std::path::Path::new(&self.shell).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
    }

    /// Clears a resume record whose owner exited while the terminal keeps running.
    pub fn check_resume_owner(&mut self) {
        if !self.exited && self.resume.as_ref().is_some_and(|r| !resume::owner_alive(r)) {
            self.resume = None;
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum SelectBy {
    Cell,
    Word,
    Line,
}

struct Drag {
    /// Where the selection started; follows the text as it scrolls.
    anchor: ghostty_vt::screen::TrackedGridRef,
    /// How far across the anchor cell the click was (0..1).
    frac: f32,
    by: SelectBy,
}

thread_local! {
    /// Selection background and text colours of the current theme.
    static SEL: std::cell::Cell<(RgbColor, RgbColor)> = const { std::cell::Cell::new((RgbColor { r: 60, g: 80, b: 110 }, RgbColor { r: 240, g: 240, b: 240 })) };
}
/// Turns on what image programs use: PNG data (decoded with the png crate) and the temporary
/// file and shared memory media that `kitten icat` prefers. Reading arbitrary files stays off.
fn enable_images(vt: &mut Terminal) {
    let _ = vt.set_kitty_image_temp_file_dir(Some(&std::env::temp_dir().to_string_lossy()));
    let _ = vt.set_kitty_image_from_shared_mem_allowed(true);
}

/// Installs the PNG decoder for the Kitty graphics protocol (once per thread).
pub fn install_png_decoder() {
    let _ = ghostty_vt::kitty::graphics::set_png_decoder(Some(Box::new(ghostty_vt::kitty::graphics::RustPngDecoder::new())));
}

/// An image's pixels as RGBA, whatever format it was stored in.
fn to_rgba(img: &ghostty_vt::kitty::graphics::Image<'_>, w: usize, h: usize) -> Option<Vec<u8>> {
    use ghostty_vt::kitty::graphics::ImageFormat as F;
    let data = img.data().ok()?;
    let n = w * h;
    let out: Vec<u8> = match img.format().ok()? {
        F::Rgba | F::Png if data.len() >= n * 4 => data[..n * 4].to_vec(),
        F::Rgb if data.len() >= n * 3 => data[..n * 3].chunks(3).flat_map(|c| [c[0], c[1], c[2], 255]).collect(),
        F::GrayAlpha if data.len() >= n * 2 => data[..n * 2].chunks(2).flat_map(|c| [c[0], c[0], c[0], c[1]]).collect(),
        F::Gray if data.len() >= n => data[..n].iter().flat_map(|&g| [g, g, g, 255]).collect(),
        _ => return None,
    };
    Some(out)
}

/// Only what a browser or mail program handles; nothing that could run a local file.
pub fn openable(url: &str) -> bool {
    let scheme = url.split(':').next().unwrap_or_default().to_ascii_lowercase();
    matches!(scheme.as_str(), "http" | "https" | "mailto" | "ftp")
}

/// The URL in `line` that covers character `at`, without trailing punctuation.
fn url_in(line: &[char], at: usize) -> Option<String> {
    let text: String = line.iter().collect();
    let stop = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`' | '|');
    for scheme in ["https://", "http://", "ftp://", "mailto:"] {
        for (byte, _) in text.match_indices(scheme) {
            let start = text[..byte].chars().count();
            let mut end = start + line[start..].iter().take_while(|c| !stop(**c)).count();
            // Trailing sentence punctuation, and a closing bracket the URL didn't open.
            while end > start {
                let c = line[end - 1];
                let open = match c { ')' => '(', ']' => '[', _ => '\0' };
                let unbalanced = open != '\0' && line[start..end].iter().filter(|x| **x == open).count() < line[start..end].iter().filter(|x| **x == c).count();
                if matches!(c, '.' | ',' | ';' | ':' | '!' | '?') || unbalanced {
                    end -= 1;
                } else {
                    break;
                }
            }
            if (start..end).contains(&at) && end - start > scheme.len() {
                return Some(line[start..end].iter().collect());
            }
        }
    }
    None
}

fn human(secs: f64) -> String {
    let s = secs.round() as u64;
    if s < 60 { format!("{s}s") } else if s < 3600 { format!("{}m {}s", s / 60, s % 60) } else { format!("{}h {}m", s / 3600, s % 3600 / 60) }
}

fn self_sel() -> (RgbColor, RgbColor) {
    SEL.with(|c| c.get())
}

fn apply_theme(vt: &mut Terminal, theme: &Theme) {
    let mut pal = [RgbColor { r: 0, g: 0, b: 0 }; 256];
    for (i, p) in pal.iter_mut().enumerate() {
        *p = rgb(theme.indexed(i as u8));
    }
    let _ = vt.set_default_color_palette(Some(Palette(pal)));
    let _ = vt.set_default_fg_color(Some(rgb(theme.fg)));
    let _ = vt.set_default_bg_color(Some(rgb(theme.bg)));
    let _ = vt.set_default_cursor_color(Some(rgb(theme.cursor)));
    SEL.with(|c| c.set((rgb(theme.sel_bg), rgb(theme.sel_fg))));
}

impl Drop for Term {
    fn drop(&mut self) {
        if let Some(io) = &mut self.rex {
            io.conn.close(); // the block keeps running on its server
        }
        // A held pane only detaches: its keeper keeps the programs running.
        if let Some(c) = &mut self.child {
            let _ = c.kill();
        }
    }
}

/// egui's key (physical position) as libghostty's key, plus the character it types unshifted.
pub fn map_key(k: egui::Key) -> Option<(key::Key, Option<char>)> {
    use egui::Key as E;
    use key::Key as G;
    let letter = |g: G, c: char| Some((g, Some(c)));
    Some((match k {
        E::A => return letter(G::A, 'a'),
        E::B => return letter(G::B, 'b'),
        E::C => return letter(G::C, 'c'),
        E::D => return letter(G::D, 'd'),
        E::E => return letter(G::E, 'e'),
        E::F => return letter(G::F, 'f'),
        E::G => return letter(G::G, 'g'),
        E::H => return letter(G::H, 'h'),
        E::I => return letter(G::I, 'i'),
        E::J => return letter(G::J, 'j'),
        E::K => return letter(G::K, 'k'),
        E::L => return letter(G::L, 'l'),
        E::M => return letter(G::M, 'm'),
        E::N => return letter(G::N, 'n'),
        E::O => return letter(G::O, 'o'),
        E::P => return letter(G::P, 'p'),
        E::Q => return letter(G::Q, 'q'),
        E::R => return letter(G::R, 'r'),
        E::S => return letter(G::S, 's'),
        E::T => return letter(G::T, 't'),
        E::U => return letter(G::U, 'u'),
        E::V => return letter(G::V, 'v'),
        E::W => return letter(G::W, 'w'),
        E::X => return letter(G::X, 'x'),
        E::Y => return letter(G::Y, 'y'),
        E::Z => return letter(G::Z, 'z'),
        E::Num0 => return letter(G::Digit0, '0'),
        E::Num1 => return letter(G::Digit1, '1'),
        E::Num2 => return letter(G::Digit2, '2'),
        E::Num3 => return letter(G::Digit3, '3'),
        E::Num4 => return letter(G::Digit4, '4'),
        E::Num5 => return letter(G::Digit5, '5'),
        E::Num6 => return letter(G::Digit6, '6'),
        E::Num7 => return letter(G::Digit7, '7'),
        E::Num8 => return letter(G::Digit8, '8'),
        E::Num9 => return letter(G::Digit9, '9'),
        E::Minus => return letter(G::Minus, '-'),
        E::Equals => return letter(G::Equal, '='),
        E::Comma => return letter(G::Comma, ','),
        E::Period => return letter(G::Period, '.'),
        E::Slash => return letter(G::Slash, '/'),
        E::Backslash => return letter(G::Backslash, '\\'),
        E::Semicolon => return letter(G::Semicolon, ';'),
        E::Quote => return letter(G::Quote, '\''),
        E::OpenBracket => return letter(G::BracketLeft, '['),
        E::CloseBracket => return letter(G::BracketRight, ']'),
        E::Backtick => return letter(G::Backquote, '`'),
        E::Space => return letter(G::Space, ' '),
        E::Enter => G::Enter,
        E::Tab => G::Tab,
        E::Backspace => G::Backspace,
        E::Escape => G::Escape,
        E::Insert => G::Insert,
        E::Delete => G::Delete,
        E::Home => G::Home,
        E::End => G::End,
        E::PageUp => G::PageUp,
        E::PageDown => G::PageDown,
        E::ArrowUp => G::ArrowUp,
        E::ArrowDown => G::ArrowDown,
        E::ArrowLeft => G::ArrowLeft,
        E::ArrowRight => G::ArrowRight,
        E::F1 => G::F1,
        E::F2 => G::F2,
        E::F3 => G::F3,
        E::F4 => G::F4,
        E::F5 => G::F5,
        E::F6 => G::F6,
        E::F7 => G::F7,
        E::F8 => G::F8,
        E::F9 => G::F9,
        E::F10 => G::F10,
        E::F11 => G::F11,
        E::F12 => G::F12,
        _ => return None,
    }, None))
}

pub fn mods(m: egui::Modifiers) -> Mods {
    let mut out = Mods::empty();
    if m.shift {
        out |= Mods::SHIFT;
    }
    if m.ctrl {
        out |= Mods::CTRL;
    }
    if m.alt {
        out |= Mods::ALT;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scanner_finds_sequences() {
        let mut s = Scanner::default();
        let mut out = Vec::new();
        s.feed(b"hi\x1b]7501;state=working\x1b\\x\x1b]133;A\x07\x1bc", &mut out);
        assert!(matches!(&out[0], Found::Status(b) if b == "state=working"));
        assert!(matches!(out[1], Found::PromptStart));
        assert!(matches!(out[2], Found::FullReset));
        let mut out = Vec::new();
        s.feed(b"\x1b]7501;sta", &mut out);
        s.feed(b"te=done\x07", &mut out);
        assert!(matches!(&out[0], Found::Status(b) if b == "state=done"));
    }

    #[test]
    fn ghostty_key_encoding() {
        let vt = Terminal::new(TerminalOptions { cols: 20, rows: 5, max_scrollback: 1000 }).unwrap();
        let mut enc = key::Encoder::new().unwrap();
        enc.set_alt_esc_prefix(true).set_options_from_terminal(&vt);
        let mut enc_one = |k, m, t: Option<&str>, u: Option<char>| {
            let mut ev = key::Event::new().unwrap();
            ev.set_action(key::Action::Press).set_key(k).set_mods(m).set_utf8(t);
            if let Some(c) = u {
                ev.set_unshifted_codepoint(c);
            }
            let mut v = Vec::new();
            enc.encode_to_vec(&ev, &mut v).unwrap();
            v
        };
        assert_eq!(enc_one(key::Key::C, Mods::CTRL, None, Some('c')), b"\x03");
        assert_eq!(enc_one(key::Key::Enter, Mods::empty(), None, None), b"\r");
        assert_eq!(enc_one(key::Key::ArrowUp, Mods::empty(), None, None), b"\x1b[A");
        assert_eq!(enc_one(key::Key::B, Mods::ALT, Some("b"), Some('b')), b"\x1bb");
    }

    #[test]
    fn snapshot_round_trip() {
        let mut vt = Terminal::new(TerminalOptions { cols: 20, rows: 3, max_scrollback: 100_000 }).unwrap();
        vt.vt_write(b"hello");
        let bytes = ghostty_vt::snapshot::encode(&vt).unwrap();
        let back = ghostty_vt::snapshot::Decoder::from_slice(&bytes).decode().unwrap();
        assert_eq!(back.cursor_x().unwrap(), 5);
    }
}

#[cfg(test)]
mod wheel_tests {
    use super::*;

    #[test]
    fn word_and_line_selection() {
        use ghostty_vt::selection::{FormatOptions, SelectLineOptions, SelectWordOptions};
        let vt = Terminal::new(TerminalOptions { cols: 40, rows: 3, max_scrollback: 1000 }).unwrap();
        let mut vt = vt;
        vt.vt_write(b"cargo build --release");
        let text = |vt: &Terminal| String::from_utf8_lossy(&vt.format_selection_alloc(FormatOptions::new().with_trim(true)).unwrap().unwrap()).into_owned();
        let at = |x| vt.grid_ref(Point::Viewport(PointCoordinate { x, y: 0 })).unwrap();
        let w = vt.select_word(SelectWordOptions::new(at(8))).unwrap().unwrap();
        vt.set_selection(Some(&w)).unwrap();
        assert_eq!(text(&vt), "build");
        let l = vt.select_line(SelectLineOptions::new(at(8))).unwrap().unwrap();
        vt.set_selection(Some(&l)).unwrap();
        assert_eq!(text(&vt), "cargo build --release");
    }

    #[test]
    fn restart_resets_kitty_keyboard() {
        let mut vt = Terminal::new(TerminalOptions { cols: 80, rows: 24, max_scrollback: 1000 }).unwrap();
        vt.vt_write(b"\x1b[>11u\x1b[?1000h\x1b[?2004h"); // what a program like Claude leaves on
        let bytes = ghostty_vt::snapshot::encode(&vt).unwrap();
        let mut back = ghostty_vt::snapshot::Decoder::from_slice(&bytes).decode().unwrap();
        assert!(!back.kitty_keyboard_flags().unwrap().is_empty());
        back.vt_write(INPUT_MODES_RESET);
        assert!(back.kitty_keyboard_flags().unwrap().is_empty());
        assert!(!back.is_mouse_tracking().unwrap());
        assert!(!back.mode(Mode::BRACKETED_PASTE).unwrap());
        let mut enc = key::Encoder::new().unwrap();
        enc.set_options_from_terminal(&back);
        let mut ev = key::Event::new().unwrap();
        ev.set_action(key::Action::Press).set_key(key::Key::W).set_mods(Mods::CTRL).set_unshifted_codepoint('w');
        let mut out = Vec::new();
        enc.encode_to_vec(&ev, &mut out).unwrap();
        assert_eq!(out, b"\x17"); // Ctrl+W deletes the last word again
    }

    #[test]
    fn wheel_encodes_sgr_when_program_tracks_mouse() {
        let mut vt = Terminal::new(TerminalOptions { cols: 80, rows: 24, max_scrollback: 1000 }).unwrap();
        vt.vt_write(b"\x1b[?1000h\x1b[?1006h"); // what TUIs send: mouse tracking, SGR format
        assert!(vt.is_mouse_tracking().unwrap());
        let mut enc = ghostty_vt::mouse::Encoder::new().unwrap();
        enc.set_options_from_terminal(&vt).set_size(ghostty_vt::mouse::EncoderSize {
            screen_width: 800, screen_height: 480, cell_width: 10, cell_height: 20,
            padding_top: 0, padding_bottom: 0, padding_right: 0, padding_left: 0,
        });
        let mut ev = ghostty_vt::mouse::Event::new().unwrap();
        ev.set_action(ghostty_vt::mouse::Action::Press).set_button(Some(ghostty_vt::mouse::Button::Four)).set_position(ghostty_vt::mouse::Position { x: 15.0, y: 30.0 });
        let mut out = Vec::new();
        enc.encode_to_vec(&ev, &mut out).unwrap();
        assert_eq!(out, b"\x1b[<64;2;2M"); // wheel up at column 2, row 2
    }
}

#[cfg(test)]
mod activity_and_image_tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn command_marks() {
        let mut s = Scanner::default();
        let mut out = Vec::new();
        s.feed(b"\x1b]133;C\x07ls\x1b]133;D;2\x07\x1b]133;D\x07", &mut out);
        assert!(matches!(out[0], Found::CommandStart));
        assert!(matches!(out[1], Found::CommandEnd(Some(2))));
        assert!(matches!(out[2], Found::CommandEnd(None)));
    }

    fn placements(vt: &Terminal) -> Vec<(u32, usize, ghostty_vt::kitty::graphics::ImageFormat)> {
        let mut rs = RenderState::new().unwrap();
        let mut it = ghostty_vt::render::ImageIterator::new().unwrap();
        let snap = rs.update(vt).unwrap();
        let gfx = vt.kitty_graphics().unwrap();
        let mut out = Vec::new();
        let mut iter = it.update(&snap).unwrap();
        while let Some(Ok(p)) = iter.next() {
            let img = gfx.image(p.image_id).unwrap();
            out.push((p.image_id, img.data().unwrap().len(), img.format().unwrap()));
        }
        out
    }

    #[test]
    fn kitty_images_are_placed() {
        let mut vt = Terminal::new(TerminalOptions { cols: 40, rows: 10, max_scrollback: 1000 }).unwrap();
        vt.resize(40, 10, 8, 16).unwrap();
        enable_images(&mut vt);
        // A 2x2 RGBA image sent and shown at the cursor (a=T), as `kitten icat` does.
        let px = base64::engine::general_purpose::STANDARD.encode([255u8; 16]);
        vt.vt_write(format!("\x1b_Gf=32,s=2,v=2,a=T,i=7;{px}\x1b\\").as_bytes());
        let p = placements(&vt);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].0, 7);
        assert_eq!(p[0].1, 16);
        // PNG (f=100) is decoded with the png crate.
        install_png_decoder();
        let mut png = Vec::new();
        image::write_buffer_with_format(&mut std::io::Cursor::new(&mut png), &[10u8; 16], 2, 2, image::ColorType::Rgba8, image::ImageFormat::Png).unwrap();
        let b = base64::engine::general_purpose::STANDARD.encode(&png);
        vt.vt_write(format!("\x1b_Gf=100,a=T,i=8;{b}\x1b\\").as_bytes());
        let p = placements(&vt);
        let png_img = p.iter().find(|x| x.0 == 8).expect("png placed");
        assert_eq!(png_img.1, 16, "decoded to 2x2 RGBA");
    }

    #[test]
    fn kitty_image_from_temp_file() {
        let mut vt = Terminal::new(TerminalOptions { cols: 40, rows: 10, max_scrollback: 1000 }).unwrap();
        vt.resize(40, 10, 8, 16).unwrap();
        enable_images(&mut vt);
        install_png_decoder();
        // What `kitten icat` does: a PNG in a temporary file, shown over 16x7 cells.
        let f = std::env::temp_dir().join(format!("tty-graphics-protocol-test-{}.png", std::process::id()));
        std::fs::write(&f, include_bytes!("../assets/kinglet.png")).unwrap();
        let path = base64::engine::general_purpose::STANDARD.encode(f.to_string_lossy().as_bytes());
        vt.vt_write(format!("\x1b_Gf=100,a=T,t=t,c=16,r=7;{path}\x1b\\").as_bytes());
        let p = placements(&vt);
        assert_eq!(p.len(), 1, "placed");
        assert!(p[0].1 > 0, "decoded");
        assert!(!f.exists(), "temporary file removed after reading");
    }

    #[test]
    fn kitty_image_through_a_pane() {
        install_png_decoder();
        let theme = crate::theme::all().remove(0);
        let f = std::env::temp_dir().join(format!("tty-graphics-protocol-pane-{}.png", std::process::id()));
        std::fs::write(&f, include_bytes!("../assets/kinglet.png")).unwrap();
        let path = base64::engine::general_purpose::STANDARD.encode(f.to_string_lossy().as_bytes());
        let cmd = format!("printf '\\033_Gf=100,a=T,t=t,c=16,r=7;{path}\\033\\\\'; sleep 2");
        let mut t = Term::spawn(Spawn { id: 1, cwd: "/", rows: 24, cols: 80, command: Some(&cmd), ssh: None, hold: false, snapshot: None, resume: None, theme: &theme, ctx: egui::Context::default() }).unwrap();
        let start = std::time::Instant::now();
        let mut n = 0;
        while start.elapsed() < std::time::Duration::from_secs(3) && n == 0 {
            t.pump(start.elapsed().as_secs_f64());
            n = t.frame(|_| false).images.len();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(n, 1, "the pane shows the image");
    }

    #[test]
    fn clicks_reach_a_program_that_tracks_the_mouse() {
        let theme = crate::theme::all().remove(0);
        // Turns on mouse tracking in SGR format, then shows what it reads.
        let cmd = r"printf '\033[?1000h\033[?1006h'; stty raw -echo; head -c 18 | cat -v; sleep 2";
        let mut t = Term::spawn(Spawn { id: 1, cwd: "/", rows: 24, cols: 80, command: Some(cmd), ssh: None, hold: false, snapshot: None, resume: None, theme: &theme, ctx: egui::Context::default() }).unwrap();
        let start = std::time::Instant::now();
        let screen = |t: &mut Term| t.frame(|_| false).rows.iter().map(|r| r.iter().map(|c| c.text.as_str()).collect::<String>()).collect::<Vec<_>>().join("\n");
        let mut sent = false;
        while start.elapsed() < std::time::Duration::from_secs(4) {
            t.pump(start.elapsed().as_secs_f64());
            if !sent && t.mouse_tracking() {
                std::thread::sleep(std::time::Duration::from_millis(200)); // stty has run
                t.mouse(mouse::Action::Press, Some(mouse::Button::Left), Mods::empty(), 2, 1, true);
                t.mouse(mouse::Action::Release, Some(mouse::Button::Left), Mods::empty(), 2, 1, false);
                sent = true;
            }
            if screen(&mut t).contains("^[[<0;3;2M^[[<0;3;2m") {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!("program saw: {}", screen(&mut t));
    }

    #[test]
    fn links_are_found_where_clicked() {
        let l = |s: &str, at: usize| url_in(&s.chars().collect::<Vec<_>>(), at);
        let s = "see https://example.com/a_(b). now";
        assert_eq!(l(s, 10).as_deref(), Some("https://example.com/a_(b)"));
        assert_eq!(l(s, 2), None);
        assert_eq!(l("(https://x.io/y) ok", 5).as_deref(), Some("https://x.io/y"));
        assert_eq!(l("mail mailto:a@b.c.", 8).as_deref(), Some("mailto:a@b.c"));
        // A link a program marked with OSC 8, and a plain URL on screen.
        let mut vt = Terminal::new(TerminalOptions { cols: 40, rows: 5, max_scrollback: 100 }).unwrap();
        vt.vt_write(b"\x1b]8;;https://kinglet.example/\x1b\\docs\x1b]8;;\x1b\\ and http://plain.example/x\r\n");
        let theme = crate::theme::all().remove(0);
        let mut t = Term::spawn(Spawn { id: 1, cwd: "/", rows: 5, cols: 40, command: Some("sleep 1"), ssh: None, hold: false, snapshot: None, resume: None, theme: &theme, ctx: egui::Context::default() }).unwrap();
        t.vt = vt;
        assert_eq!(t.link_at(1, 0).as_deref(), Some("https://kinglet.example/"));
        assert_eq!(t.link_at(15, 0).as_deref(), Some("http://plain.example/x"));
        assert_eq!(t.link_at(5, 0), None);
    }

    #[test]
    fn programs_can_copy_to_the_clipboard() {
        let theme = crate::theme::all().remove(0);
        // "hello kinglet", as Claude Code and `printf '\e]52;c;…'` send it.
        let cmd = r"printf '\033]52;c;aGVsbG8ga2luZ2xldA==\007'; sleep 1";
        let mut t = Term::spawn(Spawn { id: 1, cwd: "/", rows: 24, cols: 80, command: Some(cmd), ssh: None, hold: false, snapshot: None, resume: None, theme: &theme, ctx: egui::Context::default() }).unwrap();
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(3) && t.clipboard.is_none() {
            t.pump(start.elapsed().as_secs_f64());
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(t.clipboard.as_deref(), Some("hello kinglet"));
    }

    #[test]
    fn selected_text_takes_the_selection_colours() {
        let theme = crate::theme::all().remove(0);
        let mut t = Term::spawn(Spawn { id: 1, cwd: "/", rows: 5, cols: 20, command: Some("sleep 2"), ssh: None, hold: false, snapshot: None, resume: None, theme: &theme, ctx: egui::Context::default() }).unwrap();
        // Text in a colour close to the selection background (blue).
        t.vt.vt_write(b"\x1b[34mblue text\x1b[0m plain");
        t.select_begin(0, 0, 0.2, 1, false);
        t.drag_to(14, 0, 0.9, false);
        let f = t.frame(|_| false);
        let c32 = |c: RgbColor| egui::Color32::from_rgb(c.r, c.g, c.b);
        for cell in &f.rows[0][..15] {
            assert_eq!(c32(cell.fg), theme.sel_fg, "selected text uses the selection text colour");
            assert_eq!(cell.bg.map(c32), Some(theme.sel_bg));
        }
        assert_ne!(f.rows[0][16].bg.map(c32), Some(theme.sel_bg), "unselected cells keep theirs");
    }

    #[test]
    fn wide_characters_take_two_cells() {
        let theme = crate::theme::all().remove(0);
        let mut t = Term::spawn(Spawn { id: 1, cwd: "/", rows: 5, cols: 20, command: Some("sleep 2"), ssh: None, hold: false, snapshot: None, resume: None, theme: &theme, ctx: egui::Context::default() }).unwrap();
        t.vt.vt_write("日本a\x1b[1;4H".as_bytes()); // the cursor ends on the second half of 本
        let f = t.frame(|_| false);
        let cells: Vec<(&str, bool)> = f.rows[0][..5].iter().map(|c| (c.text.as_str(), c.wide)).collect();
        assert_eq!(cells, [("日", true), ("", false), ("本", true), ("", false), ("a", false)]);
        assert_eq!(f.cursor.map(|c| c.0), Some(2), "the cursor covers the whole character");
        t.select_begin(0, 0, 0.5, 3, false);
        assert_eq!(t.select_end().as_deref(), Some("日本a"), "copied without gaps");
    }

    #[test]
    fn wrapped_lines_copy_as_one() {
        let theme = crate::theme::all().remove(0);
        let mut t = Term::spawn(Spawn { id: 1, cwd: "/", rows: 5, cols: 10, command: Some("sleep 2"), ssh: None, hold: false, snapshot: None, resume: None, theme: &theme, ctx: egui::Context::default() }).unwrap();
        let mut vt = Terminal::new(TerminalOptions { cols: 10, rows: 5, max_scrollback: 1000 }).unwrap();
        // 25 characters on a 10-column screen: one line, shown on three rows.
        vt.vt_write(b"abcdefghijklmnopqrstuvwxy\r\nnext");
        t.vt = vt;
        t.size = (5, 10);
        t.select_begin(3, 1, 0.5, 3, false);
        assert_eq!(t.select_end().as_deref(), Some("abcdefghijklmnopqrstuvwxy"), "triple click: the whole line, as one");
        t.select_begin(2, 0, 0.2, 1, false);
        t.drag_to(4, 2, 0.7, false);
        assert_eq!(t.select_end().as_deref(), Some("cdefghijklmnopqrstuvwxy"), "a drag across the wrap: no line break");
        t.select_begin(3, 1, 0.5, 3, false);
        t.drag_to(1, 3, 0.5, false);
        assert_eq!(t.select_end().as_deref(), Some("abcdefghijklmnopqrstuvwxy\nnext"), "real line breaks stay");
    }

    #[test]
    fn selection_works_like_ghostty() {
        let theme = crate::theme::all().remove(0);
        let mut t = Term::spawn(Spawn { id: 1, cwd: "/", rows: 5, cols: 40, command: Some("sleep 2"), ssh: None, hold: false, snapshot: None, resume: None, theme: &theme, ctx: egui::Context::default() }).unwrap();
        let mut vt = Terminal::new(TerminalOptions { cols: 40, rows: 5, max_scrollback: 1000 }).unwrap();
        vt.vt_write(b"hello world foo\r\nsecond line here");
        t.vt = vt;
        t.size = (5, 40);
        let mut pick = |from: (u16, u32, f32, u32, bool), to: (u16, u32, f32, bool)| {
            t.select_begin(from.0, from.1, from.2, from.3, from.4);
            t.drag_to(to.0, to.1, to.2, to.3);
            t.select_end()
        };
        // Cells: the anchor counts when the drag starts before 60% of it, the end past 60%.
        assert_eq!(pick((1, 0, 0.2, 1, false), (3, 0, 0.7, false)).as_deref(), Some("ell"));
        assert_eq!(pick((1, 0, 0.8, 1, false), (3, 0, 0.3, false)).as_deref(), Some("l"));
        assert_eq!(pick((1, 0, 0.2, 1, false), (1, 0, 0.4, false)), None, "not across the threshold yet");
        assert_eq!(pick((1, 0, 0.2, 1, false), (1, 0, 0.7, false)).as_deref(), Some("e"));
        assert_eq!(pick((4, 0, 0.2, 1, false), (1, 0, 0.7, false)).as_deref(), Some("ll"), "backwards");
        // Double click, then drag: whole words.
        assert_eq!(pick((1, 0, 0.5, 2, false), (13, 0, 0.5, false)).as_deref(), Some("hello world foo"));
        assert_eq!(pick((13, 0, 0.5, 2, false), (7, 0, 0.5, false)).as_deref(), Some("world foo"), "backwards by words");
        // Triple click, then drag: whole lines.
        assert_eq!(pick((5, 1, 0.5, 3, false), (2, 0, 0.5, false)).as_deref(), Some("hello world foo\nsecond line here"));
        // Alt: a rectangle.
        assert_eq!(pick((0, 0, 0.5, 1, false), (2, 1, 0.5, true)).as_deref(), Some("hel\nsec"));
        // Shift+click grows the current selection.
        pick((0, 0, 0.2, 1, false), (4, 0, 0.7, false));
        assert_eq!(pick((10, 0, 0.7, 1, true), (10, 0, 0.7, false)).as_deref(), Some("hello world"));
    }

    #[test]
    fn progress_and_notifications_show_as_activity() {
        let theme = crate::theme::all().remove(0);
        let cmd = r"printf '\033]9;4;1;40\007'; sleep 0.3; printf '\033]9;Build finished\007'; sleep 2";
        let mut t = Term::spawn(Spawn { id: 1, cwd: "/", rows: 24, cols: 80, command: Some(cmd), ssh: None, hold: false, snapshot: None, resume: None, theme: &theme, ctx: egui::Context::default() }).unwrap();
        let start = std::time::Instant::now();
        let mut saw_progress = false;
        let mut saw_note = false;
        while start.elapsed() < std::time::Duration::from_secs(4) && !(saw_progress && saw_note) {
            t.pump(start.elapsed().as_secs_f64());
            if let Some(r) = t.status.map.get("") {
                saw_progress |= r.state == status::State::Working && r.progress == Some(40);
            }
            if let Some(r) = t.status.map.get("notification") {
                saw_note |= r.state == status::State::Done && r.msg.as_deref() == Some("Build finished");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(saw_progress, "OSC 9;4 progress became a working record");
        assert!(saw_note, "a notification became a done record");
    }
}
