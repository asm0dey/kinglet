//! A client of the Rex server, speaking the protocol the server documents at /llms.txt
//! (API revision 31): a control WebSocket at /api/control (subprotocol rex.control.v1, JSON
//! hello/welcome/request/response/event) and one data WebSocket per terminal at /api/data
//! (subprotocol rex.data.terminal.v1, binary HELLO/WELCOME/REJECT, then the stream: a Ghostty
//! snapshot followed by the program's output with `ESC _ rex1;<nonce>;<json> ESC \` messages).
//!
//! Transport: a local server's Unix socket ($XDG_RUNTIME_DIR/rex/server.sock), or
//! `ssh HOST rex __internal dial-stdio`, which is how the official client reaches a host.

use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};

pub const API_REVISION: u64 = 31;
pub const TERMINAL_FLAVOR: &str = "com.superlogical.terminal.shell";
pub const TERMINAL_CREATOR: &str = "com.superlogical.terminal";

/// Where a server is.
#[derive(Clone, Debug, PartialEq)]
pub enum Target {
    Local(std::path::PathBuf),
    /// An ssh address or alias, as ssh::parse accepts it.
    Ssh(String),
}

impl Target {
    pub fn local() -> Option<Target> {
        let p = std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?).join("rex/server.sock");
        p.exists().then_some(Target::Local(p))
    }
}

type Reader = Box<dyn Read + Send>;
type Writer = Box<dyn Write + Send>;

struct Stream {
    r: Reader,
    w: Writer,
    child: Option<std::process::Child>,
}

fn open(target: &Target) -> std::io::Result<Stream> {
    match target {
        Target::Local(p) => {
            let s = std::os::unix::net::UnixStream::connect(p)?;
            Ok(Stream { r: Box::new(s.try_clone()?), w: Box::new(s), child: None })
        }
        Target::Ssh(addr) => {
            let argv = crate::ssh::rex_argv(addr).ok_or_else(|| std::io::Error::other(format!("“{addr}” isn't an SSH address")))?;
            let mut child = std::process::Command::new(&argv[0])
                .args(&argv[1..])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()?;
            let r = child.stdout.take().unwrap();
            let w = child.stdin.take().unwrap();
            Ok(Stream { r: Box::new(r), w: Box::new(w), child: Some(child) })
        }
    }
}

// ---------- minimal WebSocket client (RFC 6455, no extensions) ----------

fn ws_frame(op: u8, data: &[u8]) -> Vec<u8> {
    let mut mask = [0u8; 4];
    let _ = getrandom::fill(&mut mask);
    let mut v = vec![0x80 | op];
    let n = data.len();
    if n < 126 {
        v.push(0x80 | n as u8);
    } else if n < 65536 {
        v.push(0x80 | 126);
        v.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        v.push(0x80 | 127);
        v.extend_from_slice(&(n as u64).to_be_bytes());
    }
    v.extend_from_slice(&mask);
    v.extend(data.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    v
}

#[derive(Clone)]
struct WsWriter(Arc<Mutex<Writer>>);

impl WsWriter {
    fn send(&self, op: u8, data: &[u8]) -> std::io::Result<()> {
        let mut w = self.0.lock().unwrap();
        w.write_all(&ws_frame(op, data))?;
        w.flush()
    }
}

enum Msg {
    Text(String),
    Binary(Vec<u8>),
    Close(u16, String),
}

struct WsReader {
    r: Reader,
    w: WsWriter,
}

impl WsReader {
    fn read_exact(&mut self, n: usize) -> std::io::Result<Vec<u8>> {
        let mut b = vec![0u8; n];
        self.r.read_exact(&mut b)?;
        Ok(b)
    }

    /// The next whole message; answers pings itself.
    fn next(&mut self) -> std::io::Result<Msg> {
        let mut buf = Vec::new();
        let mut kind = 0u8;
        loop {
            let h = self.read_exact(2)?;
            let (fin, op) = (h[0] & 0x80 != 0, h[0] & 0x0f);
            let mut len = (h[1] & 0x7f) as u64;
            if len == 126 {
                len = u16::from_be_bytes(self.read_exact(2)?.try_into().unwrap()) as u64;
            } else if len == 127 {
                len = u64::from_be_bytes(self.read_exact(8)?.try_into().unwrap());
            }
            if len > 64 << 20 {
                return Err(std::io::Error::other("websocket frame too large"));
            }
            let mask = if h[1] & 0x80 != 0 { Some(self.read_exact(4)?) } else { None };
            let mut data = self.read_exact(len as usize)?;
            if let Some(m) = mask {
                data.iter_mut().enumerate().for_each(|(i, b)| *b ^= m[i % 4]);
            }
            match op {
                0x9 => self.w.send(0xA, &data)?, // ping → pong
                0xA => {}
                0x8 => {
                    let code = if data.len() >= 2 { u16::from_be_bytes([data[0], data[1]]) } else { 1005 };
                    let reason = String::from_utf8_lossy(data.get(2..).unwrap_or(&[])).into_owned();
                    let _ = self.w.send(0x8, &data.get(..2).unwrap_or(&[]).to_vec());
                    return Ok(Msg::Close(code, reason));
                }
                0x0 | 0x1 | 0x2 => {
                    if op != 0 {
                        kind = op;
                    }
                    buf.extend_from_slice(&data);
                    if fin {
                        return Ok(if kind == 1 { Msg::Text(String::from_utf8_lossy(&buf).into_owned()) } else { Msg::Binary(buf) });
                    }
                }
                _ => {}
            }
        }
    }
}

fn ws_connect(target: &Target, path: &str, subprotocol: &str) -> std::io::Result<(WsReader, WsWriter, Option<std::process::Child>)> {
    let mut s = open(target)?;
    let mut key = [0u8; 16];
    let _ = getrandom::fill(&mut key);
    use base64::Engine;
    let key = base64::engine::general_purpose::STANDARD.encode(key);
    // Over a Unix socket or dial-stdio any host name works (server docs, "Endpoints").
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {subprotocol}\r\n\r\n"
    );
    s.w.write_all(req.as_bytes())?;
    s.w.flush()?;
    // Read the response head byte by byte so no frame bytes are swallowed.
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.r.read(&mut b)? == 0 {
            return Err(std::io::Error::other(if head.is_empty() { "no Rex server answered (is rex installed and on PATH there?)".to_string() } else { String::from_utf8_lossy(&head).into_owned() }));
        }
        head.push(b[0]);
        if head.len() > 16384 {
            return Err(std::io::Error::other("bad handshake"));
        }
    }
    let head = String::from_utf8_lossy(&head);
    if !head.starts_with("HTTP/1.1 101") {
        return Err(std::io::Error::other(head.lines().next().unwrap_or("handshake refused").to_string()));
    }
    let w = WsWriter(Arc::new(Mutex::new(s.w)));
    Ok((WsReader { r: s.r, w: w.clone() }, w, s.child))
}

// ---------- control connection ----------

pub enum Incoming {
    Response { id: u64, result: Result<Value, String> },
    Event(Value),
    Closed(String),
}

/// Typing must arrive in order, but the server may run two `write` calls in either order, so
/// each block has at most one write in flight; the rest waits and goes as one call.
#[derive(Default)]
struct Writes {
    in_flight: HashMap<String, u64>,       // block → request id
    queued: HashMap<String, (String, Vec<u8>)>, // block → (session, bytes)
    by_id: HashMap<u64, String>,           // request id → block
}

pub struct Control {
    w: WsWriter,
    next: AtomicU64,
    writes: Mutex<Writes>,
    pub client_id: Mutex<Option<String>>,
    child: Mutex<Option<std::process::Child>>,
}

impl Control {
    /// Connects, says hello and waits for the welcome. Incoming messages go to the returned
    /// receiver; `wake` is called after each one.
    pub fn connect(target: &Target, wake: impl Fn() + Send + 'static) -> std::io::Result<(Arc<Control>, Receiver<Incoming>)> {
        let (mut r, w, child) = ws_connect(target, "/api/control", "rex.control.v1")?;
        let hello = json!({
            "type": "hello",
            "api_revision": API_REVISION,
            "client": {"kind": "app", "platform": "linux", "name": "Rex for Linux", "version": env!("CARGO_PKG_VERSION")},
        });
        w.send(1, hello.to_string().as_bytes())?;
        let welcome = match r.next()? {
            Msg::Text(t) => serde_json::from_str::<Value>(&t).map_err(std::io::Error::other)?,
            Msg::Close(c, why) => return Err(std::io::Error::other(format!("server closed the connection ({c} {why})"))),
            Msg::Binary(_) => return Err(std::io::Error::other("unexpected binary message")),
        };
        if welcome["type"] != "welcome" || welcome["protocol"] != "rex.control.v1" {
            return Err(std::io::Error::other("not a Rex server welcome"));
        }
        let ctl = Arc::new(Control {
            w,
            next: AtomicU64::new(1),
            writes: Mutex::new(Writes::default()),
            client_id: Mutex::new(welcome["client"]["id"].as_str().map(str::to_string)),
            child: Mutex::new(child),
        });
        let (tx, rx) = channel();
        let c2 = ctl.clone();
        std::thread::spawn(move || reader_loop(r, c2, tx, wake));
        Ok((ctl, rx))
    }

    /// Sends a request; its response arrives as `Incoming::Response` with this id.
    pub fn request(&self, method: &str, payload: Value) -> u64 {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let m = json!({"type": "request", "id": id.to_string(), "method": method, "payload": payload});
        let _ = self.w.send(1, m.to_string().as_bytes());
        id
    }

    /// Types into a terminal, keeping the bytes in order.
    pub fn write(&self, session: &str, block: &str, bytes: &[u8]) {
        let mut wr = self.writes.lock().unwrap();
        if wr.in_flight.contains_key(block) {
            let e = wr.queued.entry(block.to_string()).or_insert_with(|| (session.to_string(), Vec::new()));
            e.1.extend_from_slice(bytes);
            return;
        }
        let id = self.send_write(session, block, bytes);
        wr.in_flight.insert(block.to_string(), id);
        wr.by_id.insert(id, block.to_string());
    }

    fn send_write(&self, session: &str, block: &str, bytes: &[u8]) -> u64 {
        // shortcut: `data` is a JSON string, so bytes that aren't UTF-8 are replaced; key encodings are ASCII.
        let data = String::from_utf8_lossy(bytes);
        self.request("com.superlogical.terminal.write", json!({"session_id": session, "block_id": block, "args": {"data": data}}))
    }

    /// A write finished: send what queued up behind it. True if `id` was a write.
    fn write_done(&self, id: u64) -> bool {
        let mut wr = self.writes.lock().unwrap();
        let Some(block) = wr.by_id.remove(&id) else { return false };
        wr.in_flight.remove(&block);
        if let Some((session, bytes)) = wr.queued.remove(&block) {
            let nid = self.send_write(&session, &block, &bytes);
            wr.in_flight.insert(block.clone(), nid);
            wr.by_id.insert(nid, block);
        }
        true
    }

    pub fn close(&self) {
        let _ = self.w.send(0x8, &1000u16.to_be_bytes());
        if let Some(mut c) = self.child.lock().unwrap().take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn reader_loop(mut r: WsReader, ctl: Arc<Control>, tx: Sender<Incoming>, wake: impl Fn()) {
    loop {
        let msg = match r.next() {
            Ok(Msg::Text(t)) => t,
            Ok(Msg::Binary(_)) => continue,
            Ok(Msg::Close(c, why)) => {
                let _ = tx.send(Incoming::Closed(format!("{c} {why}")));
                wake();
                return;
            }
            Err(e) => {
                let _ = tx.send(Incoming::Closed(e.to_string()));
                wake();
                return;
            }
        };
        let Ok(v) = serde_json::from_str::<Value>(&msg) else { continue };
        match v["type"].as_str() {
            Some("response") => {
                let id = v["id"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
                let result = match &v["error"] {
                    Value::Null => Ok(v["payload"].clone()),
                    e => Err(e["message"].as_str().unwrap_or("request failed").to_string()),
                };
                if ctl.write_done(id) && result.is_ok() {
                    continue;
                }
                let _ = tx.send(Incoming::Response { id, result });
            }
            Some("event") => {
                let _ = tx.send(Incoming::Event(v["payload"].clone()));
            }
            _ => continue, // unknown types are skipped (protocol rule)
        }
        wake();
    }
}

// ---------- data connections ----------

pub enum Data {
    /// Stream bytes (snapshot, then output).
    Bytes(Vec<u8>),
    /// The stream ended, with the reason.
    End(String),
}

pub struct DataConn {
    pub nonce: u64,
    pub rx: Receiver<Data>,
    w: WsWriter,
    child: Option<std::process::Child>,
}

impl DataConn {
    pub fn close(&mut self) {
        let _ = self.w.send(0x8, &1000u16.to_be_bytes());
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for DataConn {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

pub fn reject_reason(code: u8) -> &'static str {
    match code {
        0x01 => "unknown or used ticket",
        0x02 => "this client already streams that block",
        0x03 => "stream not available",
        0x04 => "too many connections",
        0x05 => "malformed handshake",
        0x06 => "server failed",
        0x07 => "ticket for another subprotocol",
        _ => "refused",
    }
}

/// Opens a terminal's data stream with a ticket from `data.connect` (22 base64url chars).
pub fn open_terminal(target: &Target, ticket: &str, wake: impl Fn() + Send + 'static) -> std::io::Result<DataConn> {
    use base64::Engine;
    let t = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(ticket.trim_end_matches('=')).map_err(std::io::Error::other)?;
    if t.len() != 16 {
        return Err(std::io::Error::other("bad ticket"));
    }
    let (mut r, w, child) = ws_connect(target, "/api/data", "rex.data.terminal.v1")?;
    let mut hello = vec![0x01];
    hello.extend_from_slice(&t);
    w.send(2, &hello)?;
    let welcome = match r.next()? {
        Msg::Binary(b) => b,
        Msg::Close(c, why) => return Err(std::io::Error::other(format!("data connection closed ({c} {why})"))),
        Msg::Text(_) => return Err(std::io::Error::other("unexpected text message")),
    };
    match welcome.first() {
        Some(0x81) if welcome.len() == 32 => {}
        Some(0x82) => return Err(std::io::Error::other(reject_reason(*welcome.get(1).unwrap_or(&0)))),
        _ => return Err(std::io::Error::other("bad WELCOME")),
    }
    // 0x81, token[16], 3 zero bytes, keep-ms u32, nonce u64 (all little-endian).
    let nonce = u64::from_le_bytes(welcome[24..32].try_into().unwrap());
    let (tx, rx) = channel();
    std::thread::spawn(move || loop {
        match r.next() {
            Ok(Msg::Binary(b)) => {
                if tx.send(Data::Bytes(b)).is_err() {
                    return;
                }
            }
            Ok(Msg::Text(_)) => {}
            Ok(Msg::Close(c, why)) => {
                let _ = tx.send(Data::End(format!("{c} {why}")));
                wake();
                return;
            }
            Err(e) => {
                let _ = tx.send(Data::End(e.to_string()));
                wake();
                return;
            }
        }
        wake();
    });
    Ok(DataConn { nonce, rx, w, child })
}

// ---------- view → layout ----------

/// A layout node of a `session.view` window (tiled layer only).
#[derive(Debug, Clone, PartialEq)]
pub enum ViewNode {
    Block(String),
    Split { horizontal: bool, ratio: f32, before: Box<ViewNode>, after: Box<ViewNode> },
}

pub fn parse_layout(v: &Value) -> Option<ViewNode> {
    if let Some(b) = v["block_id"].as_str() {
        return Some(ViewNode::Block(b.to_string()));
    }
    let s = &v["split"];
    if s.is_object() {
        return Some(ViewNode::Split {
            // "horizontal puts before on the left"; unknown directions draw as horizontal.
            horizontal: s["direction"].as_str() != Some("vertical"),
            ratio: s["ratio"].as_f64().unwrap_or(0.5) as f32,
            before: Box::new(parse_layout(&s["before"])?),
            after: Box::new(parse_layout(&s["after"])?),
        });
    }
    None
}

#[derive(Debug, Clone)]
pub struct ViewWindow {
    pub id: String,
    pub label: String,
    pub focused: Option<String>,
    pub zoomed: Option<String>,
    pub layout: Option<ViewNode>,
}

#[derive(Debug, Clone)]
pub struct View {
    pub revision: u64,
    pub label: String,
    pub active: Option<String>,
    pub windows: Vec<ViewWindow>,
}

pub fn parse_view(v: &Value) -> View {
    let windows = v["windows"]
        .as_array()
        .map(|ws| {
            ws.iter()
                .map(|w| {
                    let tiled = w["layers"].as_array().and_then(|ls| ls.iter().find(|l| l["kind"] == "tiled").or(ls.first()));
                    ViewWindow {
                        id: w["window_id"].as_str().unwrap_or_default().to_string(),
                        label: w["label"].as_str().unwrap_or_default().to_string(),
                        focused: w["focused_block_id"].as_str().map(str::to_string),
                        zoomed: w["tiled_zoomed_block_id"].as_str().map(str::to_string),
                        layout: tiled.and_then(|l| parse_layout(&l["layout"])),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    View {
        revision: v["revision"].as_u64().unwrap_or(0),
        label: v["label"].as_str().unwrap_or_default().to_string(),
        active: v["active_window_id"].as_str().map(str::to_string),
        windows,
    }
}

/// Finds `ESC _ rex1;<nonce>;<json> ESC \` messages in the stream (the server's own messages).
#[derive(Default)]
pub struct ApcScanner {
    state: u8,
    buf: Vec<u8>,
}

impl ApcScanner {
    pub fn feed(&mut self, bytes: &[u8], nonce: u64, out: &mut Vec<Value>) {
        for &b in bytes {
            match self.state {
                0 => {
                    if b == 0x1b {
                        self.state = 1
                    }
                }
                1 => {
                    self.state = if b == b'_' { 2 } else if b == 0x1b { 1 } else { 0 };
                    self.buf.clear();
                }
                2 => match b {
                    0x1b => self.state = 3,
                    _ if self.buf.len() < 65536 => self.buf.push(b),
                    _ => self.state = 0,
                },
                _ => {
                    if b == b'\\' {
                        if let Ok(s) = std::str::from_utf8(&self.buf) {
                            let mut it = s.splitn(3, ';');
                            // A message whose nonce doesn't match was printed by a program: skip it.
                            if let (Some("rex1"), Some(n), Some(j)) = (it.next(), it.next(), it.next()) {
                                if n.parse::<u64>() == Ok(nonce) {
                                    if let Ok(v) = serde_json::from_str(j) {
                                        out.push(v);
                                    }
                                }
                            }
                        }
                    }
                    self.state = if b == b']' { 0 } else { 0 };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_and_apc() {
        let v: Value = serde_json::from_str(r#"{"revision":7,"label":"work","active_window_id":"window:a","windows":[{"window_id":"window:a","label":"editor","focused_block_id":"block:1","layers":[{"layer_id":"l","kind":"tiled","bounds":[0,0,1,1],"layout":{"rect":[0,0,1,1],"split":{"split_id":"s","direction":"horizontal","ratio":0.5,"before":{"rect":[0,0,0.5,1],"block_id":"block:1"},"after":{"rect":[0.5,0,0.5,1],"block_id":"block:2"}}},"blocks":[]}]}]}"#).unwrap();
        let view = parse_view(&v);
        assert_eq!(view.revision, 7);
        assert_eq!(view.windows[0].focused.as_deref(), Some("block:1"));
        assert!(matches!(&view.windows[0].layout, Some(ViewNode::Split { horizontal: true, .. })));
        let mut s = ApcScanner::default();
        let mut out = Vec::new();
        s.feed(b"x\x1b_rex1;42;{\"type\":\"resize\",\"cols\":80,\"rows\":24}\x1b\\y\x1b_rex1;7;{\"type\":\"child_exited\"}\x1b\\", 42, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["cols"], 80);
    }

    #[test]
    fn ws_frames_are_masked() {
        let f = ws_frame(1, b"hi");
        assert_eq!(f[0], 0x81);
        assert_eq!(f[1], 0x80 | 2);
        let m = &f[2..6];
        assert_eq!([f[6] ^ m[0], f[7] ^ m[1]], *b"hi");
    }
}

#[cfg(test)]
mod live {
    use super::*;
    use std::time::{Duration, Instant};

    fn wait(rx: &Receiver<Incoming>, id: u64) -> Value {
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            if let Ok(Incoming::Response { id: i, result }) = rx.recv_timeout(Duration::from_millis(200)) {
                if i == id {
                    return result.expect("request failed");
                }
            }
        }
        panic!("no response to {id}");
    }

    /// Runs against a real server: `REX_TEST_HOST=kodi cargo test live -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn live_session_roundtrip() {
        let host = std::env::var("REX_TEST_HOST").unwrap_or_else(|_| "kodi".into());
        let target = Target::Ssh(host);
        let (ctl, rx) = Control::connect(&target, || {}).expect("connect");
        let created = wait(&rx, ctl.request("session.create", json!({"label": "rexlinux-test", "initial_windows": [{"layout": {"block": {"flavor": TERMINAL_FLAVOR}}}]})));
        let sid = created["session_id"].as_str().unwrap().to_string();
        let bid = created["initial_windows"][0]["block_ids"][0].as_str().unwrap().to_string();
        let view = wait(&rx, ctl.request("session.attach", json!({"session_id": sid})));
        println!("attach: {}", &view.to_string()[..view.to_string().len().min(300)]);
        let t = wait(&rx, ctl.request("data.connect", json!({"session_id": sid, "block_id": bid, "data_ref_id": "terminal", "subprotocol": "rex.data.terminal.v1"})));
        let mut data = open_terminal(&target, t["ticket"].as_str().unwrap(), || {}).expect("data");
        std::thread::sleep(Duration::from_millis(800));
        ctl.write(&sid, &bid, b"echo rex-$((40+2))\r");
        let mut got = Vec::new();
        let end = Instant::now() + Duration::from_secs(15);
        while Instant::now() < end && !String::from_utf8_lossy(&got).contains("rex-42") {
            if let Ok(Data::Bytes(b)) = data.rx.recv_timeout(Duration::from_millis(200)) {
                got.extend(b);
            }
        }
        // The stream begins with a Ghostty snapshot that libghostty can load.
        let mut dec = ghostty_vt::snapshot::Decoder::from_slice(&got);
        let ok = dec.ready().is_ok();
        let off = dec.source_offset().ok().flatten();
        println!("stream {} bytes, snapshot ok {ok}, offset {off:?}, nonce {}", got.len(), data.nonce);
        let mut apc = Vec::new();
        ApcScanner::default().feed(&got, data.nonce, &mut apc);
        println!("rex messages: {apc:?}");
        assert!(String::from_utf8_lossy(&got).contains("rex-42"), "typed command's output arrives");
        data.close();
        wait(&rx, ctl.request("session.destroy", json!({"session_id": sid})));
        ctl.close();
    }
}
