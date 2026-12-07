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
    /// The end of ssh's error output, to say why a connection failed.
    err: Arc<Mutex<String>>,
}

fn open(target: &Target) -> std::io::Result<Stream> {
    match target {
        Target::Local(p) => {
            let s = std::os::unix::net::UnixStream::connect(p)?;
            Ok(Stream { r: Box::new(s.try_clone()?), w: Box::new(s), child: None, err: Default::default() })
        }
        Target::Ssh(addr) => {
            let argv = crate::ssh::rex_argv(addr).ok_or_else(|| std::io::Error::other(format!("“{addr}” isn't an SSH address")))?;
            let mut child = std::process::Command::new(&argv[0])
                .args(&argv[1..])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()?;
            let r = child.stdout.take().unwrap();
            let w = child.stdin.take().unwrap();
            // Drained all along so ssh never blocks on it; the last 2 KiB are kept.
            let err: Arc<Mutex<String>> = Default::default();
            let (mut e, keep) = (child.stderr.take().unwrap(), err.clone());
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                while let Ok(n @ 1..) = e.read(&mut buf) {
                    let mut k = keep.lock().unwrap();
                    k.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if k.len() > 2048 {
                        let cut = k.len() - 2048;
                        let cut = (cut..k.len()).find(|i| k.is_char_boundary(*i)).unwrap_or(0);
                        k.drain(..cut);
                    }
                }
            });
            Ok(Stream { r: Box::new(r), w: Box::new(w), child: Some(child), err })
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
            if !head.is_empty() {
                return Err(std::io::Error::other(String::from_utf8_lossy(&head).into_owned()));
            }
            // ssh exits with 255 for its own failures (host unknown or down, login refused);
            // anything else means it got there and no Rex server answered.
            let code = s.child.as_mut().and_then(|c| c.wait().ok()).and_then(|st| st.code());
            std::thread::sleep(std::time::Duration::from_millis(50)); // the last of stderr
            let why = s.err.lock().unwrap().lines().rev().find(|l| !l.trim().is_empty()).unwrap_or_default().trim().to_string();
            return Err(if code == Some(255) {
                std::io::Error::new(std::io::ErrorKind::NotConnected, if why.is_empty() { "ssh couldn't connect".to_string() } else { why })
            } else {
                std::io::Error::other("no Rex server answered (is rex installed and on PATH there?)")
            });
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
    /// The connection dropped; the client is reconnecting on its own.
    Down(String),
    /// Connected again. `resumed`: the server kept this client (attachments and ID).
    Reconnected { resumed: bool },
    /// Gave up, or the connection was closed on purpose.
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
    target: Target,
    token: Mutex<Option<String>>,
    closing: std::sync::atomic::AtomicBool,
    /// Set by "Retry now": the reconnect loop stops waiting.
    retry_now: std::sync::atomic::AtomicBool,
    next: AtomicU64,
    writes: Mutex<Writes>,
    pub client_id: Mutex<Option<String>>,
    child: Mutex<Option<std::process::Child>>,
}

impl Control {
    /// Connects, says hello and waits for the welcome. Incoming messages go to the returned
    /// receiver; `wake` is called after each one.
    pub fn connect(target: &Target, wake: impl Fn() + Send + 'static) -> std::io::Result<(Arc<Control>, Receiver<Incoming>)> {
        let (r, w, child, welcome) = handshake(target, None)?;
        let ctl = Arc::new(Control {
            w,
            target: target.clone(),
            token: Mutex::new(welcome["client"]["reconnect_token"].as_str().map(str::to_string)),
            closing: std::sync::atomic::AtomicBool::new(false),
            retry_now: std::sync::atomic::AtomicBool::new(false),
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

    /// Cuts the connection under the client, as a network drop would (for tests).
    #[cfg(test)]
    pub fn cut(&self) {
        if let Some(c) = self.child.lock().unwrap().as_mut() {
            let _ = c.kill();
        }
    }

    /// While reconnecting: try again now instead of after the wait.
    pub fn retry_now(&self) {
        self.retry_now.store(true, Ordering::SeqCst);
    }

    pub fn close(&self) {
        self.closing.store(true, Ordering::SeqCst);
        let _ = self.w.send(0x8, &1000u16.to_be_bytes());
        if let Some(mut c) = self.child.lock().unwrap().take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Opens the control WebSocket and exchanges hello/welcome, continuing a client with `token`.
fn handshake(target: &Target, token: Option<&str>) -> std::io::Result<(WsReader, WsWriter, Option<std::process::Child>, Value)> {
    let (mut r, w, child) = ws_connect(target, "/api/control", "rex.control.v1")?;
    let mut hello = json!({
        "type": "hello",
        "api_revision": API_REVISION,
        "client": {"kind": "app", "platform": "linux", "name": "Kinglet", "version": env!("CARGO_PKG_VERSION")},
    });
    if let Some(t) = token {
        hello["reconnect_token"] = json!(t);
    }
    w.send(1, hello.to_string().as_bytes())?;
    let welcome = match r.next()? {
        Msg::Text(t) => serde_json::from_str::<Value>(&t).map_err(std::io::Error::other)?,
        Msg::Close(c, why) => return Err(std::io::Error::other(format!("server closed the connection ({c} {why})"))),
        Msg::Binary(_) => return Err(std::io::Error::other("unexpected binary message")),
    };
    if welcome["type"] != "welcome" || welcome["protocol"] != "rex.control.v1" {
        return Err(std::io::Error::other("not a Rex server welcome"));
    }
    Ok((r, w, child, welcome))
}

/// Seconds between reconnect attempts: quick at first, then every 30 s.
pub fn backoff(attempt: u32) -> u64 {
    [1, 2, 4, 8, 15].get(attempt as usize).copied().unwrap_or(30)
}

fn reader_loop(mut r: WsReader, ctl: Arc<Control>, tx: Sender<Incoming>, wake: impl Fn()) {
    loop {
        let ended = match r.next() {
            Ok(Msg::Text(t)) => Ok(t),
            Ok(Msg::Binary(_)) => continue,
            Ok(Msg::Close(c, why)) => Err(format!("{c} {why}")),
            Err(e) => Err(e.to_string()),
        };
        let msg = match ended {
            Ok(t) => t,
            Err(why) => {
                if ctl.closing.load(Ordering::SeqCst) {
                    let _ = tx.send(Incoming::Closed(why));
                    wake();
                    return;
                }
                // Reconnect with the newest token, so the server keeps this client.
                let _ = tx.send(Incoming::Down(why));
                wake();
                let mut attempt = 0;
                loop {
                    let wake_at = std::time::Instant::now() + std::time::Duration::from_secs(backoff(attempt));
                    while std::time::Instant::now() < wake_at && !ctl.retry_now.swap(false, Ordering::SeqCst) && !ctl.closing.load(Ordering::SeqCst) {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                    if ctl.closing.load(Ordering::SeqCst) {
                        return;
                    }
                    attempt += 1;
                    let token = ctl.token.lock().unwrap().clone();
                    if let Ok((nr, nw, nchild, welcome)) = handshake(&ctl.target, token.as_deref()) {
                        *ctl.w.0.lock().unwrap() = std::mem::replace(&mut *nw.0.lock().unwrap(), Box::new(std::io::sink()));
                        r = WsReader { r: nr.r, w: ctl.w.clone() };
                        *ctl.token.lock().unwrap() = welcome["client"]["reconnect_token"].as_str().map(str::to_string);
                        *ctl.client_id.lock().unwrap() = welcome["client"]["id"].as_str().map(str::to_string);
                        if let Some(mut old) = std::mem::replace(&mut *ctl.child.lock().unwrap(), nchild) {
                            let _ = old.kill();
                            let _ = old.wait();
                        }
                        // In-flight writes were lost with the old connection.
                        *ctl.writes.lock().unwrap() = Writes::default();
                        let resumed = welcome["client"]["resumed"].as_bool().unwrap_or(false);
                        let _ = tx.send(Incoming::Reconnected { resumed });
                        wake();
                        break;
                    }
                }
                continue;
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
    /// The stream ended (closed, block gone, or not resumable).
    End,
}

pub struct DataConn {
    pub nonce: u64,
    pub rx: Receiver<Data>,
    w: WsWriter,
    closing: Arc<std::sync::atomic::AtomicBool>,
    child: Arc<Mutex<Option<std::process::Child>>>,
}

impl DataConn {
    #[cfg(test)]
    pub fn cut(&self) {
        if let Some(c) = self.child.lock().unwrap().as_mut() {
            let _ = c.kill();
        }
    }

    /// Ends the stream (status 1000): the block keeps running on its server.
    pub fn close(&mut self) {
        self.closing.store(true, Ordering::SeqCst);
        let _ = self.w.send(0x8, &1000u16.to_be_bytes());
        if let Some(mut c) = self.child.lock().unwrap().take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for DataConn {
    fn drop(&mut self) {
        self.close();
    }
}

/// HELLO: `0x01`, then the 16 ticket bytes (17 bytes).
pub fn hello_msg(ticket: &[u8]) -> Vec<u8> {
    let mut m = vec![0x01];
    m.extend_from_slice(ticket);
    m
}

/// RESUME: `0x02`, the 16-byte reconnect token, then the stream bytes received as u64 LE (25 bytes).
pub fn resume_msg(token: &[u8; 16], received: u64) -> Vec<u8> {
    let mut m = vec![0x02];
    m.extend_from_slice(token);
    m.extend_from_slice(&received.to_le_bytes());
    m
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
    w.send(2, &hello_msg(&t))?;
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
    let mut token: [u8; 16] = welcome[1..17].try_into().unwrap();
    let keep_ms = u32::from_le_bytes(welcome[20..24].try_into().unwrap()) as u64;
    let (tx, rx) = channel();
    let wctl = w.clone();
    let target = target.clone();
    let closing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let closing2 = closing.clone();
    let child_slot: Arc<Mutex<Option<std::process::Child>>> = Arc::new(Mutex::new(child));
    let slot2 = child_slot.clone();
    std::thread::spawn(move || {
        let mut received: u64 = 0; // stream bytes handed on, for RESUME
        loop {
            // Anything else is a drop: resume below.
            match r.next() {
                Ok(Msg::Binary(b)) => {
                    received += b.len() as u64;
                    if tx.send(Data::Bytes(b)).is_err() {
                        return;
                    }
                    wake();
                    continue;
                }
                Ok(Msg::Text(_)) => continue,
                // 1000 ended, 4000 block closed, 1008/1011/1013: start over, never resume.
                Ok(Msg::Close(c, _)) if c != 1001 && c != 1006 => {
                    let _ = tx.send(Data::End);
                    wake();
                    return;
                }
                Ok(Msg::Close(..)) | Err(_) => {}
            }
            if closing2.load(Ordering::SeqCst) {
                return;
            }
            // Dropped: the server keeps the stream for keep_ms; RESUME with the exact count.
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(keep_ms.max(5000));
            let mut attempt = 0;
            let resumed = loop {
                if std::time::Instant::now() > deadline || closing2.load(Ordering::SeqCst) {
                    break None;
                }
                std::thread::sleep(std::time::Duration::from_secs(backoff(attempt).min(5)));
                attempt += 1;
                let Ok((mut nr, nw, nchild)) = ws_connect(&target, "/api/data", "rex.data.terminal.v1") else { continue };
                if nw.send(2, &resume_msg(&token, received)).is_err() {
                    continue;
                }
                match nr.next() {
                    Ok(Msg::Binary(b)) if b.len() == 32 && b[0] == 0x81 => {
                        token = b[1..17].try_into().unwrap();
                        break Some((nr, nw, nchild));
                    }
                    _ => break None, // refused: the stream is gone
                }
            };
            match resumed {
                Some((nr, nw, nchild)) => {
                    *wctl.0.lock().unwrap() = std::mem::replace(&mut *nw.0.lock().unwrap(), Box::new(std::io::sink()));
                    r = WsReader { r: nr.r, w: wctl.clone() };
                    if let Some(mut old) = std::mem::replace(&mut *slot2.lock().unwrap(), nchild) {
                        let _ = old.kill();
                        let _ = old.wait();
                    }
                }
                None => {
                    let _ = tx.send(Data::End);
                    wake();
                    return;
                }
            }
        }
    });
    Ok(DataConn { nonce, rx, w, closing, child: child_slot })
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
    /// Floating layers, back to front.
    pub floats: Vec<ViewFloat>,
}

#[derive(Debug, Clone)]
pub struct ViewFloat {
    pub id: String,
    /// [x, y, w, h] as fractions of the window.
    pub bounds: [f32; 4],
    pub minimized: bool,
    pub layout: ViewNode,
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
                    // Unknown kinds draw as floating (server docs).
                    let floats = w["layers"]
                        .as_array()
                        .map(|ls| {
                            ls.iter()
                                .filter(|l| l["kind"] != "tiled")
                                .filter_map(|l| {
                                    let b = l["bounds"].as_array()?;
                                    let f = |i: usize| b.get(i).and_then(Value::as_f64).unwrap_or(0.0) as f32;
                                    Some(ViewFloat {
                                        id: l["layer_id"].as_str().unwrap_or_default().to_string(),
                                        bounds: [f(0), f(1), f(2), f(3)],
                                        minimized: l["state"] == "minimized",
                                        layout: parse_layout(&l["layout"])?,
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    ViewWindow {
                        id: w["window_id"].as_str().unwrap_or_default().to_string(),
                        label: w["label"].as_str().unwrap_or_default().to_string(),
                        focused: w["focused_block_id"].as_str().map(str::to_string),
                        zoomed: w["tiled_zoomed_block_id"].as_str().map(str::to_string),
                        layout: tiled.and_then(|l| parse_layout(&l["layout"])),
                        floats,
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

// ---------- keys (client.key and configuration-file bindings) ----------

/// (name in bindings, W3C KeyboardEvent.code, the snake_case code client.key takes).
pub fn key_names(k: egui::Key) -> Option<(&'static str, &'static str, &'static str)> {
    use egui::Key as K;
    macro_rules! t {
        ($($k:ident => $n:expr, $c:expr, $s:expr;)*) => {
            match k { $(K::$k => Some(($n, $c, $s)),)* _ => None }
        };
    }
    t! {
        A => "a", "KeyA", "key_a"; B => "b", "KeyB", "key_b"; C => "c", "KeyC", "key_c"; D => "d", "KeyD", "key_d";
        E => "e", "KeyE", "key_e"; F => "f", "KeyF", "key_f"; G => "g", "KeyG", "key_g"; H => "h", "KeyH", "key_h";
        I => "i", "KeyI", "key_i"; J => "j", "KeyJ", "key_j"; K => "k", "KeyK", "key_k"; L => "l", "KeyL", "key_l";
        M => "m", "KeyM", "key_m"; N => "n", "KeyN", "key_n"; O => "o", "KeyO", "key_o"; P => "p", "KeyP", "key_p";
        Q => "q", "KeyQ", "key_q"; R => "r", "KeyR", "key_r"; S => "s", "KeyS", "key_s"; T => "t", "KeyT", "key_t";
        U => "u", "KeyU", "key_u"; V => "v", "KeyV", "key_v"; W => "w", "KeyW", "key_w"; X => "x", "KeyX", "key_x";
        Y => "y", "KeyY", "key_y"; Z => "z", "KeyZ", "key_z";
        Num0 => "0", "Digit0", "digit_0"; Num1 => "1", "Digit1", "digit_1"; Num2 => "2", "Digit2", "digit_2";
        Num3 => "3", "Digit3", "digit_3"; Num4 => "4", "Digit4", "digit_4"; Num5 => "5", "Digit5", "digit_5";
        Num6 => "6", "Digit6", "digit_6"; Num7 => "7", "Digit7", "digit_7"; Num8 => "8", "Digit8", "digit_8";
        Num9 => "9", "Digit9", "digit_9";
        Minus => "-", "Minus", "minus"; Equals => "=", "Equal", "equal"; Comma => ",", "Comma", "comma";
        Period => ".", "Period", "period"; Slash => "/", "Slash", "slash"; Backslash => "\\", "Backslash", "backslash";
        Semicolon => ";", "Semicolon", "semicolon"; Quote => "'", "Quote", "quote";
        OpenBracket => "[", "BracketLeft", "bracket_left"; CloseBracket => "]", "BracketRight", "bracket_right";
        Backtick => "`", "Backquote", "backquote";
        Enter => "enter", "Enter", "enter"; Tab => "tab", "Tab", "tab"; Space => "space", "Space", "space";
        Backspace => "backspace", "Backspace", "backspace"; Delete => "delete", "Delete", "delete";
        Escape => "escape", "Escape", "escape"; Insert => "insert", "Insert", "insert";
        ArrowLeft => "left", "ArrowLeft", "arrow_left"; ArrowRight => "right", "ArrowRight", "arrow_right";
        ArrowUp => "up", "ArrowUp", "arrow_up"; ArrowDown => "down", "ArrowDown", "arrow_down";
        Home => "home", "Home", "home"; End => "end", "End", "end";
        PageUp => "pageup", "PageUp", "page_up"; PageDown => "pagedown", "PageDown", "page_down";
        F1 => "f1", "F1", "f1"; F2 => "f2", "F2", "f2"; F3 => "f3", "F3", "f3"; F4 => "f4", "F4", "f4";
        F5 => "f5", "F5", "f5"; F6 => "f6", "F6", "f6"; F7 => "f7", "F7", "f7"; F8 => "f8", "F8", "f8";
        F9 => "f9", "F9", "f9"; F10 => "f10", "F10", "f10"; F11 => "f11", "F11", "f11"; F12 => "f12", "F12", "f12";
    }
}

/// Does a pressed key match one key of a binding, such as `ctrl+g`, `shift+cmd+d` or `ctrl+[KeyA]`?
/// Linux has no Command key to read, so `cmd` (also `super`, `meta`, `win`) is taken as
/// Ctrl+Shift, the same move this app's own Mac-to-Linux shortcuts make.
pub fn key_matches(spec: &str, k: egui::Key, ctrl: bool, alt: bool, shift: bool) -> bool {
    let spec = spec.trim().to_lowercase();
    let (mods, key) = match spec.rsplit_once('+') {
        Some((m, k)) if !k.is_empty() => (m.to_string(), k.to_string()),
        _ if spec.ends_with("++") => (spec[..spec.len() - 2].to_string(), "+".into()),
        _ => (String::new(), spec.clone()),
    };
    let (mut wc, mut wa, mut ws) = (false, false, false);
    for m in mods.split('+').filter(|m| !m.is_empty()) {
        match m {
            "ctrl" | "control" => wc = true,
            "alt" | "opt" | "option" => wa = true,
            "shift" => ws = true,
            "cmd" | "command" | "super" | "meta" | "win" => {
                wc = true;
                ws = true;
            }
            _ => return false,
        }
    }
    if (wc, wa, ws) != (ctrl, alt, shift) {
        return false;
    }
    let Some((name, code, _)) = key_names(k) else { return false };
    let key = match key.as_str() {
        "esc" => "escape",
        "return" => "enter",
        "arrowleft" => "left",
        "arrowright" => "right",
        "arrowup" => "up",
        "arrowdown" => "down",
        other => other,
    };
    match key.strip_prefix('[').and_then(|k| k.strip_suffix(']')) {
        Some(phys) => phys.eq_ignore_ascii_case(code),
        None => key == name,
    }
}

/// A pressed key spelled as bindings spell it, such as `ctrl+b`.
pub fn spell(k: egui::Key, ctrl: bool, alt: bool, shift: bool) -> String {
    let mut s = String::new();
    for (on, m) in [(shift, "shift+"), (ctrl, "ctrl+"), (alt, "alt+")] {
        if on {
            s.push_str(m);
        }
    }
    s + key_names(k).map(|n| n.0).unwrap_or("unidentified")
}

/// The `key` object of a client.key request.
pub fn key_event(k: egui::Key, ctrl: bool, alt: bool, shift: bool) -> Value {
    let (name, _, snake) = key_names(k).unwrap_or(("", "", "unidentified"));
    let mods: Vec<&str> = [(shift, "shift"), (ctrl, "ctrl"), (alt, "alt")].iter().filter(|(on, _)| *on).map(|(_, m)| *m).collect();
    let cp = if name.chars().count() == 1 { name.chars().next().unwrap() as u32 } else if name == "space" { 32 } else { 0 };
    let text = if !ctrl && !alt && cp >= 32 { let c = char::from_u32(cp).unwrap().to_string(); if shift { c.to_uppercase() } else { c } } else { String::new() };
    json!({"key": snake, "mods": mods.join("+"), "consumed_mods": if shift && !text.is_empty() { "shift" } else { "" }, "text": text, "unshifted_codepoint": cp, "composing": false, "action": "press"})
}

#[cfg(test)]
mod key_tests {
    #[test]
    fn bindings_match_keys() {
        use super::*;
        use egui::Key;
        assert!(key_matches("ctrl+g", Key::G, true, false, false));
        assert!(!key_matches("ctrl+g", Key::G, true, false, true));
        assert!(key_matches("cmd+d", Key::D, true, false, true));
        assert!(key_matches("Shift+Cmd+D", Key::D, true, false, true));
        assert!(key_matches("ctrl+[KeyA]", Key::A, true, false, false));
        assert!(key_matches("z", Key::Z, false, false, false));
        assert!(key_matches("alt+left", Key::ArrowLeft, false, true, false));
        assert_eq!(spell(Key::B, true, false, false), "ctrl+b");
        let ev = key_event(Key::G, true, false, false);
        assert_eq!(ev["key"], "key_g");
        assert_eq!(ev["mods"], "ctrl");
        assert_eq!(ev["unshifted_codepoint"], 103);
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

    /// Runs against a real server: `REX_TEST_HOST=<host> cargo test live -- --ignored --nocapture`.
    #[test]
    fn unreachable_hosts_are_told_apart() {
        let Err(e) = Control::connect(&Target::Ssh("kinglet-test.invalid".into()), || {}) else { panic!("connected to nowhere") };
        assert_eq!(e.kind(), std::io::ErrorKind::NotConnected, "{e}");
        assert!(e.to_string().contains("kinglet-test.invalid"), "ssh's own reason: {e}");
    }

    #[test]
    #[ignore]
    fn live_session_roundtrip() {
        let Ok(host) = std::env::var("REX_TEST_HOST") else {
            eprintln!("skipped: set REX_TEST_HOST to an ssh host that runs a Rex server");
            return;
        };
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

#[cfg(test)]
mod live_more {
    use super::*;
    use std::time::{Duration, Instant};

    fn wait_resp(rx: &Receiver<Incoming>, id: u64, events: &mut Vec<Value>) -> Value {
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(Incoming::Response { id: i, result }) if i == id => return result.expect("request failed"),
                Ok(Incoming::Event(e)) => events.push(e),
                _ => {}
            }
        }
        panic!("no response to {id}");
    }

    fn wait_event(rx: &Receiver<Incoming>, events: &mut Vec<Value>, f: impl Fn(&Value) -> bool) -> Value {
        if let Some(e) = events.iter().find(|e| f(e)) {
            return e.clone();
        }
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            if let Ok(Incoming::Event(e)) = rx.recv_timeout(Duration::from_millis(200)) {
                if f(&e) {
                    return e;
                }
                events.push(e);
            }
        }
        panic!("event never came");
    }

    /// A server started with /tmp/rexlinux/init.lua (a test plugin):
    /// `REX_TEST_SOCK=/tmp/rexlinux/test.sock cargo test live_plugins -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn live_plugins_and_floats() {
        let sock = std::env::var("REX_TEST_SOCK").unwrap_or_else(|_| "/tmp/rexlinux/test.sock".into());
        let target = Target::Local(sock.into());
        let (ctl, rx) = Control::connect(&target, || {}).expect("connect");
        let mut ev = Vec::new();
        let created = wait_resp(&rx, ctl.request("session.create", json!({"label": "plugin-test", "initial_windows": [{"layout": {"split": {"direction": "horizontal", "before": {"block": {"flavor": TERMINAL_FLAVOR}}, "after": {"block": {"flavor": TERMINAL_FLAVOR}}}}}]})), &mut ev);
        let sid = created["session_id"].as_str().unwrap().to_string();
        let b2 = created["initial_windows"][0]["block_ids"][1].as_str().unwrap().to_string();
        wait_resp(&rx, ctl.request("session.attach", json!({"session_id": sid})), &mut ev);
        // The key map carries the plugin's bindings and actions.
        let km = wait_resp(&rx, ctl.request("client.keymap", json!({"actions": [{"name": "pane.zoom", "kind": "client"}], "server_actions": "all"})), &mut ev);
        let bindings = km["bindings"].as_array().unwrap();
        let g = bindings.iter().find(|b| b["keys"] == json!(["ctrl+g"])).expect("ctrl+g bound");
        assert_eq!(g["action"], "client.key.forward");
        assert!(bindings.iter().any(|b| b["keys"] == json!(["ctrl+b", "z"]) && b["action"] == "focus_mode"));
        assert!(km["actions"].as_array().unwrap().iter().any(|a| a["name"] == "rename_prompt"));
        // A key bound to a Lua function runs it.
        let r = wait_resp(&rx, ctl.request("client.key", json!({"session_id": sid, "key": key_event(egui::Key::G, true, false, false)})), &mut ev);
        assert_eq!(r["handled"], true);
        let v = wait_resp(&rx, ctl.request("session.view", json!({"session_id": sid})), &mut ev);
        assert_eq!(v["label"], "ctrl-g-pressed");
        // An action that queues a client action.
        let r = wait_resp(&rx, ctl.request("client.action", json!({"action": "focus_mode", "origin": "palette", "session_id": sid})), &mut ev);
        assert_eq!(r["client_actions"][0]["action"], "pane.zoom");
        // An action that asks a question (rex.ui.input) and uses the answer.
        let pending = ctl.request("client.action", json!({"action": "rename_prompt", "origin": "palette", "session_id": sid}));
        let pr = wait_event(&rx, &mut ev, |e| e["type"] == "client_prompt_requested");
        assert_eq!(pr["payload"]["prompt"]["kind"], "input");
        let call = pr["payload"]["call_id"].clone();
        wait_resp(&rx, ctl.request("client.reply", json!({"call_id": call, "result": {"text": "from-linux"}})), &mut ev);
        wait_resp(&rx, pending, &mut ev);
        let v = wait_resp(&rx, ctl.request("session.view", json!({"session_id": sid})), &mut ev);
        assert_eq!(v["label"], "from-linux");
        // Floating panes come back as floating layers of the view.
        wait_resp(&rx, ctl.request("session.float_block", json!({"session_id": sid, "block_id": b2, "bounds": [0.2, 0.15, 0.6, 0.65]})), &mut ev);
        let v = wait_resp(&rx, ctl.request("session.view", json!({"session_id": sid})), &mut ev);
        let view = parse_view(&v);
        assert_eq!(view.windows[0].floats.len(), 1);
        assert_eq!(view.windows[0].floats[0].layout, ViewNode::Block(b2.clone()));
        assert!((view.windows[0].floats[0].bounds[2] - 0.6).abs() < 1e-3);
        wait_resp(&rx, ctl.request("session.destroy", json!({"session_id": sid})), &mut ev);
        ctl.close();
    }

    /// `REX_TEST_HOST=<host> cargo test live_reconnect -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_reconnect() {
        let Ok(host) = std::env::var("REX_TEST_HOST") else {
            eprintln!("skipped: set REX_TEST_HOST to an ssh host that runs a Rex server");
            return;
        };
        let target = Target::Ssh(host);
        let (ctl, rx) = Control::connect(&target, || {}).expect("connect");
        let mut ev = Vec::new();
        let created = wait_resp(&rx, ctl.request("session.create", json!({"label": "rexlinux-reconnect", "initial_windows": [{"layout": {"block": {"flavor": TERMINAL_FLAVOR}}}]})), &mut ev);
        let sid = created["session_id"].as_str().unwrap().to_string();
        let bid = created["initial_windows"][0]["block_ids"][0].as_str().unwrap().to_string();
        wait_resp(&rx, ctl.request("session.attach", json!({"session_id": sid})), &mut ev);
        let t = wait_resp(&rx, ctl.request("data.connect", json!({"session_id": sid, "block_id": bid, "data_ref_id": "terminal", "subprotocol": "rex.data.terminal.v1"})), &mut ev);
        let data = open_terminal(&target, t["ticket"].as_str().unwrap(), || {}).expect("data");
        std::thread::sleep(Duration::from_millis(500));
        // Both connections drop, as on a network change.
        ctl.cut();
        data.cut();
        let end = Instant::now() + Duration::from_secs(30);
        let mut resumed = None;
        while Instant::now() < end && resumed.is_none() {
            if let Ok(Incoming::Reconnected { resumed: r }) = rx.recv_timeout(Duration::from_millis(200)) {
                resumed = Some(r);
            }
        }
        assert_eq!(resumed, Some(true), "the server kept this client");
        // The stream resumed too: typing still shows up.
        ctl.write(&sid, &bid, b"echo back-$((3*3))\r");
        let mut got = Vec::new();
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end && !String::from_utf8_lossy(&got).contains("back-9") {
            match data.rx.recv_timeout(Duration::from_millis(200)) {
                Ok(Data::Bytes(b)) => got.extend(b),
                Ok(Data::End) => panic!("stream ended"),
                Err(_) => {}
            }
        }
        assert!(String::from_utf8_lossy(&got).contains("back-9"));
        wait_resp(&rx, ctl.request("session.destroy", json!({"session_id": sid})), &mut ev);
        ctl.close();
    }
}
