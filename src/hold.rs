//! Keeps local panes running while the app is closed, like screen or the original's Rex server.
//!
//! Each local pane's shell runs under a small keeper process (this program started with
//! `--hold SOCKET`) that owns the pseudo-terminal and outlives the window. The app talks to it
//! over a private Unix socket; when the app quits it just disconnects, and on the next start it
//! reattaches and receives everything the programs printed meanwhile.
//!
//! Socket protocol, app → keeper: frames of [kind u8][len u32 LE][payload]
//! (0 = input bytes, 1 = resize rows u16 + cols u16, 2 = end the pane). Keeper → app: raw output.

use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const BACKLOG_MAX: usize = 4 << 20; // output kept for a detached pane

/// What the keeper starts. Plain text, because CommandBuilder's environment can't be JSON.
#[derive(serde::Serialize, serde::Deserialize)]
struct HoldSpec {
    argv: Vec<String>,
    cwd: Option<String>,
    /// Variables added on top of the keeper's own environment (which is the app's).
    env: Vec<(String, String)>,
    rows: u16,
    cols: u16,
    token: String,
}

pub fn dir() -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    // The name before Kinglet; kept so running panes stay reachable after an update.
    base.join(format!("rex-linux-{}", unsafe { libc::getuid() }))
}

pub fn sock(block: u64) -> PathBuf {
    dir().join(format!("pane-{block}.sock"))
}

fn info_path(sock: &Path) -> PathBuf {
    sock.with_extension("info")
}

fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(5 + payload.len());
    v.push(kind);
    v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    v.extend_from_slice(payload);
    v
}

/// The app's side of a held pane.
pub struct Client {
    ctl: UnixStream,
    pub pid: Option<u32>,
    pub token: String,
    /// True when an already-running pane was picked up (its programs kept running).
    pub reattached: bool,
}

/// Writes input to the keeper as data frames.
pub struct Input(UnixStream);

impl Write for Input {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write_all(&frame(0, buf))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl Client {
    pub fn resize(&mut self, rows: u16, cols: u16) {
        let mut p = rows.to_le_bytes().to_vec();
        p.extend_from_slice(&cols.to_le_bytes());
        let _ = self.ctl.write_all(&frame(1, &p));
    }
    /// End the pane's programs (closing a pane on purpose).
    pub fn end(&mut self) {
        let _ = self.ctl.write_all(&frame(2, &[]));
    }
}

/// Connects to the pane's keeper, starting one with `cmd` if none is running.
/// Returns the client, a reader of the output and a writer for input.
pub fn attach_or_start(block: u64, cmd: CommandBuilder, rows: u16, cols: u16, token: &str) -> std::io::Result<(Client, Box<dyn Read + Send>, Box<dyn Write + Send>)> {
    let d = dir();
    std::fs::create_dir_all(&d)?;
    std::fs::set_permissions(&d, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    let sock = sock(block);
    let (stream, reattached) = match UnixStream::connect(&sock) {
        Ok(s) => (s, true),
        Err(_) => {
            let _ = std::fs::remove_file(&sock);
            let spec = HoldSpec {
                argv: cmd.get_argv().iter().map(|a| a.to_string_lossy().into_owned()).collect(),
                cwd: cmd.get_cwd().map(|c| c.to_string_lossy().into_owned()),
                env: cmd.iter_extra_env_as_str().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
                rows,
                cols,
                token: token.to_string(),
            };
            let spec = serde_json::to_string(&spec).map_err(std::io::Error::other)?;
            let mut c = std::process::Command::new(std::env::current_exe()?);
            c.arg("--hold").arg(&sock).env("REX_HOLD_SPEC", spec);
            c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
            // Its own session: closing the app (or its terminal) doesn't hang it up.
            unsafe {
                std::os::unix::process::CommandExt::pre_exec(&mut c, || {
                    libc::setsid();
                    Ok(())
                });
            }
            let mut child = c.spawn()?;
            std::thread::spawn(move || child.wait()); // reap it if it ends while we run
            let mut tries = 0;
            loop {
                match UnixStream::connect(&sock) {
                    Ok(s) => break (s, false),
                    Err(e) if tries > 200 => return Err(e),
                    Err(_) => {
                        tries += 1;
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                }
            }
        }
    };
    let info = std::fs::read_to_string(info_path(&sock)).unwrap_or_default();
    let mut parts = info.split_whitespace();
    let pid = parts.next().and_then(|p| p.parse().ok());
    let token = parts.next().unwrap_or(token).to_string();
    let reader: Box<dyn Read + Send> = Box::new(stream.try_clone()?);
    let writer: Box<dyn Write + Send> = Box::new(Input(stream.try_clone()?));
    Ok((Client { ctl: stream, pid, token, reattached }, reader, writer))
}

/// Ends keepers whose panes the app no longer has (e.g. its saved state was lost).
pub fn end_orphans(keep: &std::collections::HashSet<u64>) {
    let Ok(rd) = std::fs::read_dir(dir()) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(id) = name.strip_prefix("pane-").and_then(|n| n.strip_suffix(".sock")).and_then(|n| n.parse::<u64>().ok()) else { continue };
        if !keep.contains(&id) {
            if let Ok(mut s) = UnixStream::connect(e.path()) {
                let _ = s.write_all(&frame(2, &[]));
            } else {
                let _ = std::fs::remove_file(e.path());
                let _ = std::fs::remove_file(info_path(&e.path()));
            }
        }
    }
}

struct Shared {
    client: Option<UnixStream>,
    backlog: Vec<u8>,
}

/// The keeper process: `rex-linux --hold SOCKET`.
pub fn run(sock: &Path) -> std::io::Result<()> {
    let spec: HoldSpec = serde_json::from_str(&std::env::var("REX_HOLD_SPEC").map_err(std::io::Error::other)?).map_err(std::io::Error::other)?;
    // SAFETY: single-threaded here; the spec must not leak into the shell.
    unsafe { std::env::remove_var("REX_HOLD_SPEC") };
    let pair = native_pty_system()
        .openpty(PtySize { rows: spec.rows, cols: spec.cols, pixel_width: 0, pixel_height: 0 })
        .map_err(std::io::Error::other)?;
    let Some((prog, args)) = spec.argv.split_first() else { return Err(std::io::Error::other("empty command")) };
    let mut cmd = CommandBuilder::new(prog);
    cmd.args(args);
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    if let Some(c) = &spec.cwd {
        cmd.cwd(c);
    }
    let mut child = pair.slave.spawn_command(cmd).map_err(std::io::Error::other)?;
    drop(pair.slave);
    let mut reader = pair.master.try_clone_reader().map_err(std::io::Error::other)?;
    let writer = Arc::new(Mutex::new(pair.master.take_writer().map_err(std::io::Error::other)?));
    let master = Arc::new(Mutex::new(pair.master));
    let listener = UnixListener::bind(sock)?;
    std::fs::set_permissions(sock, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(info_path(sock))?;
        writeln!(f, "{} {}", child.process_id().unwrap_or(0), spec.token)?;
    }
    let shared = Arc::new(Mutex::new(Shared { client: None, backlog: Vec::new() }));
    let cleanup = {
        let (s, i) = (sock.to_path_buf(), info_path(sock));
        move || {
            let _ = std::fs::remove_file(&s);
            let _ = std::fs::remove_file(&i);
        }
    };

    // Output: to the attached app, or into the backlog while none is attached.
    {
        let shared = shared.clone();
        let cleanup = cleanup.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let mut g = shared.lock().unwrap();
                let sent = g.client.as_mut().is_some_and(|c| c.write_all(&buf[..n]).is_ok());
                if !sent {
                    g.client = None;
                    g.backlog.extend_from_slice(&buf[..n]);
                    if g.backlog.len() > BACKLOG_MAX {
                        let cut = g.backlog.len() - BACKLOG_MAX;
                        g.backlog.drain(..cut);
                    }
                }
            }
            // The shell ended: the pane is over.
            cleanup();
            if let Some(c) = shared.lock().unwrap().client.take() {
                let _ = c.shutdown(std::net::Shutdown::Both);
            }
            std::process::exit(0);
        });
    }

    for conn in listener.incoming() {
        let Ok(conn) = conn else { continue };
        {
            let mut g = shared.lock().unwrap();
            let mut out = conn.try_clone()?;
            let backlog = std::mem::take(&mut g.backlog);
            if out.write_all(&backlog).is_ok() {
                if let Some(old) = g.client.replace(out) {
                    let _ = old.shutdown(std::net::Shutdown::Both); // one app at a time
                }
            } else {
                g.backlog = backlog;
                continue;
            }
        }
        let (writer, master) = (writer.clone(), master.clone());
        let pid = child.process_id();
        let cleanup = cleanup.clone();
        std::thread::spawn(move || {
            let mut conn = conn;
            let mut head = [0u8; 5];
            while conn.read_exact(&mut head).is_ok() {
                let len = u32::from_le_bytes([head[1], head[2], head[3], head[4]]) as usize;
                if len > 1 << 24 {
                    break;
                }
                let mut payload = vec![0u8; len];
                if conn.read_exact(&mut payload).is_err() {
                    break;
                }
                match head[0] {
                    0 => {
                        let _ = writer.lock().unwrap().write_all(&payload);
                    }
                    1 if len == 4 => {
                        let rows = u16::from_le_bytes([payload[0], payload[1]]).max(2);
                        let cols = u16::from_le_bytes([payload[2], payload[3]]).max(2);
                        let _ = master.lock().unwrap().resize(PtySize { rows, cols, pixel_width: 0, pixel_height: 0 });
                    }
                    2 => {
                        // Hang up the pane's programs, as closing a terminal does.
                        if let Some(p) = pid {
                            unsafe { libc::kill(-(p as i32), libc::SIGHUP) };
                            unsafe { libc::kill(p as i32, libc::SIGHUP) };
                        }
                        cleanup();
                        std::process::exit(0);
                    }
                    _ => {}
                }
            }
        });
        let _ = child.try_wait();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames() {
        assert_eq!(frame(1, &[24, 0, 80, 0]), vec![1, 4, 0, 0, 0, 24, 0, 80, 0]);
        let spec = HoldSpec { argv: vec!["/bin/sh".into(), "-l".into()], cwd: None, env: vec![("A".into(), "b".into())], rows: 24, cols: 80, token: "t".into() };
        let back: HoldSpec = serde_json::from_str(&serde_json::to_string(&spec).unwrap()).unwrap();
        assert_eq!(back.argv.len(), 2);
    }
}
