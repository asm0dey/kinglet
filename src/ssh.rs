//! Remote hosts over the system `ssh` (your own keys, agent and ~/.ssh/config, as the original does).
//! Addresses use the original's form: `ssh://[USER@]HOST[:PORT]` (a bare `user@host` or a
//! ~/.ssh/config alias also works).

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Host {
    pub name: String,
    pub address: String,
}

/// (target for ssh, port). `None` when the address can't be passed safely.
pub fn parse(address: &str) -> Option<(String, Option<u16>)> {
    let a = address.trim();
    let rest = a.strip_prefix("ssh://").unwrap_or(a);
    let rest = rest.split('/').next()?; // a socket path selects a Rex server; plain ssh ignores it
    let (target, port) = match rest.rsplit_once(':') {
        Some((t, p)) if !t.contains(']') || t.ends_with(']') => (t, Some(p.parse::<u16>().ok()?)),
        _ => (rest, None),
    };
    // A target starting with '-' would be read as an ssh option.
    let ok = !target.is_empty()
        && !target.starts_with('-')
        && target.chars().all(|c| c.is_ascii_alphanumeric() || "@._-[]:".contains(c));
    ok.then(|| (target.to_string(), port))
}

pub fn display_name(address: &str) -> String {
    parse(address).map(|(t, _)| t.rsplit('@').next().unwrap_or(&t).to_string()).unwrap_or_else(|| address.to_string())
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Where a pane's dtach socket lives on the remote machine (kept in $HOME, so it outlives the login).
fn sock(block: u64) -> String {
    format!("$HOME/.cache/rex-dtach/rex-{block}.sock")
}

/// The remote side of a pane: the login shell inside `dtach`, so programs keep running when the
/// connection drops and the pane reattaches to them (as the original's remote Rex server does).
/// -E: no detach key, -z: no suspend key, -r winch: programs redraw on reattach.
fn remote_script(block: u64, dir: Option<&str>) -> String {
    let cd = dir.filter(|d| d.starts_with('/')).map(|d| format!("cd {} 2>/dev/null; ", quote(d))).unwrap_or_default();
    let s = sock(block);
    format!(
        "{cd}sh=\"${{SHELL:-/bin/sh}}\"; if command -v dtach >/dev/null 2>&1; then mkdir -p \"$HOME/.cache/rex-dtach\" && chmod 700 \"$HOME/.cache/rex-dtach\"; exec dtach -A \"{s}\" -E -z -r winch \"$sh\" -l; fi; \
         echo 'rex: programs here stop when the connection drops; install dtach on this machine to keep them running.' >&2; exec \"$sh\" -l"
    )
}

/// Ends a pane's remote programs when the person closes the pane on purpose.
pub fn kill_argv(address: &str, block: u64) -> Option<Vec<String>> {
    let s = sock(block);
    // "[d]tach" keeps pkill from matching its own command line.
    let script = format!("pkill -HUP -f \"[d]tach -A {s}\"; rm -f \"{s}\"");
    let mut v = base(address)?;
    v.push(format!("sh -c {}", quote(&script)));
    Some(v)
}

fn base(address: &str) -> Option<Vec<String>> {
    let (target, port) = parse(address)?;
    let ctl = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().into_owned());
    let mut v: Vec<String> = vec!["ssh".into()];
    // A host that's off gives up after 15 s instead of the system's minutes; a dead network is
    // noticed within a minute, so the connection is retried.
    for o in ["ControlMaster=auto", &format!("ControlPath={ctl}/rex-ssh-%C"), "ControlPersist=60", "ConnectTimeout=15", "ServerAliveInterval=15", "ServerAliveCountMax=3"] {
        v.push("-o".into());
        v.push(o.to_string());
    }
    if let Some(p) = port {
        v.push("-p".into());
        v.push(p.to_string());
    }
    v.push("--".into());
    v.push(target);
    Some(v)
}

/// The command the official client runs to reach a host's Rex server: `rex __internal dial-stdio`
/// connects ssh's stdin/stdout to the server (starting the user's server if none runs).
/// `~/.local/bin` is added to PATH because the per-user install puts rex there.
pub fn rex_argv(address: &str) -> Option<Vec<String>> {
    let mut v = base(address)?;
    v.insert(1, "-T".into());
    v.insert(2, "-o".into());
    v.insert(3, "BatchMode=yes".into());
    v.push("sh -c 'PATH=\"$PATH:$HOME/.local/bin\"; exec rex __internal dial-stdio'".into());
    Some(v)
}

/// The ssh command for one pane. Panes of a host share one connection (ControlMaster).
pub fn argv(address: &str, remote_dir: Option<&str>, block: u64) -> Option<Vec<String>> {
    let mut v = base(address)?;
    v.insert(1, "-t".into());
    // `sh -c` so the script works whatever the remote login shell is (fish included).
    v.push(format!("exec sh -c {}", quote(&remote_script(block, remote_dir))));
    Some(v)
}

/// Concrete `Host` aliases in ~/.ssh/config (no wildcards).
pub fn config_hosts() -> Vec<String> {
    let path = dirs::home_dir().map(|h| h.join(".ssh/config"));
    let Some(text) = path.and_then(|p| std::fs::read_to_string(p).ok()) else { return Vec::new() };
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        let Some(rest) = l.strip_prefix("Host ").or_else(|| l.strip_prefix("host ")) else { continue };
        for h in rest.split_whitespace() {
            if !h.contains(['*', '?', '!']) && parse(h).is_some() && !out.contains(&h.to_string()) {
                out.push(h.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(parse("ssh://alice@build.example.com:2222"), Some(("alice@build.example.com".into(), Some(2222))));
        assert_eq!(parse("ssh://alice@build.example.com/run/rex.sock"), Some(("alice@build.example.com".into(), None)));
        assert_eq!(parse("devbox"), Some(("devbox".into(), None)));
        assert_eq!(parse("-oProxyCommand=x"), None);
        assert_eq!(parse("a b"), None);
        assert_eq!(display_name("ssh://alice@build.example.com"), "build.example.com");
        let v = argv("ssh://alice@build:22", Some("/srv/it's"), 7).unwrap();
        assert_eq!(&v[..2], &["ssh", "-t"]);
        assert_eq!(&v[v.len() - 4..v.len() - 1], &["22", "--", "alice@build"]);
        let remote = v.last().unwrap();
        assert!(remote.starts_with("exec sh -c '"));
        assert!(remote.contains("dtach -A") && remote.contains("rex-7.sock"));
        // The script survives one more layer of shell parsing exactly.
        let out = std::process::Command::new("sh").arg("-c").arg(format!("printf %s {}", remote.strip_prefix("exec sh -c ").unwrap())).output().unwrap();
        let script = String::from_utf8(out.stdout).unwrap();
        assert!(script.starts_with("cd '/srv/it'\\''s' 2>/dev/null; "), "{script}");
        let k = kill_argv("build", 7).unwrap();
        assert!(k.last().unwrap().contains("[d]tach -A $HOME/.cache/rex-dtach/rex-7.sock"));
    }
}
