//! Program Resume Protocol (OSC 7577): verifying reports and building the resume line.
//! Rules come from the published specification, see MECHANICS.md.

use base64::Engine;
use sha2::{Digest, Sha256};

pub const TIME_WINDOW_SECS: i64 = 60;
pub const MAX_LEN: usize = 8192; // spec minimum is 2048; we accept more
pub const MAX_ARGV: usize = 256; // spec minimum is 64

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ResumeRecord {
    pub pid: u32,
    pub time: i64,
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    /// Process start time (from /proc) when accepted, to spot pid reuse.
    #[serde(default)]
    pub start_ticks: Option<u64>,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// Failed mac/time or cut short: no effect at all.
    Ignored,
    /// Verified but refused: the owner's records go away.
    Rejected { pid: Option<u32> },
    Clear { pid: u32, time: i64 },
    Accept(ResumeRecord),
}

pub fn mac_of(body_before_mac: &str, token: &str) -> String {
    let mut h = Sha256::new();
    h.update(body_before_mac.as_bytes());
    h.update(b":");
    h.update(token.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_text(v: &str) -> Option<String> {
    // Padding is optional, but when present it must be correct.
    let bytes = if v.contains('=') {
        base64::engine::general_purpose::STANDARD.decode(v).ok()?
    } else {
        base64::engine::general_purpose::STANDARD_NO_PAD.decode(v).ok()?
    };
    let s = String::from_utf8(bytes).ok()?;
    if s.chars().any(|c| (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32))) {
        return None;
    }
    Some(s)
}

/// Verifies and parses the body after `7577;`.
/// `last_time` is the time of the last accepted report for the same pid.
pub fn check(body: &str, token: &str, now: i64, last_time: impl Fn(u32) -> Option<i64>) -> Outcome {
    if body.len() + 8 > MAX_LEN || body == "?" {
        return Outcome::Ignored;
    }
    let Some(idx) = body.rfind(":mac=") else { return Outcome::Ignored };
    let (rest, mac) = (&body[..idx], &body[idx + 5..]);
    if mac.len() != 64 || !mac.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Outcome::Ignored;
    }
    if mac_of(rest, token) != mac {
        return Outcome::Ignored;
    }
    // time is checked before anything else is trusted.
    let time = rest
        .split(':')
        .find_map(|p| p.strip_prefix("time="))
        .and_then(|t| if t.starts_with('0') { None } else { t.parse::<i64>().ok() });
    let Some(time) = time else { return Outcome::Ignored };
    if (time - now).abs() > TIME_WINDOW_SECS {
        return Outcome::Ignored;
    }
    let pid = rest
        .split(':')
        .find_map(|p| p.strip_prefix("pid="))
        .and_then(|t| if t.starts_with('0') { None } else { t.parse::<u32>().ok() });
    if let Some(last) = pid.and_then(&last_time) {
        if time < last {
            return Outcome::Ignored;
        }
    }
    let reject = Outcome::Rejected { pid };
    // Strict parse from here on.
    let mut seen = std::collections::HashSet::new();
    let (mut argv, mut cwd, mut clear) = (None, None, false);
    for pair in rest.split(':') {
        let Some((k, v)) = pair.split_once('=') else { return reject };
        if k.is_empty()
            || !k.bytes().all(|b| b.is_ascii_lowercase())
            || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.,+/=-".contains(&b))
            || !seen.insert(k.to_string())
        {
            return reject;
        }
        match k {
            "pid" | "time" => {
                if !v.bytes().all(|b| b.is_ascii_digit()) || v.starts_with('0') || v.is_empty() {
                    return reject;
                }
            }
            "argv" => {
                let parts: Vec<&str> = v.split(',').collect();
                if parts.len() > MAX_ARGV {
                    return reject;
                }
                let mut out = Vec::new();
                for p in parts {
                    match decode_text(p) {
                        Some(s) => out.push(s),
                        None => return reject,
                    }
                }
                let first = &out[0];
                let bare = !first.contains('/');
                if first.is_empty() || (bare && first.starts_with('-')) || (!bare && !first.starts_with('/')) {
                    return reject;
                }
                argv = Some(out);
            }
            "cwd" => match decode_text(v) {
                Some(s) if s.starts_with('/') => cwd = Some(s),
                _ => return reject,
            },
            "clear" => {
                if v != "1" {
                    return reject;
                }
                clear = true;
            }
            "need" => {
                let known = ["pid", "time", "mac", "argv", "cwd", "clear", "need"];
                if v.split(',').any(|n| !known.contains(&n)) {
                    return reject;
                }
            }
            _ => {} // unknown keys are ignored
        }
    }
    let Some(pid) = pid else { return reject };
    match (argv, clear) {
        (None, true) => Outcome::Clear { pid, time },
        (Some(argv), false) => Outcome::Accept(ResumeRecord { pid, time, argv, cwd, start_ticks: None }),
        _ => reject,
    }
}

/// The process start time in clock ticks, field 22 of /proc/<pid>/stat.
pub fn start_ticks(pid: u32) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = &s[s.rfind(')')? + 2..];
    after.split(' ').nth(19)?.parse().ok()
}

/// Is the record's owner still the same running process?
pub fn owner_alive(rec: &ResumeRecord) -> bool {
    match (start_ticks(rec.pid), rec.start_ticks) {
        (Some(now), Some(then)) => now == then,
        (Some(_), None) => true,
        _ => false,
    }
}

/// Writes the arguments to a private one-use file and returns the line to type at the
/// shell's first prompt. No part of an argument becomes shell source text.
pub fn resume_line(rec: &ResumeRecord, shell: &str) -> Option<String> {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("rex-resume-{}-{}", std::process::id(), rec.pid));
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).ok()?;
        for a in &rec.argv {
            writeln!(f, "{a}").ok()?;
        }
    }
    let p = path.to_string_lossy();
    let name = std::path::Path::new(shell).file_name()?.to_string_lossy().to_string();
    // A leading space keeps the line out of shell history.
    match name.as_str() {
        "bash" => Some(format!(
            " mapfile -t _rex_a <'{p}'; command rm -f '{p}'; _rex_p=$(type -P -- \"${{_rex_a[0]}}\") && \"$_rex_p\" \"${{_rex_a[@]:1}}\"; unset _rex_a _rex_p\r"
        )),
        "zsh" => Some(format!(
            " _rex_a=(\"${{(@f)$(<'{p}')}}\"); command rm -f '{p}'; _rex_p=$(whence -p -- \"$_rex_a[1]\") && \"$_rex_p\" \"${{(@)_rex_a[2,-1]}}\"; unset _rex_a _rex_p\r"
        )),
        _ => {
            let _ = std::fs::remove_file(&path);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_mac_example() {
        // From the spec: sha256("pid=74877:time=1795543200:clear=1:dummy-token-replace-me")
        let m = mac_of("pid=74877:time=1795543200:clear=1", "dummy-token-replace-me");
        assert_eq!(m.len(), 64);
        let body = format!("pid=74877:time=1795543200:clear=1:mac={m}");
        assert_eq!(check(&body, "dummy-token-replace-me", 1795543200, |_| None), Outcome::Clear { pid: 74877, time: 1795543200 });
        assert_eq!(check(&body, "other-token", 1795543200, |_| None), Outcome::Ignored);
        assert_eq!(check(&body, "dummy-token-replace-me", 1795543200 + 61, |_| None), Outcome::Ignored);
        assert_eq!(check(&body, "dummy-token-replace-me", 1795543200, |_| Some(1795543201)), Outcome::Ignored);
    }

    #[test]
    fn accepts_nvim_report() {
        let rest = "pid=74877:time=1795543200:argv=bnZpbQ==,LVM=,L2hvbWUvdXNlci8ubG9jYWwvc3RhdGUvbnZpbS9zZXNzaW9ucy84ZjJjMWQudmlt";
        let body = format!("{rest}:mac={}", mac_of(rest, "t"));
        let Outcome::Accept(r) = check(&body, "t", 1795543200, |_| None) else { panic!() };
        assert_eq!(r.argv, vec!["nvim", "-S", "/home/user/.local/state/nvim/sessions/8f2c1d.vim"]);
        // relative path program is rejected
        let rest = "pid=5:time=1795543200:argv=Li94";
        let body = format!("{rest}:mac={}", mac_of(rest, "t"));
        assert_eq!(check(&body, "t", 1795543200, |_| None), Outcome::Rejected { pid: Some(5) });
    }
}
