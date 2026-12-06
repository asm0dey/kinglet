//! Program Status Protocol (OSC 7501): parsing reports and keeping one terminal's records.
//! Rules and limits come from the published specification (rev 0.4), see MECHANICS.md.

use base64::Engine;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum State {
    Idle,
    Working,
    Done,
    Blocked,
    Error,
}

impl State {
    /// Higher means it needs the person more (used for "by priority" ordering).
    pub fn priority(self) -> u8 {
        match self {
            State::Blocked => 5,
            State::Error => 4,
            State::Done => 3,
            State::Working => 2,
            State::Idle => 1,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            State::Idle => "Idle",
            State::Working => "Working",
            State::Done => "Done",
            State::Blocked => "Waiting on you",
            State::Error => "Failed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Kind {
    Permission,
    Question,
    Auth,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Record {
    pub state: State,
    pub kind: Option<Kind>,
    pub progress: Option<u8>,
    pub app: Option<String>,
    pub title: Option<String>,
    pub msg: Option<String>,
    pub seq: u64,
}

#[derive(Debug, PartialEq)]
pub enum Report {
    Query,
    Clear { id: String },
    Set { id: String, record: Record },
}

pub const MAX_SEQUENCE: usize = 4096;
pub const MAX_KEY: usize = 16;
pub const MAX_MSG_ENC: usize = 2732;
pub const MAX_MSG_DEC: usize = 2048;
pub const MAX_TITLE_ENC: usize = 256;
pub const MAX_TITLE_DEC: usize = 192;
pub const MAX_APP: usize = 32;
pub const MAX_ID: usize = 128;
pub const MAX_ID_SEG: usize = 32;
pub const MAX_ID_DEPTH: usize = 8;
pub const MAX_RECORDS: usize = 256;

pub const FEATURE_REPLY: &[u8] =
    b"\x1b]7501;?:states=idle,working,done,blocked,error:kinds=permission,question,auth\x1b\\";

fn value_ok(v: &str) -> bool {
    v.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.,+/=-".contains(&b))
}

fn ident_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b))
}

pub fn id_ok(id: &str) -> bool {
    id.len() <= MAX_ID
        && id.split('/').count() <= MAX_ID_DEPTH
        && id.split('/').all(|s| ident_ok(s, MAX_ID_SEG))
}

fn has_control(s: &str) -> bool {
    s.chars().any(|c| (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)))
}

/// Decodes a free-text value; `Err` discards the whole report.
fn decode_text(v: &str, max_enc: usize, max_dec: usize) -> Result<String, ()> {
    if v.len() > max_enc {
        return Err(());
    }
    let trimmed = v.trim_end_matches('=');
    let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(trimmed)
        .map_err(|_| ())?;
    if bytes.len() > max_dec {
        return Err(());
    }
    let s = String::from_utf8(bytes).map_err(|_| ())?;
    if has_control(&s) {
        return Err(());
    }
    Ok(s)
}

/// Parses the body after `7501;`. `None` means the report is ignored or discarded.
pub fn parse(body: &str, seq: u64) -> Option<Report> {
    if body.len() + 9 > MAX_SEQUENCE {
        return None;
    }
    if body.trim() == "?" {
        return Some(Report::Query);
    }
    let mut pairs: HashMap<String, String> = HashMap::new();
    for pair in body.split(':') {
        let Some((k, v)) = pair.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_lowercase()) || !value_ok(v) {
            continue; // malformed pair: skipped
        }
        if k.len() > MAX_KEY {
            return None; // breaks a limit: discard whole report
        }
        pairs.insert(k.to_string(), v.to_string()); // last value wins
    }
    let state = match pairs.get("state")?.as_str() {
        "idle" => State::Idle,
        "working" => State::Working,
        "done" => State::Done,
        "blocked" => State::Blocked,
        "error" => State::Error,
        "clear" => {
            let id = pairs.get("id").cloned().unwrap_or_default();
            if !id.is_empty() && !id_ok(&id) {
                return None;
            }
            return Some(Report::Clear { id });
        }
        _ => return None,
    };
    let id = pairs.get("id").cloned().unwrap_or_default();
    if !id.is_empty() && !id_ok(&id) {
        return None;
    }
    if let Some(a) = pairs.get("app") {
        if a.len() > MAX_APP && ident_ok(a, usize::MAX) {
            return None;
        }
    }
    let msg = match pairs.get("msg") {
        Some(v) => Some(decode_text(v, MAX_MSG_ENC, MAX_MSG_DEC).ok()?),
        None => None,
    };
    let title = match pairs.get("title") {
        Some(v) => Some(decode_text(v, MAX_TITLE_ENC, MAX_TITLE_DEC).ok()?),
        None => None,
    };
    let kind = if state == State::Blocked {
        match pairs.get("kind").map(String::as_str) {
            Some("permission") => Some(Kind::Permission),
            Some("question") => Some(Kind::Question),
            Some("auth") => Some(Kind::Auth),
            _ => None,
        }
    } else {
        None
    };
    let progress = if matches!(state, State::Working | State::Blocked) {
        pairs.get("progress").and_then(|p| {
            if p.bytes().all(|b| b.is_ascii_digit()) && !p.is_empty() && p.len() <= 3 {
                p.parse::<u8>().ok().filter(|n| *n <= 100)
            } else {
                None
            }
        })
    } else {
        None
    };
    let app = pairs.get("app").filter(|a| ident_ok(a, MAX_APP)).cloned();
    Some(Report::Set { id, record: Record { state, kind, progress, app, title, msg, seq } })
}

/// The records of one terminal, keyed by id ("" is the root record).
#[derive(Default, Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Records {
    pub map: HashMap<String, Record>,
}

fn is_under(id: &str, parent: &str) -> bool {
    parent.is_empty() || id == parent || id.starts_with(&format!("{parent}/"))
}

impl Records {
    pub fn apply(&mut self, report: Report) {
        match report {
            Report::Query => {}
            Report::Clear { id } => self.map.retain(|k, _| !is_under(k, &id)),
            Report::Set { id, record } => {
                if !self.map.contains_key(&id) && self.map.len() >= MAX_RECORDS {
                    if let Some(oldest) = self.map.iter().min_by_key(|(_, r)| r.seq).map(|(k, _)| k.clone()) {
                        self.map.remove(&oldest);
                    }
                }
                self.map.insert(id, record);
            }
        }
    }

    /// Process exit or a new shell prompt (OSC 133 A): working and blocked go away.
    pub fn drop_transient(&mut self) {
        self.map.retain(|_, r| !matches!(r.state, State::Working | State::Blocked));
    }

    /// The person came back to the terminal and pressed a key: done and error have been seen.
    pub fn acknowledge(&mut self) {
        self.map.retain(|_, r| !matches!(r.state, State::Done | State::Error));
    }

    /// Full reset (RIS) removes every record.
    pub fn reset(&mut self) {
        self.map.clear();
    }

    /// `app` inherited from the nearest ancestor that has one.
    pub fn app_of(&self, id: &str) -> Option<String> {
        let mut cur = id.to_string();
        loop {
            if let Some(a) = self.map.get(&cur).and_then(|r| r.app.clone()) {
                return Some(a);
            }
            if cur.is_empty() {
                return None;
            }
            cur = match cur.rfind('/') {
                Some(i) => cur[..i].to_string(),
                None => String::new(),
            };
        }
    }

    /// The record that best sums up the terminal: highest priority, newest first.
    pub fn headline(&self) -> Option<(&String, &Record)> {
        self.map.iter().max_by_key(|(_, r)| (r.state.priority(), r.seq))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_example_terraform() {
        let r = parse("state=blocked:kind=permission:app=terraform:msg=QXBwbHkgMyB0byBhZGQsIDEgdG8gY2hhbmdlLCAwIHRvIGRlc3Ryb3k/", 1).unwrap();
        let Report::Set { id, record } = r else { panic!() };
        assert_eq!(id, "");
        assert_eq!(record.state, State::Blocked);
        assert_eq!(record.kind, Some(Kind::Permission));
        assert_eq!(record.msg.as_deref(), Some("Apply 3 to add, 1 to change, 0 to destroy?"));
    }

    #[test]
    fn rules() {
        assert!(parse("app=x", 1).is_none()); // no state
        assert!(parse("state=sleeping", 1).is_none()); // unknown state
        assert_eq!(parse("?", 1), Some(Report::Query));
        assert!(parse("state=working:id=a//b", 1).is_none());
        assert!(parse("state=working:msg=AA", 1).is_none()); // decodes to a control char
        let Some(Report::Set { record, .. }) = parse("state=working:progress=101:kind=auth:oops:x=1", 1) else { panic!() };
        assert_eq!(record.progress, None);
        assert_eq!(record.kind, None);
        let Some(Report::Set { record, .. }) = parse("state=working:progress=40:progress=50", 1) else { panic!() };
        assert_eq!(record.progress, Some(50));
    }

    #[test]
    fn lifetimes_and_clear() {
        let mut recs = Records::default();
        recs.apply(parse("state=working:app=deploy", 1).unwrap());
        recs.apply(parse("state=blocked:id=eu-west", 2).unwrap());
        recs.apply(parse("state=done:id=us-east", 3).unwrap());
        assert_eq!(recs.app_of("eu-west").as_deref(), Some("deploy"));
        assert_eq!(recs.headline().unwrap().1.state, State::Blocked);
        recs.drop_transient();
        assert_eq!(recs.map.len(), 1);
        recs.apply(parse("state=clear", 4).unwrap());
        assert!(recs.map.is_empty());
    }
}
