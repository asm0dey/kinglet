//! Checks app/mechanics.json against the program: every value on the sheet is measured from the
//! code that uses it (the limit the parser actually enforces, the default actually set, the
//! shortcut actually bound). A value on the sheet that nothing here measures fails the test, so
//! the sheet and the program can't drift apart.

use super::*;
use crate::{resume, status, term, theme};
use base64::Engine;
use serde_json::{Value, json};

fn b64(n: usize) -> String {
    base64::engine::general_purpose::STANDARD.encode(vec![b'a'; n])
}

/// The largest `n` in `range` for which `ok(n)` holds.
fn largest(range: std::ops::RangeInclusive<usize>, ok: impl Fn(usize) -> bool) -> usize {
    range.filter(|n| ok(*n)).max().expect("nothing accepted")
}

fn status_ok(body: &str) -> bool {
    status::parse(body, 1).is_some()
}

/// An id of total length `len`, in segments of at most 32 bytes.
fn id_of(len: usize) -> String {
    let segs = (len + 1).div_ceil(33);
    let total = len + 1 - segs; // characters without the slashes
    let mut out = Vec::new();
    let mut left = total;
    for i in 0..segs {
        let n = left.div_ceil(segs - i);
        out.push("a".repeat(n));
        left -= n;
    }
    out.join("/")
}

fn resume_body(extra: &str, token: &str) -> String {
    let rest = format!("pid=42:time=1795543200:clear=1{extra}");
    format!("{rest}:mac={}", resume::mac_of(&rest, token))
}

fn measure(name: &str) -> Option<Value> {
    Some(match name {
        "terminal core" => json!(format!("libghostty-vt {}", ghostty_vt::build_info::pinned_version())),
        "scrollback limit" => json!(term::SCROLLBACK_BYTES),

        // Program Status (OSC 7501): probe each limit until the parser refuses.
        "status body max (exclusive)" => {
            let pad = |n: usize| format!("state=working:zz={}", "a".repeat(n - 17));
            json!(largest(4000..=4200, |n| status_ok(&pad(n))) + 1)
        }
        "status sequence limit" => {
            // ESC ] 7501 ; <body> ESC \  is the body plus 9 bytes.
            let pad = |n: usize| format!("state=working:zz={}", "a".repeat(n - 17));
            json!(largest(4000..=4200, |n| status_ok(&pad(n))) + 9)
        }
        "status msg limit decoded" => json!(largest(2000..=2100, |n| status_ok(&format!("state=working:msg={}", b64(n))))),
        "status msg limit encoded" => json!(largest(2000..=2100, |n| status_ok(&format!("state=working:msg={}", b64(n)))).pipe(|n| b64(n).len())),
        "status title limit decoded" => json!(largest(150..=250, |n| status_ok(&format!("state=working:title={}", b64(n))))),
        "status title limit encoded" => json!(largest(150..=250, |n| status_ok(&format!("state=working:title={}", b64(n)))).pipe(|n| b64(n).len())),
        "status app limit" => json!(largest(1..=64, |n| matches!(status::parse(&format!("state=working:app={}", "a".repeat(n)), 1), Some(status::Report::Set { record, .. }) if record.app.is_some()))),
        "status id limit" => json!(largest(100..=160, |n| status_ok(&format!("state=working:id={}", id_of(n))))),
        "status id max segments" => json!(largest(1..=16, |n| status_ok(&format!("state=working:id={}", vec!["a"; n].join("/"))))),
        "status id max segment length" => json!(largest(1..=64, |n| status_ok(&format!("state=working:id={}", "a".repeat(n))))),
        "status records per terminal" => {
            let mut r = status::Records::default();
            for i in 0..300 {
                r.apply(status::parse(&format!("state=working:id=r{i}"), i as u64).unwrap());
            }
            json!(r.map.len())
        }
        "working/blocked dropped at prompt" => {
            let mut r = status::Records::default();
            for (i, b) in ["state=working:id=a", "state=blocked:id=b", "state=done:id=c", "state=error:id=d"].iter().enumerate() {
                r.apply(status::parse(b, i as u64).unwrap());
            }
            r.drop_transient(); // what an OSC 133;A prompt mark triggers
            json!(!r.map.contains_key("a") && !r.map.contains_key("b") && r.map.contains_key("c") && r.map.contains_key("d"))
        }

        // Program Resume (OSC 7577).
        "resume time window" => {
            let body = resume_body("", "t");
            json!(largest(0..=120, |d| matches!(resume::check(&body, "t", 1795543200 + d as i64, |_| None), resume::Outcome::Clear { .. })))
        }
        "resume max report length" => {
            let total = |n: usize| resume_body(&format!(":x={}", "a".repeat(n)), "t");
            let n = largest(8000..=8300, |n| matches!(resume::check(&total(n), "t", 1795543200, |_| None), resume::Outcome::Clear { .. }));
            json!(total(n).len() + 8) // "\x1b]7577;" and the terminator
        }
        "resume max argv" => {
            let accepted = |n: usize| {
                let rest = format!("pid=42:time=1795543200:argv={}", vec!["bnZpbQ"; n].join(","));
                let body = format!("{rest}:mac={}", resume::mac_of(&rest, "t"));
                matches!(resume::check(&body, "t", 1795543200, |_| None), resume::Outcome::Accept(_))
            };
            json!(largest(1..=400, accepted))
        }
        "resume owner check interval" => json!(RESUME_CHECK_S),
        "state save interval" => json!(SAVE_EVERY_S),

        // Appearance and settings.
        "default dark theme" => {
            let d = Settings::default().theme_dark;
            assert!(theme::all().iter().any(|t| t.id == d && t.dark), "{d} is one of the dark themes");
            json!(d)
        }
        "theme count" => json!(theme::all().len()),
        "default font size" => {
            assert_eq!(clamp_font(f32::NAN), Settings::default().font_size);
            json!(Settings::default().font_size)
        }
        "font size min" => json!(clamp_font(0.0)),
        "font size max" => json!(clamp_font(1000.0)),
        "settings font size step" => json!(FONT_STEP_SETTINGS),
        "keyboard font size step" => json!(FONT_STEP_KEYS),
        "sidebar width" => json!(SIDEBAR_W),
        "inactive pane content opacity" => {
            assert_eq!(clamp_opacity(f32::NAN), Settings::default().inactive_opacity);
            json!(Settings::default().inactive_opacity)
        }
        "inactive pane opacity min" => json!(clamp_opacity(0.0)),
        "inactive pane opacity max" => json!(clamp_opacity(5.0)),
        "floating pane default bounds" => json!(FLOAT_BOUNDS.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(",")),

        // Shortcuts: the key the default key map binds to each action.
        "command palette" => json!(shortcut_of(&Default::default(), "client.palette.toggle")?),
        "change session" => json!(shortcut_of(&Default::default(), "session.switch")?),
        "new tab" => json!(shortcut_of(&Default::default(), "client.tab.new")?),
        "split right" => json!(shortcut_of(&Default::default(), "pane.split.right")?),
        "split down" => json!(shortcut_of(&Default::default(), "pane.split.down")?),
        "zoom pane" => json!(shortcut_of(&Default::default(), "pane.zoom")?),

        // Rex server protocol.
        "rex api revision" => json!(crate::rex::API_REVISION),
        "reconnect backoff" => json!((0..7).map(|a| crate::rex::backoff(a).to_string()).collect::<Vec<_>>().join(",")),
        "data HELLO size" => json!(crate::rex::hello_msg(&[0; 16]).len()),
        "data RESUME size" => json!(crate::rex::resume_msg(&[0; 16], 0).len()),
        "keeper backlog" => json!(crate::hold::BACKLOG_MAX),
        _ => return None,
    })
}

trait Pipe: Sized {
    fn pipe<T>(self, f: impl FnOnce(Self) -> T) -> T {
        f(self)
    }
}
impl Pipe for usize {}

fn same(a: &Value, b: &Value) -> bool {
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) => (x - y).abs() < 1e-6,
        _ => a == b,
    }
}

#[test]
fn every_value_on_the_sheet_matches_the_program() {
    let sheet: Value = serde_json::from_str(include_str!("../mechanics.json")).unwrap();
    let mut problems = Vec::new();
    let values = sheet["values"].as_array().unwrap();
    for v in values {
        let name = v["name"].as_str().unwrap();
        match measure(name) {
            None => problems.push(format!("{name}: nothing measures it")),
            Some(m) if !same(&m, &v["value"]) => problems.push(format!("{name}: sheet says {}, program does {m}", v["value"])),
            Some(_) => {}
        }
    }
    assert!(problems.is_empty(), "mechanics.json and the program disagree:\n{}", problems.join("\n"));
    println!("{} values on the sheet match the program", values.len());
}
