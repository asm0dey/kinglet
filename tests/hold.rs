//! The keeper keeps a shell running across disconnects and replays what it printed meanwhile.
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

fn frame(kind: u8, p: &[u8]) -> Vec<u8> {
    let mut v = vec![kind];
    v.extend_from_slice(&(p.len() as u32).to_le_bytes());
    v.extend_from_slice(p);
    v
}

fn read_until(s: &mut UnixStream, needle: &str) -> String {
    s.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let start = Instant::now();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while start.elapsed() < Duration::from_secs(10) {
        if let Ok(n) = s.read(&mut buf) {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&out).contains(needle) {
                break;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn shell_survives_disconnect() {
    let dir = std::env::temp_dir().join(format!("rex-hold-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("pane.sock");
    let spec = r#"{"argv":["/bin/sh"],"cwd":null,"env":[["PS1","$ "]],"rows":24,"cols":80,"token":"t"}"#;
    let mut keeper = std::process::Command::new(env!("CARGO_BIN_EXE_rex-linux")).arg("--hold").arg(&sock).env("REX_HOLD_SPEC", spec).spawn().unwrap();
    let start = Instant::now();
    let mut s = loop {
        if let Ok(s) = UnixStream::connect(&sock) {
            break s;
        }
        assert!(start.elapsed() < Duration::from_secs(5), "keeper didn't start");
        std::thread::sleep(Duration::from_millis(20));
    };
    s.write_all(&frame(0, b"echo first-$((1+1))\n")).unwrap();
    assert!(read_until(&mut s, "first-2").contains("first-2"));
    // Disconnect while a command is still going to print.
    s.write_all(&frame(0, b"sleep 1; echo while-away-$((2+3))\n")).unwrap();
    drop(s);
    std::thread::sleep(Duration::from_millis(1500));
    let mut s = UnixStream::connect(&sock).expect("the pane is still there");
    assert!(read_until(&mut s, "while-away-5").contains("while-away-5"), "output printed while detached is replayed");
    s.write_all(&frame(2, b"")).unwrap(); // end the pane
    let _ = keeper.wait();
    assert!(!sock.exists());
    let _ = std::fs::remove_dir_all(&dir);
}
