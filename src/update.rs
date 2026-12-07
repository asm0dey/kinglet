//! Updates from the project's GitHub releases: find a newer one, then download it, check its
//! SHA-256 and put the new program in place of this one. Downloads go through `curl`.

use sha2::{Digest, Sha256};
use std::io;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

const REPO: &str = "asm0dey/kinglet";

static EXE: OnceLock<PathBuf> = OnceLock::new();

/// The program's path as it was at start: once it's replaced, the running process's own
/// link (/proc/self/exe) names a deleted file.
pub fn exe() -> PathBuf {
    EXE.get_or_init(|| std::env::current_exe().unwrap_or_else(|_| "kinglet".into())).clone()
}

#[derive(Clone, Debug)]
pub struct Release {
    pub version: String,
    pub page: String,
    tarball: String,
    sha256: String,
}

fn curl(args: &[&str]) -> io::Result<Vec<u8>> {
    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", "300", "-A", "Kinglet"])
        .args(args)
        .output()
        .map_err(|e| io::Error::other(format!("updating needs curl ({e})")))?;
    if !out.status.success() {
        return Err(io::Error::other(format!("download failed: {}", String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(out.stdout)
}

/// Whether version `a` ("0.1.10") comes after `b` ("0.1.9").
pub fn newer(a: &str, b: &str) -> bool {
    let parts = |v: &str| v.trim_start_matches('v').split('.').map(|p| p.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    parts(a) > parts(b)
}

/// The latest release, when it's newer than this program.
pub fn latest() -> io::Result<Option<Release>> {
    latest_after(env!("CARGO_PKG_VERSION"))
}

fn latest_after(current: &str) -> io::Result<Option<Release>> {
    let body = curl(&["-H", "Accept: application/vnd.github+json", &format!("https://api.github.com/repos/{REPO}/releases/latest")])?;
    let v: serde_json::Value = serde_json::from_slice(&body).map_err(io::Error::other)?;
    let version = v["tag_name"].as_str().ok_or_else(|| io::Error::other("no release found"))?.trim_start_matches('v').to_string();
    if !newer(&version, current) {
        return Ok(None);
    }
    let name = format!("kinglet-{version}-linux-{}.tar.gz", std::env::consts::ARCH);
    let asset = |n: &str| v["assets"].as_array()?.iter().find(|a| a["name"] == n)?["browser_download_url"].as_str().map(str::to_string);
    let (Some(tarball), Some(sha256)) = (asset(&name), asset(&format!("{name}.sha256"))) else {
        return Err(io::Error::other(format!("Kinglet {version} has no download for this computer ({})", std::env::consts::ARCH)));
    };
    Ok(Some(Release { version, page: v["html_url"].as_str().unwrap_or_default().to_string(), tarball, sha256 }))
}

/// Why this copy can't replace itself, if it can't.
pub fn blocker() -> Option<String> {
    let exe = exe();
    if exe.components().any(|c| c.as_os_str() == "target") {
        return Some("this copy was built from source: update it with git pull and cargo build".into());
    }
    let dir = exe.parent()?;
    let probe = dir.join(".kinglet-write-test");
    match std::fs::File::create(&probe) {
        Ok(_) => {
            let _ = std::fs::remove_file(probe);
            None
        }
        Err(_) => Some(format!("{} isn't writable by you: run the new release's install-linux.sh with sudo", dir.display())),
    }
}

/// Downloads the release, checks it against its published SHA-256 and replaces this program.
/// Running copies (and kept-alive panes) go on with the old one until they restart.
pub fn install(rel: &Release) -> io::Result<()> {
    install_to(rel, &exe())
}

fn install_to(rel: &Release, exe: &std::path::Path) -> io::Result<()> {
    let dir = exe.parent().ok_or_else(|| io::Error::other("no folder for the program"))?.to_path_buf();
    let work = std::env::temp_dir().join(format!("kinglet-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)?;
    let result = (|| {
        let tar = work.join("kinglet.tar.gz");
        curl(&["-o", &tar.to_string_lossy(), &rel.tarball])?;
        let sums = String::from_utf8_lossy(&curl(&[&rel.sha256])?).into_owned();
        let want = sums.split_whitespace().next().unwrap_or_default().to_ascii_lowercase();
        let got: String = Sha256::digest(std::fs::read(&tar)?).iter().map(|b| format!("{b:02x}")).collect();
        if want != got {
            return Err(io::Error::other("the download doesn't match its checksum; nothing was changed"));
        }
        let st = Command::new("tar").arg("-xzf").arg(&tar).arg("-C").arg(&work).status()?;
        if !st.success() {
            return Err(io::Error::other("couldn't unpack the download"));
        }
        let new = work.join(format!("kinglet-{}", rel.version)).join("kinglet");
        // Copied next to the program, then renamed over it: the swap is all or nothing.
        let staged = dir.join(".kinglet-update");
        std::fs::copy(&new, &staged)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))?;
        std::fs::rename(&staged, exe).inspect_err(|_| {
            let _ = std::fs::remove_file(&staged);
        })
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

/// Starts the (new) program; the caller then closes this window.
pub fn restart() -> io::Result<()> {
    // A moment later, so this window has saved and let go of its panes first.
    Command::new("sh").arg("-c").arg("sleep 1; exec \"$0\"").arg(exe()).spawn().map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_number() {
        assert!(newer("0.1.10", "0.1.9"));
        assert!(newer("v0.2.0", "0.1.9"));
        assert!(!newer("0.1.2", "0.1.2"));
        assert!(!newer("0.1.1", "0.1.2"));
    }

    /// `cargo test live_update -- --ignored` (downloads the latest release from GitHub).
    #[test]
    #[ignore]
    fn live_update_installs_the_latest_release() {
        let rel = latest_after("0.0.1").unwrap().expect("a release newer than 0.0.1");
        assert!(latest_after(&rel.version).unwrap().is_none(), "nothing newer than the latest");
        let dir = std::env::temp_dir().join(format!("kinglet-update-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("kinglet");
        std::fs::write(&exe, b"old").unwrap();
        install_to(&rel, &exe).unwrap();
        let new = std::fs::read(&exe).unwrap();
        assert!(new.starts_with(b"\x7fELF"), "a program");
        let tag = format!("Kinglet {}", rel.version);
        assert!(new.windows(tag.len()).any(|w| w == tag.as_bytes()), "the release's version");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&exe).unwrap().permissions().mode() & 0o777, 0o755);
        assert!(!dir.join(".kinglet-update").exists(), "nothing left over");
        let _ = std::fs::remove_dir_all(dir);
    }
}
