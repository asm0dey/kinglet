//! Kinglet: a Linux client for Rex terminal servers (sessions, tabs, split panes) on libghostty.

mod app;
mod hold;
mod layout;
mod resume;
mod rex;
mod ssh;
mod status;
mod term;
mod theme;
mod update;

fn main() -> eframe::Result {
    let _ = update::exe(); // its path, before an update can replace the file
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--hold") {
        // The keeper of one pane (see hold.rs); never opens a window.
        let sock = args.get(2).map(std::path::PathBuf::from).expect("--hold needs a socket path");
        if let Err(e) = hold::run(&sock) {
            eprintln!("rex keeper: {e}");
            std::process::exit(1);
        }
        std::process::exit(0);
    }
    let screenshot = args.iter().position(|a| a == "--screenshot").and_then(|i| args.get(i + 1)).map(std::path::PathBuf::from);
    let mut viewport = egui::ViewportBuilder::default().with_title("Kinglet").with_app_id("kinglet").with_inner_size([1280.0, 800.0]).with_min_inner_size([640.0, 400.0]);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/kinglet.png")) {
        viewport = viewport.with_icon(icon);
    }
    if screenshot.is_some() {
        // Wayland compositors stop sending frames to a window that isn't shown, so the check
        // draws through X11 (XWayland), which keeps drawing.
        if std::env::var_os("DISPLAY").is_some() {
            // SAFETY: still single-threaded here.
            unsafe { std::env::remove_var("WAYLAND_DISPLAY") };
        }
        // A check must never take focus from what the person is doing.
        viewport = viewport.with_active(false);
    }
    let options = eframe::NativeOptions { viewport, clipboard_shortcuts: false, ..Default::default() };
    eframe::run_native("Kinglet", options, Box::new(move |cc| Ok(Box::new(app::RexApp::new(&cc.egui_ctx, screenshot)))))
}
