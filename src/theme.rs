//! Terminal colour themes (palettes taken from the original's theme list) and UI colours derived from them.

use egui::Color32;

#[derive(serde::Deserialize, Clone)]
pub struct ThemeDef {
    pub id: String,
    pub name: String,
    pub dark: bool,
    pub bg: String,
    pub fg: String,
    pub cursor: String,
    pub sel_bg: String,
    pub sel_fg: String,
    pub ansi: Vec<String>,
}

#[derive(Clone)]
pub struct Theme {
    pub id: String,
    pub name: String,
    pub dark: bool,
    pub bg: Color32,
    pub fg: Color32,
    pub cursor: Color32,
    pub sel_bg: Color32,
    /// Text colour of selected cells, so they stay readable on `sel_bg`.
    pub sel_fg: Color32,
    pub ansi: [Color32; 16],
}

pub fn hex(s: &str) -> Color32 {
    let s = s.trim_start_matches('#');
    let v = u32::from_str_radix(s, 16).unwrap_or(0);
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

pub fn all() -> Vec<Theme> {
    let defs: Vec<ThemeDef> = serde_json::from_str(include_str!("../assets/themes.json")).expect("themes.json");
    defs.into_iter()
        .map(|d| {
            let mut ansi = [Color32::GRAY; 16];
            for (i, c) in d.ansi.iter().take(16).enumerate() {
                ansi[i] = hex(c);
            }
            Theme {
                id: d.id,
                name: d.name,
                dark: d.dark,
                bg: hex(&d.bg),
                fg: hex(&d.fg),
                cursor: hex(&d.cursor),
                sel_bg: hex(&d.sel_bg),
                sel_fg: hex(&d.sel_fg),
                ansi,
            }
        })
        .collect()
}

pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let l = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(l(a.r(), b.r()), l(a.g(), b.g()), l(a.b(), b.b()))
}

impl Theme {
    /// xterm 256-colour palette on top of the theme's 16.
    pub fn indexed(&self, i: u8) -> Color32 {
        match i {
            0..=15 => self.ansi[i as usize],
            16..=231 => {
                let i = i - 16;
                let lv = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
                Color32::from_rgb(lv(i / 36), lv((i / 6) % 6), lv(i % 6))
            }
            _ => {
                let g = 8 + (i - 232) * 10;
                Color32::from_rgb(g, g, g)
            }
        }
    }
    /// Sidebar / chrome surface, a step away from the terminal background.
    pub fn chrome(&self) -> Color32 {
        mix(self.bg, if self.dark { Color32::BLACK } else { Color32::from_rgb(225, 225, 225) }, 0.35)
    }
    pub fn raised(&self) -> Color32 {
        mix(self.bg, self.fg, 0.08)
    }
    pub fn muted(&self) -> Color32 {
        mix(self.bg, self.fg, 0.55)
    }
    pub fn line(&self) -> Color32 {
        mix(self.bg, self.fg, 0.14)
    }
    pub fn accent(&self) -> Color32 {
        self.cursor
    }
}
