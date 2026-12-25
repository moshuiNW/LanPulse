use eframe::egui::{
    self, Color32, FontData, FontDefinitions, FontFamily, FontId, Rounding, Stroke, TextStyle, Vec2,
};

#[derive(Clone, Copy)]
pub struct ThemePalette {
    pub canvas_bg: Color32,
    pub card_bg: Color32,
    pub elevated_bg: Color32,
    pub border: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub accent: Color32,
    pub accent_green: Color32,
    pub accent_red: Color32,
    pub accent_amber: Color32,
    pub accent_violet: Color32,
    pub accent_teal: Color32,
    pub row_hover: Color32,
}

impl ThemePalette {
    pub fn dark() -> Self {
        Self {
            canvas_bg: Color32::from_rgb(13, 17, 23),
            card_bg: Color32::from_rgb(22, 27, 34),
            elevated_bg: Color32::from_rgb(33, 38, 45),
            border: Color32::from_rgb(48, 54, 61),
            text_primary: Color32::from_rgb(240, 246, 252),
            text_secondary: Color32::from_rgb(139, 148, 158),
            accent: Color32::from_rgb(56, 189, 248),
            accent_green: Color32::from_rgb(16, 185, 129),
            accent_red: Color32::from_rgb(239, 68, 68),
            accent_amber: Color32::from_rgb(245, 158, 11),
            accent_violet: Color32::from_rgb(167, 139, 250),
            accent_teal: Color32::from_rgb(45, 212, 191),
            row_hover: Color32::from_rgb(30, 41, 59),
        }
    }

    pub fn light() -> Self {
        Self {
            canvas_bg: Color32::from_rgb(243, 246, 250),
            card_bg: Color32::from_rgb(255, 255, 255),
            elevated_bg: Color32::from_rgb(241, 245, 249),
            border: Color32::from_rgb(220, 227, 235),
            text_primary: Color32::from_rgb(15, 23, 42),
            text_secondary: Color32::from_rgb(100, 116, 139),
            accent: Color32::from_rgb(2, 132, 199),
            accent_green: Color32::from_rgb(5, 150, 105),
            accent_red: Color32::from_rgb(220, 38, 38),
            accent_amber: Color32::from_rgb(217, 119, 6),
            accent_violet: Color32::from_rgb(124, 58, 237),
            accent_teal: Color32::from_rgb(13, 148, 136),
            row_hover: Color32::from_rgb(236, 244, 255),
        }
    }
}

pub fn apply_modern_style(ctx: &egui::Context, dark: bool) {
    let palette = if dark {
        ThemePalette::dark()
    } else {
        ThemePalette::light()
    };

    let mut style = (*ctx.style()).clone();
    style.text_styles = [
        (TextStyle::Heading, FontId::new(20.0, FontFamily::Proportional)),
        (TextStyle::Body, FontId::new(14.0, FontFamily::Proportional)),
        (TextStyle::Monospace, FontId::new(13.5, FontFamily::Monospace)),
        (TextStyle::Button, FontId::new(13.5, FontFamily::Proportional)),
        (TextStyle::Small, FontId::new(12.5, FontFamily::Proportional)),
    ]
    .into();

    style.spacing.button_padding = Vec2::new(10.0, 5.0);
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.interact_size.y = 28.0;

    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    visuals.panel_fill = palette.canvas_bg;
    visuals.window_fill = palette.card_bg;
    visuals.extreme_bg_color = palette.elevated_bg;
    visuals.faint_bg_color = if dark {
        Color32::from_rgb(26, 32, 42)
    } else {
        Color32::from_rgb(248, 250, 252)
    };
    visuals.widgets.noninteractive.bg_fill = palette.card_bg;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, palette.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, palette.text_primary);
    visuals.widgets.inactive.bg_fill = palette.elevated_bg;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, palette.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, palette.text_primary);
    visuals.widgets.hovered.bg_fill = palette.row_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, palette.accent);
    visuals.widgets.active.bg_fill = palette.accent.linear_multiply(0.25);
    visuals.selection.bg_fill = palette.accent.linear_multiply(0.25);
    visuals.selection.stroke = Stroke::new(1.0_f32, palette.accent);
    visuals.window_rounding = Rounding::same(10.0);
    visuals.widgets.inactive.rounding = Rounding::same(6.0);
    visuals.widgets.hovered.rounding = Rounding::same(6.0);
    visuals.widgets.active.rounding = Rounding::same(6.0);
    style.visuals = visuals;

    ctx.set_style(style);
}

/// Loads system CJK font as a fallback (appended after default Latin & symbol fonts)
/// so Latin glyphs, numbers, and UI symbols stay sharp without tofu boxes.
pub fn install_cjk_fonts(ctx: &egui::Context) {
    let candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    ];

    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = FontDefinitions::default();
            fonts
                .font_data
                .insert("sys_cjk".to_owned(), FontData::from_owned(bytes));
            // Push at the end as fallback so built-in proportional/symbol fonts handle Latin & symbols first
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .push("sys_cjk".to_owned());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("sys_cjk".to_owned());
            ctx.set_fonts(fonts);
            return;
        }
    }
}

/// Synchronizes the native Windows 10/11 DWM title bar (dark/light mode, caption background,
/// title text, and window border) with LanPulse's active `ThemePalette` so the title bar and
/// top toolbar blend seamlessly with zero visual seam.
#[cfg(windows)]
pub fn sync_windows_titlebar(dark: bool) {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::EnumThreadWindows;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThreadId() -> u32;
    }

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: HWND,
            dw_attribute: u32,
            pv_attribute: *const std::ffi::c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    fn colorref(c: Color32) -> u32 {
        (c.r() as u32) | ((c.g() as u32) << 8) | ((c.b() as u32) << 16)
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let is_dark = lparam != 0;
        let palette = if is_dark {
            ThemePalette::dark()
        } else {
            ThemePalette::light()
        };

        let dark_val: i32 = if is_dark { 1 } else { 0 };
        let caption_col: u32 = colorref(palette.card_bg);
        let text_col: u32 = colorref(palette.text_primary);
        let border_col: u32 = colorref(palette.border);

        // Windows 10 2004+ & Windows 11 immersive dark/light title bar buttons
        let _ = DwmSetWindowAttribute(
            hwnd,
            20, // DWMWA_USE_IMMERSIVE_DARK_MODE
            &dark_val as *const i32 as *const _,
            std::mem::size_of::<i32>() as u32,
        );
        // Fallback for Windows 10 1903/1909
        let _ = DwmSetWindowAttribute(
            hwnd,
            19,
            &dark_val as *const i32 as *const _,
            std::mem::size_of::<i32>() as u32,
        );
        // Windows 11 exact caption background, text color, and outer border color
        let _ = DwmSetWindowAttribute(
            hwnd,
            35, // DWMWA_CAPTION_COLOR
            &caption_col as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            36, // DWMWA_TEXT_COLOR
            &text_col as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            34, // DWMWA_BORDER_COLOR
            &border_col as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        1
    }

    unsafe {
        let tid = GetCurrentThreadId();
        let _ = EnumThreadWindows(tid, Some(enum_cb), if dark { 1 } else { 0 });
    }
}

#[cfg(not(windows))]
pub fn sync_windows_titlebar(_dark: bool) {}
