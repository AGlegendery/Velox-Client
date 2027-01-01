use gtk4::gdk;
use gtk4::CssProvider;
use libadwaita as adw;

#[derive(Debug, Clone, Copy)]
pub struct ParticlePalette {
    pub idle: (f64, f64, f64),
    pub connecting: (f64, f64, f64),
    pub connected: (f64, f64, f64),
    pub low_speed: (f64, f64, f64),
    pub stalled: (f64, f64, f64),
    pub scatter: (f64, f64, f64),
    pub hero_glow_alpha: f64,
    pub is_light: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ThemeDef {
    pub id: &'static str,
    pub name_en: &'static str,
    pub name_fa: &'static str,
    pub desc_en: &'static str,
    pub desc_fa: &'static str,
    pub is_dark: bool,
    pub window_bg: &'static str,
    pub sidebar_bg: &'static str,
    pub card_bg: &'static str,
    pub dialog_bg: &'static str,
    pub header_bg: &'static str,
    pub fg: &'static str,
    pub muted_fg: &'static str,
    pub border: &'static str,
    pub accent: &'static str,
    pub accent_fg: &'static str,
    pub connected: &'static str,
    pub hero_grad_start: &'static str,
    pub hero_grad_end: &'static str,
    pub particles: ParticlePalette,
}

pub const THEMES: &[ThemeDef] = &[
    ThemeDef {
        id: "adwaita-obsidian",
        name_en: "Adwaita Obsidian",
        name_fa: "آدوایتا اوبسیدین",
        desc_en: "Refined native dark · Electric blue",
        desc_fa: "تیره اصیل لینوکس · آبی الکتریک",
        is_dark: true,
        window_bg: "#181a22",
        sidebar_bg: "#1e212b",
        card_bg: "#242836",
        dialog_bg: "#212532",
        header_bg: "#1a1d26",
        fg: "#f3f5fa",
        muted_fg: "#9aa5bb",
        border: "rgba(255, 255, 255, 0.09)",
        accent: "#3584e4",
        accent_fg: "#ffffff",
        connected: "#2ec27e",
        hero_grad_start: "#252f45",
        hero_grad_end: "#1c2232",
        particles: ParticlePalette {
            idle: (0.64, 0.74, 0.92),
            connecting: (0.36, 0.72, 1.00),
            connected: (0.24, 0.86, 0.59),
            low_speed: (0.98, 0.74, 0.24),
            stalled: (0.96, 0.36, 0.45),
            scatter: (0.56, 0.76, 0.99),
            hero_glow_alpha: 0.16,
            is_light: false,
        },
    },
    ThemeDef {
        id: "adwaita-pearl",
        name_en: "Adwaita Pearl",
        name_fa: "آدوایتا مرواریدی",
        desc_en: "Airy native light · Crisp sapphire",
        desc_fa: "روشن و چشم‌نواز · آبی یاقوتی",
        is_dark: false,
        window_bg: "#f3f5f9",
        sidebar_bg: "#e7ebf3",
        card_bg: "#ffffff",
        dialog_bg: "#f8f9fc",
        header_bg: "#eef1f7",
        fg: "#181d27",
        muted_fg: "#546077",
        border: "rgba(18, 28, 45, 0.12)",
        accent: "#1c71d8",
        accent_fg: "#ffffff",
        connected: "#1f9d63",
        hero_grad_start: "#ffffff",
        hero_grad_end: "#eaf2fd",
        particles: ParticlePalette {
            idle: (0.28, 0.46, 0.75),
            connecting: (0.11, 0.44, 0.85),
            connected: (0.10, 0.62, 0.39),
            low_speed: (0.85, 0.52, 0.04),
            stalled: (0.84, 0.18, 0.28),
            scatter: (0.20, 0.48, 0.84),
            hero_glow_alpha: 0.11,
            is_light: true,
        },
    },
    ThemeDef {
        id: "nordic-aurora",
        name_en: "Nordic Aurora",
        name_fa: "شفق شمالی (نورد)",
        desc_en: "Polar slate · Frost cyan & aurora",
        desc_fa: "تیره قطبی · آبی یخی و شفق",
        is_dark: true,
        window_bg: "#242933",
        sidebar_bg: "#2b303c",
        card_bg: "#333947",
        dialog_bg: "#2e3440",
        header_bg: "#262b36",
        fg: "#eceff4",
        muted_fg: "#a7b4c8",
        border: "rgba(216, 222, 233, 0.10)",
        accent: "#88c0d0",
        accent_fg: "#191e26",
        connected: "#a3be8c",
        hero_grad_start: "#303d50",
        hero_grad_end: "#28303e",
        particles: ParticlePalette {
            idle: (0.65, 0.78, 0.86),
            connecting: (0.53, 0.75, 0.82),
            connected: (0.64, 0.75, 0.55),
            low_speed: (0.92, 0.80, 0.55),
            stalled: (0.78, 0.40, 0.45),
            scatter: (0.51, 0.65, 0.78),
            hero_glow_alpha: 0.17,
            is_light: false,
        },
    },
    ThemeDef {
        id: "catppuccin-mocha",
        name_en: "Catppuccin Mocha",
        name_fa: "کت‌پوچین موکا",
        desc_en: "Velvet twilight · Lavender & mint",
        desc_fa: "مخملی شب · اسطوخودوس و نعناع",
        is_dark: true,
        window_bg: "#181825",
        sidebar_bg: "#1e1e2e",
        card_bg: "#28283d",
        dialog_bg: "#232336",
        header_bg: "#1b1b2b",
        fg: "#cdd6f4",
        muted_fg: "#9ba3c4",
        border: "rgba(205, 214, 244, 0.10)",
        accent: "#89b4fa",
        accent_fg: "#11111b",
        connected: "#a6e3a1",
        hero_grad_start: "#2e2c4a",
        hero_grad_end: "#212136",
        particles: ParticlePalette {
            idle: (0.71, 0.75, 0.99),
            connecting: (0.54, 0.71, 0.98),
            connected: (0.65, 0.89, 0.63),
            low_speed: (0.98, 0.88, 0.65),
            stalled: (0.95, 0.55, 0.66),
            scatter: (0.80, 0.65, 0.97),
            hero_glow_alpha: 0.18,
            is_light: false,
        },
    },
    ThemeDef {
        id: "emerald-abyss",
        name_en: "Emerald Abyss",
        name_fa: "زمردی عمیق",
        desc_en: "Midnight forest · Bioluminescent teal",
        desc_fa: "جنگل نیمه‌شب · زمردی درخشان",
        is_dark: true,
        window_bg: "#0b1412",
        sidebar_bg: "#101d19",
        card_bg: "#172a25",
        dialog_bg: "#13231f",
        header_bg: "#0e1916",
        fg: "#eaf7f2",
        muted_fg: "#8ab0a4",
        border: "rgba(52, 211, 153, 0.14)",
        accent: "#10b981",
        accent_fg: "#041a13",
        connected: "#34d399",
        hero_grad_start: "#13362c",
        hero_grad_end: "#0f221d",
        particles: ParticlePalette {
            idle: (0.45, 0.76, 0.66),
            connecting: (0.18, 0.84, 0.76),
            connected: (0.20, 0.87, 0.61),
            low_speed: (0.98, 0.75, 0.24),
            stalled: (0.96, 0.39, 0.46),
            scatter: (0.38, 0.88, 0.76),
            hero_glow_alpha: 0.20,
            is_light: false,
        },
    },
    ThemeDef {
        id: "rose-pine-moon",
        name_en: "Rosé Pine Moon",
        name_fa: "رز پاین ماهتابی",
        desc_en: "Warm plum dusk · Iris & foam",
        desc_fa: "ارغوانی گرم · زنبق و فیروزه‌ای",
        is_dark: true,
        window_bg: "#1f1d2e",
        sidebar_bg: "#26233a",
        card_bg: "#312c4a",
        dialog_bg: "#2a2640",
        header_bg: "#221f34",
        fg: "#e0def4",
        muted_fg: "#a49fc0",
        border: "rgba(224, 222, 244, 0.10)",
        accent: "#c4a7e7",
        accent_fg: "#191724",
        connected: "#9ccfd8",
        hero_grad_start: "#3b3259",
        hero_grad_end: "#27233d",
        particles: ParticlePalette {
            idle: (0.77, 0.65, 0.91),
            connecting: (0.77, 0.65, 0.91),
            connected: (0.61, 0.81, 0.85),
            low_speed: (0.96, 0.76, 0.47),
            stalled: (0.92, 0.44, 0.57),
            scatter: (0.92, 0.74, 0.73),
            hero_glow_alpha: 0.19,
            is_light: false,
        },
    },
];

pub fn find_theme(id: &str) -> &'static ThemeDef {
    THEMES
        .iter()
        .find(|t| t.id == id)
        .unwrap_or(&THEMES[0])
}

pub fn apply_theme(provider: &CssProvider, theme: &ThemeDef) {
    let style_mgr = adw::StyleManager::default();
    style_mgr.set_color_scheme(if theme.is_dark {
        adw::ColorScheme::ForceDark
    } else {
        adw::ColorScheme::ForceLight
    });

    let css = build_theme_css(theme);
    provider.load_from_string(&css);

    if let Some(display) = gdk::Display::default() {
        gtk4::style_context_add_provider_for_display(
            &display,
            provider,
            gtk4::STYLE_PROVIDER_PRIORITY_USER,
        );
    }
}

fn build_theme_css(t: &ThemeDef) -> String {
    let warn_fg = if t.is_dark { "#fcd34d" } else { "#92400e" };
    let warn_border = if t.is_dark {
        "rgba(245, 158, 11, 0.46)"
    } else {
        "rgba(217, 119, 6, 0.38)"
    };

    let err_bg = if t.is_dark {
        "rgba(244, 63, 94, 0.20)"
    } else {
        "rgba(225, 29, 72, 0.12)"
    };
    let err_solid_bg = if t.is_dark { "#3d1c26" } else { "#ffe4e8" };
    let err_fg = if t.is_dark { "#fda4af" } else { "#9f1239" };
    let err_border = if t.is_dark {
        "rgba(244, 63, 94, 0.52)"
    } else {
        "rgba(225, 29, 72, 0.42)"
    };

    let warn_solid_bg = if t.is_dark { "#3a2e16" } else { "#fef3c7" };

    let destructive_bg = if t.is_dark { "#e11d48" } else { "#c01c28" };
    let destructive_fg = "#ffffff";
    let destructive_text = if t.is_dark { "#fb7185" } else { "#c01c28" };

    let ok_pill_bg = if t.is_dark {
        format!("color-mix(in srgb, {} 18%, {})", t.connected, t.dialog_bg)
    } else {
        format!("color-mix(in srgb, {} 14%, #ffffff)", t.connected)
    };
    let neutral_pill_bg = if t.is_dark {
        format!("color-mix(in srgb, {} 86%, transparent)", t.window_bg)
    } else {
        "rgba(241, 245, 250, 0.94)".to_string()
    };
    let conn_pill_bg = if t.is_dark {
        format!("color-mix(in srgb, {} 20%, {})", t.accent, t.dialog_bg)
    } else {
        format!("color-mix(in srgb, {} 14%, #ffffff)", t.accent)
    };

    let row_hover = if t.is_dark {
        "rgba(255, 255, 255, 0.05)"
    } else {
        "rgba(0, 0, 0, 0.04)"
    };
    let row_selected = if t.is_dark {
        "rgba(255, 255, 255, 0.09)"
    } else {
        "rgba(28, 113, 216, 0.12)"
    };
    let hero_shadow = if t.is_dark {
        "0 12px 32px rgba(0, 0, 0, 0.36)"
    } else {
        "0 8px 24px rgba(15, 23, 42, 0.09)"
    };

    // NOTE: Include BOTH modern Libadwaita 1.6+ CSS custom properties (`:root { --* }`)
    // AND legacy `@define-color` so our themes look lush on Libadwaita 1.4, 1.5, 1.6, and 1.10!
    format!(
        r#"
:root {{
    --window-bg-color: {window_bg};
    --window-fg-color: {fg};
    --view-bg-color: {window_bg};
    --view-fg-color: {fg};
    --sidebar-bg-color: {sidebar_bg};
    --sidebar-fg-color: {fg};
    --sidebar-backdrop-color: {sidebar_bg};
    --headerbar-bg-color: {header_bg};
    --headerbar-fg-color: {fg};
    --headerbar-backdrop-color: {header_bg};
    --card-bg-color: {card_bg};
    --card-fg-color: {fg};
    --dialog-bg-color: {dialog_bg};
    --dialog-fg-color: {fg};
    --popover-bg-color: {dialog_bg};
    --popover-fg-color: {fg};
    --accent-bg-color: {accent};
    --accent-fg-color: {accent_fg};
    --accent-color: {accent};
    --destructive-bg-color: {destructive_bg};
    --destructive-fg-color: {destructive_fg};
    --destructive-color: {destructive_text};
    --success-color: {connected};
    --warning-color: {warn_fg};
    --error-color: {err_fg};
}}

@define-color destructive_bg_color {destructive_bg};
@define-color destructive_fg_color {destructive_fg};
@define-color destructive_color {destructive_text};

@define-color window_bg_color {window_bg};
@define-color window_fg_color {fg};
@define-color view_bg_color {window_bg};
@define-color view_fg_color {fg};
@define-color sidebar_bg_color {sidebar_bg};
@define-color sidebar_fg_color {fg};
@define-color headerbar_bg_color {header_bg};
@define-color headerbar_fg_color {fg};
@define-color card_bg_color {card_bg};
@define-color card_fg_color {fg};
@define-color dialog_bg_color {dialog_bg};
@define-color dialog_fg_color {fg};
@define-color popover_bg_color {dialog_bg};
@define-color popover_fg_color {fg};
@define-color accent_bg_color {accent};
@define-color accent_fg_color {accent_fg};
@define-color accent_color {accent};

window {{
    font-family: "Adwaita Sans", "Vazirmatn", "Inter", "Noto Sans", sans-serif;
    background-color: {window_bg};
    color: {fg};
}}

list.boxed-list {{
    background-color: {card_bg};
    border: 1px solid {border};
}}

list.boxed-list > row {{
    background-color: {card_bg};
}}

.velox-sidebar {{
    background-color: {sidebar_bg};
}}

.velox-sidebar list.navigation-sidebar {{
    background: transparent;
    padding: 6px 8px;
}}

.velox-sidebar list.navigation-sidebar row {{
    border-radius: 12px;
    margin-bottom: 4px;
    padding: 4px 6px;
    border: 1px solid transparent;
    transition: background-color 150ms ease, border-color 150ms ease;
}}

.velox-sidebar list.navigation-sidebar row:hover {{
    background-color: {row_hover};
}}

.velox-sidebar list.navigation-sidebar row:selected {{
    background-color: {row_selected};
    border: 1px solid alpha({accent}, 0.50);
}}

.velox-muted {{
    color: {muted_fg};
}}

.velox-mono {{
    font-family: "Adwaita Mono", "JetBrains Mono", monospace;
    font-feature-settings: "tnum";
}}

.velox-import-pill {{
    border-radius: 999px;
    padding: 5px 13px;
    font-size: 12.5px;
    font-weight: 700;
    background-color: alpha({accent}, 0.22);
    color: {fg};
    border: 1px solid alpha({accent}, 0.50);
}}

.velox-import-pill:hover {{
    background-color: alpha({accent}, 0.32);
}}

.velox-hero-frame {{
    border-radius: 18px;
    background-image: linear-gradient(135deg, {hero_grad_start}, {hero_grad_end});
    border: 1px solid {border};
    box-shadow: {hero_shadow};
}}

.velox-hero-frame.state-connected {{
    border: 1px solid alpha({connected}, 0.52);
}}

.velox-hero-frame.state-connecting {{
    border: 1px solid alpha({accent}, 0.58);
}}

.velox-hero-frame.state-low-speed {{
    border: 1px solid {warn_border};
}}

.velox-hero-frame.state-reconnecting {{
    border: 1px solid {err_border};
}}

.velox-status-pill {{
    border-radius: 999px;
    padding: 4px 12px;
    font-size: 12px;
    font-weight: 700;
    background-color: {neutral_pill_bg};
    color: {muted_fg};
    border: 1px solid {border};
}}

.velox-status-pill.connected {{
    background-color: {ok_pill_bg};
    color: {connected};
    border-color: alpha({connected}, 0.42);
}}

.velox-status-pill.connecting {{
    background-color: {conn_pill_bg};
    color: {accent};
    border-color: alpha({accent}, 0.45);
}}

.velox-status-pill.wireguard {{
    background-color: alpha({accent}, 0.16);
    color: {accent};
    border-color: alpha({accent}, 0.42);
}}

.velox-status-pill.low-speed {{
    background-color: {warn_solid_bg};
    color: {warn_fg};
    border-color: {warn_border};
}}

.velox-status-pill.reconnecting {{
    background-color: {err_solid_bg};
    color: {err_fg};
    border-color: {err_border};
}}

.velox-connect-btn {{
    border-radius: 999px;
    padding: 12px 28px;
    font-weight: 700;
    font-size: 14px;
    background-color: {accent};
    color: {accent_fg};
    box-shadow: 0 4px 18px alpha({accent}, 0.36);
    transition: all 160ms ease;
}}

.velox-connect-btn:hover {{
    filter: brightness(1.08);
}}

.velox-connect-btn.connected {{
    background-color: {err_solid_bg};
    color: {err_fg};
    border: 1px solid {err_border};
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.22);
}}

.velox-connect-btn.connected:hover {{
    filter: brightness(1.10);
}}

.velox-connect-btn.connecting {{
    background-color: {warn_solid_bg};
    color: {warn_fg};
    border: 1px solid {warn_border};
    box-shadow: none;
}}

.velox-banner-warn {{
    border-radius: 12px;
    padding: 10px 14px;
    background-color: {warn_solid_bg};
    border: 1px solid {warn_border};
    color: {warn_fg};
    font-size: 12.5px;
    font-weight: 600;
}}

.velox-banner-error {{
    border-radius: 12px;
    padding: 10px 14px;
    background-color: {err_solid_bg};
    border: 1px solid {err_border};
    color: {err_fg};
    font-size: 12.5px;
    font-weight: 600;
}}

.velox-pill-danger {{
    border-radius: 999px;
    padding: 5px 13px;
    font-size: 12px;
    font-weight: 600;
    background-color: {err_bg};
    color: {err_fg};
    border: 1px solid {err_border};
}}

.velox-pill-danger:hover {{
    filter: brightness(1.12);
}}

.velox-flat-danger {{
    border-radius: 999px;
    padding: 6px 14px;
    font-size: 12.5px;
    font-weight: 600;
    color: {err_fg};
    background-color: transparent;
}}

.velox-flat-danger:hover {{
    background-color: {err_bg};
}}

.velox-hero-telemetry {{
    border-radius: 12px;
    padding: 7px 12px;
    background-color: {neutral_pill_bg};
    border: 1px solid {border};
    font-size: 12px;
}}

.velox-theme-badge {{
    border-radius: 999px;
    padding: 2px 7px;
    font-size: 11px;
    font-weight: 600;
    background-color: alpha({fg}, 0.08);
    color: {muted_fg};
}}

.velox-drop-box {{
    border-radius: 12px;
    border: 1.5px dashed alpha({fg}, 0.22);
    padding: 11px 10px;
    color: {muted_fg};
    background-color: transparent;
    transition: all 140ms ease;
}}

.velox-drop-box:hover,
.velox-drop-box.velox-drop-active {{
    border-color: {accent};
    color: {fg};
    background-color: alpha({accent}, 0.14);
    box-shadow: 0 0 0 2px alpha({accent}, 0.25);
}}

.velox-dot {{
    min-width: 9px;
    min-height: 9px;
    border-radius: 999px;
    background-color: alpha({fg}, 0.25);
}}

.velox-dot.connected {{
    background-color: {connected};
}}

.velox-dot.connecting {{
    background-color: {accent};
}}

.velox-dot.low-speed {{
    background-color: #f59e0b;
}}

.velox-dot.reconnecting {{
    background-color: #f43f5e;
}}

.velox-lab-bar {{
    border-radius: 13px;
    padding: 7px 12px;
    background-color: {card_bg};
    border: 1px solid alpha({accent}, 0.30);
}}

.velox-lab-chip {{
    border-radius: 999px;
    padding: 4px 11px;
    font-size: 12px;
    font-weight: 600;
}}

.velox-lab-chip.active {{
    background-color: alpha({accent}, 0.22);
    color: {accent};
    border: 1px solid alpha({accent}, 0.45);
}}

.velox-log-view {{
    font-family: "Adwaita Mono", "JetBrains Mono", monospace;
    font-size: 12px;
    background-color: {window_bg};
    color: {fg};
    border-radius: 10px;
    padding: 8px;
}}

.velox-theme-card {{
    border-radius: 14px;
    padding: 10px;
    background-color: {card_bg};
    border: 1.5px solid {border};
    transition: border-color 140ms ease, background-color 140ms ease;
}}

.velox-theme-card:hover {{
    border-color: alpha({accent}, 0.55);
}}

.velox-theme-card.active {{
    border: 2px solid {accent};
    background-color: alpha({accent}, 0.12);
}}

.velox-compat-chip {{
    border-radius: 8px;
    padding: 4px 10px;
    font-size: 12px;
    background-color: alpha({connected}, 0.15);
    color: {connected};
}}

banner.velox-deps-banner > revealer > widget {{
    background-color: {warn_solid_bg};
    color: {warn_fg};
    border-bottom: 1px solid {warn_border};
}}

banner.velox-deps-banner button {{
    background-color: alpha({warn_fg}, 0.16);
    color: {warn_fg};
    border: 1px solid {warn_border};
    font-weight: 700;
}}

banner.velox-deps-banner button:hover {{
    background-color: alpha({warn_fg}, 0.26);
}}

banner.velox-update-banner > revealer > widget {{
    background-color: {ok_pill_bg};
    color: {connected};
    border-bottom: 1px solid alpha({connected}, 0.40);
}}

banner.velox-update-banner button {{
    background-color: alpha({connected}, 0.18);
    color: {connected};
    border: 1px solid alpha({connected}, 0.48);
    font-weight: 700;
}}

banner.velox-update-banner button:hover {{
    background-color: alpha({connected}, 0.30);
}}

/* Workspace dropdown button in sidebar top-left */
.velox-ws-btn {{
    border-radius: 10px;
    padding: 4px 10px;
    font-weight: 700;
    font-size: 13.5px;
    background-color: transparent;
    color: {fg};
    border: 1px solid transparent;
    transition: background-color 140ms ease, border-color 140ms ease;
}}

.velox-ws-btn:hover,
.velox-ws-btn:checked {{
    background-color: {row_hover};
    border-color: {border};
}}

.velox-ws-btn.proton-active {{
    background-color: alpha({accent}, 0.16);
    border-color: alpha({accent}, 0.42);
}}

.velox-ws-popover-btn {{
    border-radius: 10px;
    padding: 8px 10px;
    background-color: transparent;
    color: {fg};
}}

.velox-ws-popover-btn:hover {{
    background-color: {row_hover};
}}

.velox-ws-popover-btn.active {{
    background-color: alpha({accent}, 0.16);
}}

.velox-ws-count {{
    border-radius: 999px;
    padding: 1px 7px;
    font-size: 11px;
    font-weight: 700;
    background-color: alpha({fg}, 0.10);
    color: {muted_fg};
}}

/* Proton workspace header control card */
.velox-proton-panel {{
    border-radius: 14px;
    padding: 10px 11px;
    margin: 6px 10px 2px 10px;
    background-color: {card_bg};
    border: 1px solid alpha({accent}, 0.30);
}}

.velox-proton-badge {{
    border-radius: 999px;
    padding: 2px 8px;
    font-size: 10.5px;
    font-weight: 700;
    background-color: alpha({accent}, 0.20);
    color: {accent};
}}

.velox-proton-badge.iran {{
    background-color: {warn_solid_bg};
    color: {warn_fg};
    border: 1px solid {warn_border};
}}

.velox-proton-progress trough {{
    min-height: 6px;
    border-radius: 999px;
    background-color: alpha({fg}, 0.10);
}}

.velox-proton-progress progress {{
    min-height: 6px;
    border-radius: 999px;
    background-color: {accent};
}}

/* Sidebar Pin button + Drag-to-Reorder visuals */
.velox-sidebar list.navigation-sidebar row.velox-row-pinned {{
    background-color: alpha({accent}, 0.07);
    border-left: 3px solid alpha({accent}, 0.72);
}}

.velox-sidebar list.navigation-sidebar row.velox-row-dragging {{
    opacity: 0.42;
}}

.velox-sidebar list.navigation-sidebar row.velox-drop-above {{
    border-top: 2px solid {accent};
}}

.velox-sidebar list.navigation-sidebar row.velox-drop-below {{
    border-bottom: 2px solid {accent};
}}

.velox-pin-btn {{
    min-width: 24px;
    min-height: 24px;
    padding: 2px;
    border-radius: 999px;
    color: alpha({muted_fg}, 0.52);
    background-color: transparent;
    transition: all 140ms ease;
}}

.velox-pin-btn:hover {{
    color: {fg};
    background-color: alpha({fg}, 0.10);
}}

.velox-pin-btn.pinned {{
    color: {accent};
    background-color: alpha({accent}, 0.18);
}}

.velox-drag-handle {{
    color: alpha({muted_fg}, 0.40);
}}

.velox-ping-pill {{
    border-radius: 999px;
    padding: 1px 6px;
    font-size: 10.5px;
    font-weight: 700;
    background-color: alpha({fg}, 0.08);
    color: {muted_fg};
}}

.velox-ping-pill.fast {{
    background-color: {ok_pill_bg};
    color: {connected};
}}

.velox-ping-pill.mid {{
    background-color: {warn_solid_bg};
    color: {warn_fg};
}}

.velox-ping-pill.slow {{
    background-color: {err_solid_bg};
    color: {err_fg};
}}
"#,
        window_bg = t.window_bg,
        sidebar_bg = t.sidebar_bg,
        card_bg = t.card_bg,
        dialog_bg = t.dialog_bg,
        header_bg = t.header_bg,
        fg = t.fg,
        muted_fg = t.muted_fg,
        border = t.border,
        accent = t.accent,
        accent_fg = t.accent_fg,
        connected = t.connected,
        destructive_bg = destructive_bg,
        destructive_fg = destructive_fg,
        destructive_text = destructive_text,
        hero_grad_start = t.hero_grad_start,
        hero_grad_end = t.hero_grad_end,
        warn_fg = warn_fg,
        warn_border = warn_border,
        warn_solid_bg = warn_solid_bg,
        err_bg = err_bg,
        err_solid_bg = err_solid_bg,
        err_fg = err_fg,
        err_border = err_border,
        ok_pill_bg = ok_pill_bg,
        neutral_pill_bg = neutral_pill_bg,
        conn_pill_bg = conn_pill_bg,
        row_hover = row_hover,
        row_selected = row_selected,
        hero_shadow = hero_shadow,
    )
}
