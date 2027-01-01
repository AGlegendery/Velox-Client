use gtk4::gdk;
use gtk4::gio;
use gtk4::glib;
use gtk4::prelude::*;
use gtk4::{
    Align, Box as GtkBox, Button, CssProvider, DragSource, DropTarget, Image, Label, ListBox,
    ListBoxRow, MenuButton, Orientation, Overlay, Popover, ProgressBar, ScrolledWindow,
    SelectionMode, Separator, Stack, TextBuffer, TextView, WrapMode,
};
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::RefCell;
use std::path::PathBuf;
use std::process::Command;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::i18n::{pango_escape, strings, Lang};
use crate::proton::api::{
    logout_proton_remote, materialize_proton_profile, ProtonSessionSecrets,
};
use crate::storage::credentials::{CredentialStore, SavedCredentials};
use crate::storage::state::{AppState, ProfileSource, VpnProfile, VpnProtocol};
use crate::system::{autostart, deps, polkit, updater};
use crate::system::deps::DependencyKind;
use crate::system::updater::{ReleaseInfo, UpdateCheckResult, CURRENT_VERSION};
use crate::ui::auth_dialog::show_auth_dialog;
use crate::ui::bypass_dialog::show_bypass_apps_dialog;
use crate::ui::deps_dialog::show_install_dependency_dialog;
use crate::ui::import_dialog::show_import_dialog;
use crate::ui::particles::{ParticleCanvas, ParticleMode};
use crate::ui::proton_wizard::show_proton_wizard;
use crate::ui::theme_dialog::show_theme_gallery;
use crate::ui::themes::{apply_theme, find_theme};
use crate::ui::tray::{SystemTray, TrayCommand, TrayProfileItem, TraySnapshot};
use crate::ui::update_dialog::show_update_dialog;
use crate::vpn::config::{import_parsed_profile, parse_config_file, parse_config_str, ParsedConfig};
use crate::vpn::killswitch::emergency_disable_killswitch;
use crate::vpn::scanner::{recommended_worker_count, start_proton_server_scan, ScanEvent, ScanStage};
use crate::vpn::{ConnectionState, LabNetworkPreset, LogLevel, VpnController, VpnEvent};

#[derive(Clone)]
pub struct WindowContext {
    window: adw::ApplicationWindow,
    toast_overlay: adw::ToastOverlay,
    css_provider: CssProvider,

    // State & engines
    app_state: Rc<RefCell<AppState>>,
    cred_store: Rc<CredentialStore>,
    vpn: Rc<RefCell<VpnController>>,
    tray: Rc<RefCell<Option<SystemTray>>>,
    lab_mode: Rc<RefCell<bool>>,
    force_quit: Rc<RefCell<bool>>,
    quit_on_close_flag: bool,
    simulate_missing_openvpn: bool,
    simulate_missing_wireguard: bool,
    openvpn_available: Rc<RefCell<bool>>,
    wireguard_available: Rc<RefCell<bool>>,
    active_missing_dep: Rc<RefCell<DependencyKind>>,
    deps_banner: adw::Banner,
    update_banner: adw::Banner,
    available_update: Rc<RefCell<Option<ReleaseInfo>>>,

    // Live runtime state
    conn_state: Rc<RefCell<ConnectionState>>,
    active_profile_id: Rc<RefCell<Option<String>>>,
    connected_since: Rc<RefCell<Option<Instant>>>,
    tunnel_ip: Rc<RefCell<Option<String>>>,
    down_bps: Rc<RefCell<u64>>,
    up_bps: Rc<RefCell<u64>>,
    latency_ms: Rc<RefCell<Option<u32>>>,
    pending_save_creds: Rc<RefCell<Option<(String, SavedCredentials)>>>,
    /// Temporary RAM-only credentials kept across a failed `pkexec` admin prompt
    /// so the user doesn't have to re-type VPN credentials if sudo/polkit failed.
    /// Still NEVER written to disk unless OpenVPN confirms `AuthSucceeded`!
    session_retry_creds: Rc<RefCell<Option<(String, SavedCredentials, bool)>>>,
    startup_error_msg: Rc<RefCell<Option<(String, String)>>>,
    last_attempted_user: Rc<RefCell<Option<String>>>,
    log_entries: Rc<RefCell<Vec<String>>>,

    // Key UI widgets we refresh dynamically
    sidebar_page: adw::NavigationPage,
    content_page: adw::NavigationPage,
    sidebar_list: ListBox,
    workspace_menu_btn: MenuButton,
    workspace_btn_label: Label,
    workspace_popover: Popover,
    workspace_popover_box: GtkBox,
    import_header_btn: Button,
    paste_header_btn: Button,
    drop_btn: Button,
    drop_btn_label: Label,

    // ProtonVPN sidebar control panel & live scan state
    proton_panel: GtkBox,
    proton_user_lbl: Label,
    proton_plan_badge: Label,
    proton_iran_badge: Label,
    proton_workers_badge: Label,
    proton_scan_progress: ProgressBar,
    proton_scan_status_lbl: Label,
    proton_scan_btn: Button,
    proton_settings_btn: Button,
    proton_scanning: Rc<RefCell<bool>>,
    proton_scan_cancel: Rc<RefCell<Option<Arc<AtomicBool>>>>,
    proton_force_iran_filter: Rc<RefCell<bool>>,
    lab_proton_secrets: Rc<RefCell<Option<ProtonSessionSecrets>>>,

    lang_btn: Button,
    theme_btn: Button,
    lab_bar: GtkBox,
    lab_lbl: Label,
    lab_btn_normal: Button,
    lab_btn_slow: Button,
    lab_btn_cut: Button,
    lab_btn_restore: Button,
    lab_btn_sample: Button,

    main_stack: Stack,
    empty_status: adw::StatusPage,
    empty_import_btn: Button,

    // Hero card widgets
    hero_frame: GtkBox,
    particles: ParticleCanvas,
    hero_status_pill: Label,
    hero_proto_pill: Label,
    hero_ks_pill: Label,
    hero_title: Label,
    hero_subtitle: Label,
    hero_connect_btn: Button,
    hero_banner_box: GtkBox,
    hero_banner_icon: Image,
    hero_banner_label: Label,
    hero_telemetry_bar: GtkBox,
    hero_telemetry_label: Label,

    // Preferences groups & rows
    group_tunnel: adw::PreferencesGroup,
    row_ip_duration: adw::ActionRow,
    val_ip_duration: Label,
    row_traffic: adw::ActionRow,
    val_traffic: Label,
    row_protocol: adw::ActionRow,
    val_protocol: Label,

    group_security: adw::PreferencesGroup,
    row_creds: adw::ActionRow,
    forget_creds_btn: Button,
    row_dns_guard: adw::SwitchRow,
    row_kill_switch: adw::SwitchRow,
    row_auto_reconnect: adw::SwitchRow,
    row_passwordless: adw::SwitchRow,
    row_bypass_apps: adw::ActionRow,
    bypass_apps_btn: Button,

    group_system: adw::PreferencesGroup,
    row_close_to_tray: adw::SwitchRow,
    row_autostart: adw::SwitchRow,
    row_auto_connect: adw::SwitchRow,
    row_auto_updates: adw::SwitchRow,
    row_check_updates: adw::ActionRow,
    check_updates_btn: Button,

    group_compat: adw::PreferencesGroup,
    row_compat_fixes: adw::ActionRow,
    row_logs_expander: adw::ExpanderRow,
    log_view: TextView,
    log_buffer: TextBuffer,
    clear_logs_btn: Button,
    delete_profile_btn: Button,

    suppress_list_signal: Rc<RefCell<bool>>,
    suppress_switch_signal: Rc<RefCell<bool>>,
}

pub fn build_main_window(
    app: &adw::Application,
    start_in_lab: bool,
    start_minimized: bool,
    quit_on_close_flag: bool,
    simulate_missing_openvpn: bool,
    simulate_missing_wireguard: bool,
    simulate_update: bool,
    override_theme: Option<String>,
    override_lang: Option<Lang>,
) -> adw::ApplicationWindow {
    let mut loaded_state = AppState::load();
    // Sync persisted autostart toggle with actual XDG autostart desktop file on disk
    loaded_state.autostart_enabled = autostart::is_enabled();
    if let Some(t) = override_theme {
        loaded_state.theme_id = t;
    }
    if let Some(l) = override_lang {
        loaded_state.lang = l;
    }
    if start_in_lab {
        loaded_state.ensure_lab_profiles();
    }

    let initial_theme = find_theme(&loaded_state.theme_id);
    let initial_lang = loaded_state.lang;
    let s = strings(initial_lang);

    gtk4::Widget::set_default_direction(if initial_lang.is_rtl() {
        gtk4::TextDirection::Rtl
    } else {
        gtk4::TextDirection::Ltr
    });

    let css_provider = CssProvider::new();
    apply_theme(&css_provider, initial_theme);

    let (ev_tx, ev_rx) = mpsc::channel::<VpnEvent>();
    let vpn = Rc::new(RefCell::new(VpnController::new(ev_tx)));
    let app_state = Rc::new(RefCell::new(loaded_state));
    let cred_store = Rc::new(CredentialStore::default());
    let lab_mode = Rc::new(RefCell::new(start_in_lab));

    // Top-level Adwaita Window + ToastOverlay + NavigationSplitView
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title(s.app_name)
        .default_width(940)
        .default_height(660)
        .width_request(640)
        .height_request(480)
        .build();

    let toast_overlay = adw::ToastOverlay::new();
    let split_view = adw::NavigationSplitView::new();
    split_view.set_min_sidebar_width(256.0);
    split_view.set_max_sidebar_width(316.0);

    // =========================================================================
    // SIDEBAR
    // =========================================================================
    let sidebar_toolbar = adw::ToolbarView::new();
    sidebar_toolbar.add_css_class("velox-sidebar");

    let sidebar_header = adw::HeaderBar::new();
    sidebar_header.set_show_title(false);

    // Top-left "Profiles ▾" / "ProtonVPN ▾" workspace dropdown button
    let workspace_popover_box = GtkBox::new(Orientation::Vertical, 4);
    workspace_popover_box.set_margin_top(6);
    workspace_popover_box.set_margin_bottom(6);
    workspace_popover_box.set_margin_start(6);
    workspace_popover_box.set_margin_end(6);
    workspace_popover_box.set_width_request(238);

    let workspace_popover = Popover::new();
    workspace_popover.set_child(Some(&workspace_popover_box));

    let ws_btn_inner = GtkBox::new(Orientation::Horizontal, 5);
    let workspace_btn_label = Label::new(Some(s.profiles));
    workspace_btn_label.set_ellipsize(gtk4::pango::EllipsizeMode::End);
    let ws_arrow = Image::from_icon_name("pan-down-symbolic");
    ws_btn_inner.append(&workspace_btn_label);
    ws_btn_inner.append(&ws_arrow);

    let workspace_menu_btn = MenuButton::new();
    workspace_menu_btn.set_child(Some(&ws_btn_inner));
    workspace_menu_btn.set_popover(Some(&workspace_popover));
    workspace_menu_btn.add_css_class("velox-ws-btn");
    workspace_menu_btn.set_tooltip_text(Some(s.ws_add_proton));
    sidebar_header.pack_start(&workspace_menu_btn);

    let import_header_btn = Button::new();
    let imp_inner = GtkBox::new(Orientation::Horizontal, 5);
    imp_inner.append(&Image::from_icon_name("list-add-symbolic"));
    imp_inner.append(&Label::new(Some(s.import_ovpn)));
    import_header_btn.set_child(Some(&imp_inner));
    import_header_btn.add_css_class("velox-import-pill");
    import_header_btn.set_tooltip_text(Some(s.import_ovpn));
    sidebar_header.pack_end(&import_header_btn);

    let paste_header_btn = Button::from_icon_name("edit-paste-symbolic");
    paste_header_btn.add_css_class("flat");
    paste_header_btn.set_tooltip_text(Some(s.paste_tooltip));
    paste_header_btn.update_property(&[gtk4::accessible::Property::Label("Paste Config")]);
    sidebar_header.pack_end(&paste_header_btn);

    sidebar_toolbar.add_top_bar(&sidebar_header);

    let sidebar_body = GtkBox::new(Orientation::Vertical, 6);
    sidebar_body.set_vexpand(true);

    // ProtonVPN Workspace Control Card (visible ONLY in Proton workspace when signed in)
    let proton_panel = GtkBox::new(Orientation::Vertical, 7);
    proton_panel.add_css_class("velox-proton-panel");
    proton_panel.set_visible(false);

    let proton_top_row = GtkBox::new(Orientation::Horizontal, 6);
    proton_top_row.set_valign(Align::Center);
    let proton_user_lbl = Label::new(None);
    proton_user_lbl.set_halign(Align::Start);
    proton_user_lbl.set_xalign(0.0);
    proton_user_lbl.set_hexpand(true);
    proton_user_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
    proton_user_lbl.add_css_class("caption");
    proton_user_lbl.add_css_class("velox-mono");
    let proton_plan_badge = Label::new(None);
    proton_plan_badge.add_css_class("velox-proton-badge");
    proton_top_row.append(&proton_user_lbl);
    proton_top_row.append(&proton_plan_badge);
    proton_panel.append(&proton_top_row);

    let proton_badges_row = GtkBox::new(Orientation::Horizontal, 6);
    let proton_iran_badge = Label::new(None);
    proton_iran_badge.add_css_class("velox-proton-badge");
    proton_iran_badge.add_css_class("iran");
    proton_iran_badge.set_visible(false);
    let proton_workers_badge = Label::new(Some(
        &s.proton_scan_workers_fmt
            .replace("{w}", &recommended_worker_count().to_string()),
    ));
    proton_workers_badge.add_css_class("velox-ws-count");
    proton_badges_row.append(&proton_iran_badge);
    proton_badges_row.append(&proton_workers_badge);
    proton_panel.append(&proton_badges_row);

    let proton_scan_progress = ProgressBar::new();
    proton_scan_progress.add_css_class("velox-proton-progress");
    proton_scan_progress.set_visible(false);
    proton_panel.append(&proton_scan_progress);

    let proton_scan_status_lbl = Label::new(None);
    proton_scan_status_lbl.set_halign(Align::Start);
    proton_scan_status_lbl.set_xalign(0.0);
    proton_scan_status_lbl.set_wrap(true);
    proton_scan_status_lbl.add_css_class("caption");
    proton_scan_status_lbl.add_css_class("velox-muted");
    proton_scan_status_lbl.set_visible(false);
    proton_panel.append(&proton_scan_status_lbl);

    let proton_btn_row = GtkBox::new(Orientation::Horizontal, 6);
    let proton_scan_btn = Button::new();
    let scan_inner = GtkBox::new(Orientation::Horizontal, 5);
    scan_inner.set_halign(Align::Center);
    scan_inner.append(&Image::from_icon_name("view-refresh-symbolic"));
    scan_inner.append(&Label::new(Some(s.proton_update_scan_btn)));
    proton_scan_btn.set_child(Some(&scan_inner));
    proton_scan_btn.add_css_class("suggested-action");
    proton_scan_btn.add_css_class("pill");
    proton_scan_btn.set_hexpand(true);

    let proton_settings_btn = Button::from_icon_name("emblem-system-symbolic");
    proton_settings_btn.add_css_class("flat");
    proton_settings_btn.set_tooltip_text(Some(s.ws_switch_proton_account));

    proton_btn_row.append(&proton_scan_btn);
    proton_btn_row.append(&proton_settings_btn);
    proton_panel.append(&proton_btn_row);

    sidebar_body.append(&proton_panel);

    let sidebar_list = ListBox::new();
    sidebar_list.add_css_class("navigation-sidebar");
    sidebar_list.set_selection_mode(SelectionMode::Single);

    let sidebar_scroll = ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .child(&sidebar_list)
        .build();
    sidebar_body.append(&sidebar_scroll);

    // Bottom drop-target button in sidebar
    let drop_btn = Button::new();
    drop_btn.add_css_class("velox-drop-box");
    drop_btn.set_margin_start(10);
    drop_btn.set_margin_end(10);
    drop_btn.set_margin_bottom(10);
    let drop_inner = GtkBox::new(Orientation::Horizontal, 6);
    drop_inner.set_halign(Align::Center);
    drop_inner.append(&Image::from_icon_name("document-open-symbolic"));
    let drop_btn_label = Label::new(Some(s.drop_hint));
    drop_btn_label.set_wrap(true);
    drop_btn_label.add_css_class("caption");
    drop_inner.append(&drop_btn_label);
    drop_btn.set_child(Some(&drop_inner));
    sidebar_body.append(&drop_btn);

    sidebar_toolbar.set_content(Some(&sidebar_body));

    let sidebar_page = adw::NavigationPage::builder()
        .title(s.profiles)
        .child(&sidebar_toolbar)
        .build();

    // =========================================================================
    // CONTENT HEADERBAR (Theme Gallery Dialog Button, EN/FA Toggle, Menu)
    // =========================================================================
    let content_toolbar = adw::ToolbarView::new();
    let content_header = adw::HeaderBar::new();

    // Theme Gallery Button (opens native adw::Dialog 2x3 visual theme gallery)
    let theme_btn = Button::from_icon_name("applications-graphics-symbolic");
    theme_btn.add_css_class("flat");
    theme_btn.set_tooltip_text(Some(s.themes_title));
    theme_btn.update_property(&[gtk4::accessible::Property::Label("Themes")]);

    // Language toggle button
    let lang_btn = Button::with_label(initial_lang.code());
    lang_btn.add_css_class("flat");
    lang_btn.set_tooltip_text(Some("Switch Language (EN / فارسی)"));

    // Primary App Menu
    let menu = gio::Menu::new();
    let sec1 = gio::Menu::new();
    sec1.append(Some(s.lab_menu_toggle), Some("win.toggle-lab"));
    sec1.append(Some(s.menu_reset_ks), Some("win.reset-killswitch"));
    sec1.append(Some(s.menu_check_updates), Some("win.check-updates"));
    menu.append_section(None, &sec1);
    let sec2 = gio::Menu::new();
    sec2.append(Some("About VeloxVPN"), Some("win.about"));
    sec2.append(Some(s.menu_quit), Some("win.quit"));
    menu.append_section(None, &sec2);
    let app_menu_btn = MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .menu_model(&menu)
        .tooltip_text("Menu")
        .build();
    app_menu_btn.update_property(&[gtk4::accessible::Property::Label("Menu")]);

    content_header.pack_end(&app_menu_btn);
    content_header.pack_end(&lang_btn);
    content_header.pack_end(&theme_btn);
    content_toolbar.add_top_bar(&content_header);

    // Proactive Banner shown whenever `openvpn` or `wireguard-tools` is not installed
    let openvpn_present = !simulate_missing_openvpn && deps::is_openvpn_installed();
    let wireguard_present = !simulate_missing_wireguard && deps::is_wireguard_installed();
    let initial_missing_kind = if simulate_missing_wireguard || (!wireguard_present && openvpn_present) {
        DependencyKind::WireGuard
    } else {
        DependencyKind::OpenVpn
    };
    let deps_banner = adw::Banner::builder()
        .title(if initial_missing_kind == DependencyKind::WireGuard {
            s.wg_deps_banner_title
        } else {
            s.deps_banner_title
        })
        .button_label(if initial_missing_kind == DependencyKind::WireGuard {
            s.wg_deps_banner_btn
        } else {
            s.deps_banner_btn
        })
        .revealed(!openvpn_present || simulate_missing_wireguard)
        .build();
    deps_banner.add_css_class("velox-deps-banner");
    content_toolbar.add_top_bar(&deps_banner);

    // Proactive Auto-Update Banner (revealed automatically when a newer GitHub Release exists)
    let update_banner = adw::Banner::builder()
        .title("")
        .button_label(s.update_banner_btn)
        .revealed(false)
        .build();
    update_banner.add_css_class("velox-update-banner");
    content_toolbar.add_top_bar(&update_banner);

    // =========================================================================
    // CONTENT STACK (Empty State vs Profile Detail Canvas)
    // =========================================================================
    let main_stack = Stack::new();
    main_stack.set_transition_type(gtk4::StackTransitionType::Crossfade);

    // Empty State
    let empty_import_btn = Button::with_label(s.import_ovpn);
    empty_import_btn.add_css_class("suggested-action");
    empty_import_btn.add_css_class("pill");
    empty_import_btn.set_halign(Align::Center);

    let empty_status = adw::StatusPage::builder()
        .icon_name("network-vpn-symbolic")
        .title(s.empty_title)
        .description(s.empty_subtitle)
        .child(&empty_import_btn)
        .build();
    main_stack.add_named(&empty_status, Some("empty"));

    // Detail View
    let detail_vbox = GtkBox::new(Orientation::Vertical, 18);
    detail_vbox.set_margin_top(18);
    detail_vbox.set_margin_bottom(24);
    detail_vbox.set_margin_start(18);
    detail_vbox.set_margin_end(18);

    // Optional Simulation Lab Bar (hidden unless --lab or toggled from menu)
    let lab_bar = GtkBox::new(Orientation::Horizontal, 6);
    lab_bar.add_css_class("velox-lab-bar");
    lab_bar.set_visible(start_in_lab);

    let lab_lbl = Label::new(Some(s.lab_banner));
    lab_lbl.add_css_class("caption-heading");
    lab_lbl.add_css_class("velox-muted");
    lab_lbl.set_margin_end(6);
    lab_bar.append(&lab_lbl);

    let lab_btn_normal = Button::with_label(s.lab_normal);
    lab_btn_normal.add_css_class("flat");
    lab_btn_normal.add_css_class("velox-lab-chip");

    let lab_btn_slow = Button::with_label(s.lab_low_speed);
    lab_btn_slow.add_css_class("flat");
    lab_btn_slow.add_css_class("velox-lab-chip");

    let lab_btn_cut = Button::with_label(s.lab_cut_net);
    lab_btn_cut.add_css_class("flat");
    lab_btn_cut.add_css_class("velox-lab-chip");

    let lab_btn_restore = Button::with_label(s.lab_restore);
    lab_btn_restore.add_css_class("flat");
    lab_btn_restore.add_css_class("velox-lab-chip");

    let lab_btn_sample = Button::with_label(s.lab_sample);
    lab_btn_sample.add_css_class("flat");
    lab_btn_sample.add_css_class("velox-lab-chip");
    lab_btn_sample.set_hexpand(true);
    lab_btn_sample.set_halign(Align::End);

    lab_bar.append(&lab_btn_normal);
    lab_bar.append(&lab_btn_slow);
    lab_bar.append(&lab_btn_cut);
    lab_bar.append(&lab_btn_restore);
    lab_bar.append(&lab_btn_sample);
    detail_vbox.append(&lab_bar);

    // =========================================================================
    // ENCHANTED HERO CARD WITH 60FPS PARTICLE SYSTEM OVERLAY
    // =========================================================================
    let hero_frame = GtkBox::new(Orientation::Vertical, 0);
    hero_frame.add_css_class("velox-hero-frame");
    hero_frame.set_overflow(gtk4::Overflow::Hidden);

    let hero_overlay = Overlay::new();
    let particles = ParticleCanvas::new(initial_theme.particles);
    particles.set_rtl(initial_lang.is_rtl());
    hero_overlay.set_child(Some(&particles.widget));

    let hero_content = GtkBox::new(Orientation::Vertical, 14);
    hero_content.set_margin_top(22);
    hero_content.set_margin_bottom(22);
    hero_content.set_margin_start(24);
    hero_content.set_margin_end(24);

    // Top badges row
    let hero_badges = GtkBox::new(Orientation::Horizontal, 8);
    let hero_status_pill = Label::new(Some(s.status_disconnected));
    hero_status_pill.add_css_class("velox-status-pill");
    let hero_proto_pill = Label::new(Some("UDP · 1194"));
    hero_proto_pill.add_css_class("velox-status-pill");
    hero_proto_pill.add_css_class("velox-mono");
    let hero_ks_pill = Label::new(Some(s.badge_kill_switch));
    hero_ks_pill.add_css_class("velox-status-pill");
    hero_ks_pill.add_css_class("connected");
    hero_ks_pill.set_visible(false);
    hero_badges.append(&hero_status_pill);
    hero_badges.append(&hero_proto_pill);
    hero_badges.append(&hero_ks_pill);
    hero_content.append(&hero_badges);

    // Middle row: Location Title + Connect Pill Button
    let hero_main_row = GtkBox::new(Orientation::Horizontal, 16);
    hero_main_row.set_valign(Align::Center);

    let hero_text_col = GtkBox::new(Orientation::Vertical, 4);
    hero_text_col.set_hexpand(true);

    let hero_title = Label::new(Some("—"));
    hero_title.set_halign(Align::Start);
    hero_title.set_xalign(0.0);
    hero_title.set_ellipsize(gtk4::pango::EllipsizeMode::End);
    hero_title.add_css_class("title-1");

    let hero_subtitle = Label::new(Some("—"));
    hero_subtitle.set_halign(Align::Start);
    hero_subtitle.set_xalign(0.0);
    hero_subtitle.set_ellipsize(gtk4::pango::EllipsizeMode::End);
    hero_subtitle.add_css_class("velox-muted");
    hero_subtitle.add_css_class("velox-mono");
    hero_subtitle.add_css_class("caption");

    hero_text_col.append(&hero_title);
    hero_text_col.append(&hero_subtitle);

    let hero_connect_btn = Button::with_label(s.connect);
    hero_connect_btn.add_css_class("velox-connect-btn");
    hero_connect_btn.set_valign(Align::Center);
    hero_connect_btn.set_size_request(144, 46);

    hero_main_row.append(&hero_text_col);
    hero_main_row.append(&hero_connect_btn);
    hero_content.append(&hero_main_row);

    // Dynamic Warning / Connection Lost Banner inside the Hero Card
    let hero_banner_box = GtkBox::new(Orientation::Horizontal, 10);
    hero_banner_box.set_visible(false);
    let hero_banner_icon = Image::from_icon_name("dialog-warning-symbolic");
    let hero_banner_label = Label::new(None);
    hero_banner_label.set_halign(Align::Start);
    hero_banner_label.set_xalign(0.0);
    hero_banner_label.set_wrap(true);
    hero_banner_label.set_hexpand(true);
    hero_banner_box.append(&hero_banner_icon);
    hero_banner_box.append(&hero_banner_label);
    hero_content.append(&hero_banner_box);

    // Compact Live Telemetry Strip inside Hero Card (visible when tunnel is active)
    let hero_telemetry_bar = GtkBox::new(Orientation::Horizontal, 8);
    hero_telemetry_bar.add_css_class("velox-hero-telemetry");
    hero_telemetry_bar.set_visible(false);
    let hero_telemetry_icon = Image::from_icon_name("network-transmit-receive-symbolic");
    let hero_telemetry_label = Label::new(None);
    hero_telemetry_label.add_css_class("velox-mono");
    hero_telemetry_label.set_halign(Align::Start);
    hero_telemetry_label.set_xalign(0.0);
    hero_telemetry_label.set_hexpand(true);
    hero_telemetry_label.set_ellipsize(gtk4::pango::EllipsizeMode::End);
    hero_telemetry_bar.append(&hero_telemetry_icon);
    hero_telemetry_bar.append(&hero_telemetry_label);
    hero_content.append(&hero_telemetry_bar);

    hero_overlay.add_overlay(&hero_content);
    hero_overlay.set_measure_overlay(&hero_content, true);
    hero_frame.append(&hero_overlay);
    detail_vbox.append(&hero_frame);

    // =========================================================================
    // PREFERENCES GROUP 1: TUNNEL & TELEMETRY (All titles properly Pango-escaped!)
    // =========================================================================
    let group_tunnel = adw::PreferencesGroup::builder()
        .title(&pango_escape(s.group_tunnel))
        .build();

    let row_ip_duration = adw::ActionRow::builder()
        .title(&pango_escape(s.row_ip_duration))
        .build();
    row_ip_duration.add_prefix(&Image::from_icon_name("network-wired-symbolic"));
    let val_ip_duration = Label::new(Some("—"));
    val_ip_duration.add_css_class("velox-mono");
    val_ip_duration.add_css_class("velox-muted");
    row_ip_duration.add_suffix(&val_ip_duration);

    let row_traffic = adw::ActionRow::builder()
        .title(&pango_escape(s.row_traffic))
        .build();
    row_traffic.add_prefix(&Image::from_icon_name("network-transmit-receive-symbolic"));
    let val_traffic = Label::new(Some("—"));
    val_traffic.add_css_class("velox-mono");
    val_traffic.add_css_class("velox-muted");
    row_traffic.add_suffix(&val_traffic);

    let row_protocol = adw::ActionRow::builder()
        .title(&pango_escape(s.row_protocol))
        .build();
    row_protocol.add_prefix(&Image::from_icon_name("channel-secure-symbolic"));
    let val_protocol = Label::new(Some("—"));
    val_protocol.add_css_class("velox-mono");
    val_protocol.add_css_class("velox-muted");
    row_protocol.add_suffix(&val_protocol);

    group_tunnel.add(&row_ip_duration);
    group_tunnel.add(&row_traffic);
    group_tunnel.add(&row_protocol);
    detail_vbox.append(&group_tunnel);

    // =========================================================================
    // PREFERENCES GROUP 2: CREDENTIALS & PROTECTION
    // =========================================================================
    let group_security = adw::PreferencesGroup::builder()
        .title(&pango_escape(s.group_security))
        .build();

    let row_creds = adw::ActionRow::builder()
        .title(&pango_escape(s.row_credentials))
        .build();
    row_creds.add_prefix(&Image::from_icon_name("dialog-password-symbolic"));
    let forget_creds_btn = Button::with_label(s.forget_creds);
    forget_creds_btn.add_css_class("velox-pill-danger");
    forget_creds_btn.set_valign(Align::Center);
    forget_creds_btn.set_visible(false);
    row_creds.add_suffix(&forget_creds_btn);

    let row_dns_guard = adw::SwitchRow::builder()
        .title(&pango_escape(s.row_dns_guard))
        .subtitle(&pango_escape(s.row_dns_guard_sub))
        .active(app_state.borrow().dns_guard)
        .build();

    let row_kill_switch = adw::SwitchRow::builder()
        .title(&pango_escape(s.row_kill_switch))
        .subtitle(&pango_escape(s.row_kill_switch_sub))
        .active(app_state.borrow().kill_switch)
        .build();

    let row_auto_reconnect = adw::SwitchRow::builder()
        .title(&pango_escape(s.row_auto_reconnect))
        .subtitle(&pango_escape(s.row_auto_reconnect_sub))
        .active(app_state.borrow().auto_reconnect)
        .build();

    let row_passwordless = adw::SwitchRow::builder()
        .title(&pango_escape(s.row_passwordless))
        .subtitle(&pango_escape(s.row_passwordless_sub))
        .active(polkit::is_passwordless_enabled())
        .build();

    let bypass_count = app_state.borrow().bypass_apps.len();
    let bypass_sub = if bypass_count == 0 {
        s.row_bypass_apps_sub_off.to_string()
    } else {
        s.row_bypass_apps_sub_count
            .replace("{}", &bypass_count.to_string())
    };
    let row_bypass_apps = adw::ActionRow::builder()
        .title(&pango_escape(s.row_bypass_apps))
        .subtitle(&pango_escape(&bypass_sub))
        .build();
    row_bypass_apps.add_prefix(&Image::from_icon_name("preferences-system-network-symbolic"));
    let bypass_apps_btn = Button::with_label(s.bypass_configure_btn);
    bypass_apps_btn.add_css_class("pill");
    bypass_apps_btn.set_valign(Align::Center);
    row_bypass_apps.add_suffix(&bypass_apps_btn);

    group_security.add(&row_creds);
    group_security.add(&row_dns_guard);
    group_security.add(&row_kill_switch);
    group_security.add(&row_auto_reconnect);
    group_security.add(&row_passwordless);
    group_security.add(&row_bypass_apps);
    detail_vbox.append(&group_security);

    // =========================================================================
    // PREFERENCES GROUP 2B: SYSTEM TRAY & STARTUP
    // =========================================================================
    let group_system = adw::PreferencesGroup::builder()
        .title(&pango_escape(s.group_system))
        .build();

    let row_close_to_tray = adw::SwitchRow::builder()
        .title(&pango_escape(s.row_close_to_tray))
        .subtitle(&pango_escape(s.row_close_to_tray_sub))
        .active(app_state.borrow().close_to_tray)
        .build();

    let row_autostart = adw::SwitchRow::builder()
        .title(&pango_escape(s.row_autostart))
        .subtitle(&pango_escape(s.row_autostart_sub))
        .active(app_state.borrow().autostart_enabled)
        .build();

    let row_auto_connect = adw::SwitchRow::builder()
        .title(&pango_escape(s.row_auto_connect))
        .subtitle(&pango_escape(s.row_auto_connect_sub))
        .active(app_state.borrow().auto_connect_on_startup)
        .build();

    let row_auto_updates = adw::SwitchRow::builder()
        .title(&pango_escape(s.row_auto_updates))
        .subtitle(&pango_escape(s.row_auto_updates_sub))
        .active(app_state.borrow().auto_check_updates)
        .build();

    let row_check_updates = adw::ActionRow::builder()
        .title(&pango_escape(s.row_check_updates))
        .subtitle(&pango_escape(&format!("\u{2066}v{CURRENT_VERSION}\u{2069}")))
        .build();
    row_check_updates.add_prefix(&Image::from_icon_name("software-update-available-symbolic"));
    let check_updates_btn = Button::with_label(s.btn_check_now);
    check_updates_btn.add_css_class("pill");
    check_updates_btn.set_valign(Align::Center);
    row_check_updates.add_suffix(&check_updates_btn);

    group_system.add(&row_close_to_tray);
    group_system.add(&row_autostart);
    group_system.add(&row_auto_connect);
    group_system.add(&row_auto_updates);
    group_system.add(&row_check_updates);
    detail_vbox.append(&group_system);

    // =========================================================================
    // PREFERENCES GROUP 3: COMPATIBILITY & LIVE LOGS
    // =========================================================================
    let group_compat = adw::PreferencesGroup::builder()
        .title(&pango_escape(s.group_compat))
        .build();

    let row_compat_fixes = adw::ActionRow::builder()
        .title(&pango_escape(s.row_compat_fixes))
        .build();
    row_compat_fixes.add_prefix(&Image::from_icon_name("emblem-ok-symbolic"));

    let row_logs_expander = adw::ExpanderRow::builder()
        .title(&pango_escape(s.logs_title))
        .build();
    row_logs_expander.add_prefix(&Image::from_icon_name("utilities-terminal-symbolic"));

    let clear_logs_btn = Button::with_label(s.clear_logs);
    clear_logs_btn.add_css_class("flat");
    clear_logs_btn.set_valign(Align::Center);
    row_logs_expander.add_suffix(&clear_logs_btn);

    let log_buffer = TextBuffer::new(None);
    log_buffer.set_text(s.no_logs);
    let log_view = TextView::with_buffer(&log_buffer);
    log_view.set_editable(false);
    log_view.set_cursor_visible(false);
    log_view.set_wrap_mode(WrapMode::WordChar);
    log_view.add_css_class("velox-log-view");

    let log_scroll = ScrolledWindow::builder()
        .min_content_height(130)
        .max_content_height(210)
        .child(&log_view)
        .margin_top(6)
        .margin_bottom(8)
        .margin_start(12)
        .margin_end(12)
        .build();
    row_logs_expander.add_row(&log_scroll);

    group_compat.add(&row_compat_fixes);
    group_compat.add(&row_logs_expander);
    detail_vbox.append(&group_compat);

    // Footer delete profile button (semantic coral + confirmation dialog)
    let footer_row = GtkBox::new(Orientation::Horizontal, 8);
    footer_row.set_halign(Align::End);
    let delete_profile_btn = Button::with_label(s.delete_profile);
    delete_profile_btn.add_css_class("velox-flat-danger");
    footer_row.append(&delete_profile_btn);
    detail_vbox.append(&footer_row);

    let clamp = adw::Clamp::builder()
        .maximum_size(760)
        .tightening_threshold(520)
        .child(&detail_vbox)
        .build();

    let detail_scroll = ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .child(&clamp)
        .build();
    main_stack.add_named(&detail_scroll, Some("detail"));

    content_toolbar.set_content(Some(&main_stack));

    let content_page = adw::NavigationPage::builder()
        .title(s.app_name)
        .child(&content_toolbar)
        .build();

    split_view.set_sidebar(Some(&sidebar_page));
    split_view.set_content(Some(&content_page));
    toast_overlay.set_child(Some(&split_view));
    window.set_content(Some(&toast_overlay));

    // =========================================================================
    // CONTEXT & SIGNAL WIRING
    // =========================================================================
    let ctx = WindowContext {
        window: window.clone(),
        toast_overlay,
        css_provider,
        app_state,
        cred_store,
        vpn,
        tray: Rc::new(RefCell::new(None)),
        lab_mode,
        force_quit: Rc::new(RefCell::new(false)),
        quit_on_close_flag,
        simulate_missing_openvpn,
        simulate_missing_wireguard,
        openvpn_available: Rc::new(RefCell::new(openvpn_present)),
        wireguard_available: Rc::new(RefCell::new(wireguard_present)),
        active_missing_dep: Rc::new(RefCell::new(initial_missing_kind)),
        deps_banner,
        update_banner,
        available_update: Rc::new(RefCell::new(None)),
        conn_state: Rc::new(RefCell::new(ConnectionState::Disconnected)),
        active_profile_id: Rc::new(RefCell::new(None)),
        connected_since: Rc::new(RefCell::new(None)),
        tunnel_ip: Rc::new(RefCell::new(None)),
        down_bps: Rc::new(RefCell::new(0)),
        up_bps: Rc::new(RefCell::new(0)),
        latency_ms: Rc::new(RefCell::new(None)),
        pending_save_creds: Rc::new(RefCell::new(None)),
        session_retry_creds: Rc::new(RefCell::new(None)),
        startup_error_msg: Rc::new(RefCell::new(None)),
        last_attempted_user: Rc::new(RefCell::new(None)),
        log_entries: Rc::new(RefCell::new(Vec::new())),
        sidebar_page,
        content_page,
        sidebar_list,
        workspace_menu_btn,
        workspace_btn_label,
        workspace_popover,
        workspace_popover_box,
        import_header_btn,
        paste_header_btn,
        drop_btn: drop_btn.clone(),
        drop_btn_label,
        proton_panel,
        proton_user_lbl,
        proton_plan_badge,
        proton_iran_badge,
        proton_workers_badge,
        proton_scan_progress,
        proton_scan_status_lbl,
        proton_scan_btn,
        proton_settings_btn,
        proton_scanning: Rc::new(RefCell::new(false)),
        proton_scan_cancel: Rc::new(RefCell::new(None)),
        proton_force_iran_filter: Rc::new(RefCell::new(false)),
        lab_proton_secrets: Rc::new(RefCell::new(None)),
        lang_btn,
        theme_btn,
        lab_bar,
        lab_lbl,
        lab_btn_normal,
        lab_btn_slow,
        lab_btn_cut,
        lab_btn_restore,
        lab_btn_sample,
        main_stack,
        empty_status,
        empty_import_btn,
        hero_frame,
        particles,
        hero_status_pill,
        hero_proto_pill,
        hero_ks_pill,
        hero_title,
        hero_subtitle,
        hero_connect_btn,
        hero_banner_box,
        hero_banner_icon,
        hero_banner_label,
        hero_telemetry_bar,
        hero_telemetry_label,
        group_tunnel,
        row_ip_duration,
        val_ip_duration,
        row_traffic,
        val_traffic,
        row_protocol,
        val_protocol,
        group_security,
        row_creds,
        forget_creds_btn,
        row_dns_guard,
        row_kill_switch,
        row_auto_reconnect,
        row_passwordless,
        row_bypass_apps,
        bypass_apps_btn,
        group_system,
        row_close_to_tray,
        row_autostart,
        row_auto_connect,
        row_auto_updates,
        row_check_updates,
        check_updates_btn,
        group_compat,
        row_compat_fixes,
        row_logs_expander,
        log_view,
        log_buffer,
        clear_logs_btn,
        delete_profile_btn,
        suppress_list_signal: Rc::new(RefCell::new(false)),
        suppress_switch_signal: Rc::new(RefCell::new(false)),
    };

    ctx.refresh_workspace_chrome();
    ctx.rebuild_sidebar();
    ctx.refresh_detail();

    // Refresh workspace popover rows every time the top-left "Profiles ▾" menu opens
    {
        let c = ctx.clone();
        ctx.workspace_popover.connect_show(move |_| {
            c.refresh_workspace_popover();
        });
    }

    // Proton "Update & Scan" / "Stop & Keep" button + Proton account wizard button
    {
        let c = ctx.clone();
        ctx.proton_scan_btn.connect_clicked(move |_| {
            c.on_proton_scan_button_clicked();
        });
    }
    {
        let c = ctx.clone();
        ctx.proton_settings_btn.connect_clicked(move |_| {
            c.open_proton_wizard();
        });
    }

    // Start native Linux System Tray (org.kde.StatusNotifierItem + com.canonical.dbusmenu)
    {
        let c_tray = ctx.clone();
        let tray = SystemTray::start(move |cmd| {
            c_tray.handle_tray_command(cmd);
        });
        *ctx.tray.borrow_mut() = Some(tray);
        ctx.sync_tray();
    }

    // Proactive "Install OpenVPN / WireGuard" banner button
    {
        let c = ctx.clone();
        ctx.deps_banner.connect_button_clicked(move |_| {
            let kind = *c.active_missing_dep.borrow();
            c.open_install_dependency_dialog(kind);
        });
    }

    // Proactive "Update Now" banner button
    {
        let c = ctx.clone();
        ctx.update_banner.connect_button_clicked(move |_| {
            c.open_update_dialog();
        });
    }

    // Theme Gallery Dialog Button
    {
        let c = ctx.clone();
        ctx.theme_btn.connect_clicked(move |_| {
            let lang = c.app_state.borrow().lang;
            let current_id = c.app_state.borrow().theme_id.clone();
            let c2 = c.clone();
            show_theme_gallery(&c.window, lang, &current_id, move |tid| {
                c2.switch_theme(tid);
            });
        });
    }

    // Sidebar profile selection (uses active workspace visible list so Default & Proton never mix!)
    {
        let c = ctx.clone();
        ctx.sidebar_list.connect_row_selected(move |_, row_opt| {
            if *c.suppress_list_signal.borrow() {
                return;
            }
            if let Some(row) = row_opt {
                let idx = row.index() as usize;
                let picked_id = c
                    .app_state
                    .borrow()
                    .visible_profiles()
                    .get(idx)
                    .map(|p| p.id.clone());
                if let Some(id) = picked_id {
                    c.app_state.borrow_mut().set_selected_profile(Some(id));
                    c.app_state.borrow().save();
                    c.refresh_detail();
                }
            }
        });
    }

    // Primary Connect / Disconnect / Cancel button
    {
        let c = ctx.clone();
        ctx.hero_connect_btn.connect_clicked(move |_| {
            c.on_connect_button_clicked();
        });
    }

    // Import buttons + Empty-state contextual CTA + Paste from clipboard
    for btn in [ctx.import_header_btn.clone(), drop_btn.clone()] {
        let c = ctx.clone();
        btn.connect_clicked(move |_| c.open_file_chooser());
    }
    {
        let c = ctx.clone();
        ctx.empty_import_btn.connect_clicked(move |_| {
            let (ws, has_proton) = {
                let st = c.app_state.borrow();
                (st.active_workspace, st.proton_account.is_some())
            };
            match ws {
                ProfileSource::Default => c.open_file_chooser(),
                ProfileSource::Proton if !has_proton => c.open_proton_wizard(),
                ProfileSource::Proton => c.on_proton_scan_button_clicked(),
            }
        });
    }
    {
        let c = ctx.clone();
        ctx.paste_header_btn.connect_clicked(move |_| {
            c.import_from_clipboard();
        });
    }

    // Whole-window Drag & Drop for .ovpn / .conf files AND text configs (Wayland + X11 safe!)
    // Uses Capture phase so child widgets never swallow drops, and accepts COPY|MOVE|LINK actions.
    {
        let drop_target = DropTarget::builder()
            .actions(gdk::DragAction::COPY | gdk::DragAction::MOVE | gdk::DragAction::LINK)
            .propagation_phase(gtk4::PropagationPhase::Capture)
            .build();
        drop_target.set_types(&[
            gdk::FileList::static_type(),
            gio::File::static_type(),
            String::static_type(),
        ]);

        let drop_btn_enter = drop_btn.clone();
        drop_target.connect_enter(move |_, _, _| {
            drop_btn_enter.add_css_class("velox-drop-active");
            gdk::DragAction::COPY
        });
        let drop_btn_leave = drop_btn.clone();
        drop_target.connect_leave(move |_| {
            drop_btn_leave.remove_css_class("velox-drop-active");
        });

        let c = ctx.clone();
        let drop_btn_drop = drop_btn.clone();
        drop_target.connect_drop(move |_, value, _, _| {
            drop_btn_drop.remove_css_class("velox-drop-active");

            // 1. Standard FileList (Nautilus, Dolphin, Thunar, Telegram, Chromium)
            if let Ok(list) = value.get::<gdk::FileList>() {
                for file in list.files() {
                    if let Some(path) = file.path() {
                        if path.exists() {
                            c.handle_ovpn_path(path);
                            return true;
                        }
                    }
                }
            }
            // 2. Single gio::File
            if let Ok(file) = value.get::<gio::File>() {
                if let Some(path) = file.path() {
                    if path.exists() {
                        c.handle_ovpn_path(path);
                        return true;
                    }
                }
            }
            // 3. Raw text/uri-list, gnome-copied-files, local file path, or pasted config text
            if let Ok(raw) = value.get::<String>() {
                if c.handle_text_or_uri_payload(&raw) {
                    return true;
                }
            }
            false
        });
        window.add_controller(drop_target);
    }

    // Bypass Apps Configure button
    {
        let c = ctx.clone();
        ctx.bypass_apps_btn.connect_clicked(move |_| {
            let lang = c.app_state.borrow().lang;
            let current = c.app_state.borrow().bypass_apps.clone();
            let c_toast = c.clone();
            let c_save = c.clone();
            show_bypass_apps_dialog(
                &c.window,
                lang,
                current,
                move |msg| c_toast.show_toast(msg),
                move |new_list| {
                    c_save.app_state.borrow_mut().bypass_apps = new_list;
                    c_save.app_state.borrow().save();
                    c_save.refresh_bypass_row();
                    let s = strings(c_save.app_state.borrow().lang);
                    let is_active = c_save.active_profile_id.borrow().is_some()
                        && !matches!(
                            *c_save.conn_state.borrow(),
                            ConnectionState::Disconnected | ConnectionState::AuthFailed
                        );
                    c_save.show_toast(if is_active {
                        s.bypass_reconnect_toast
                    } else {
                        s.bypass_saved_toast
                    });
                },
            );
        });
    }

    // Language toggle
    {
        let c = ctx.clone();
        ctx.lang_btn.connect_clicked(move |_| {
            let next = c.app_state.borrow().lang.toggle();
            c.app_state.borrow_mut().lang = next;
            c.app_state.borrow().save();
            c.apply_language(next);
        });
    }

    // Forget saved credentials
    {
        let c = ctx.clone();
        ctx.forget_creds_btn.connect_clicked(move |_| {
            c.forget_selected_credentials();
        });
    }

    // Settings switches
    {
        let c = ctx.clone();
        ctx.row_dns_guard.connect_active_notify(move |sw| {
            if *c.suppress_switch_signal.borrow() {
                return;
            }
            c.app_state.borrow_mut().dns_guard = sw.is_active();
            c.app_state.borrow().save();
        });
    }
    {
        let c = ctx.clone();
        ctx.row_kill_switch.connect_active_notify(move |sw| {
            if *c.suppress_switch_signal.borrow() {
                return;
            }
            c.app_state.borrow_mut().kill_switch = sw.is_active();
            c.app_state.borrow().save();
            c.refresh_detail();
            c.sync_tray();
        });
    }
    {
        let c = ctx.clone();
        ctx.row_auto_reconnect.connect_active_notify(move |sw| {
            if *c.suppress_switch_signal.borrow() {
                return;
            }
            c.app_state.borrow_mut().auto_reconnect = sw.is_active();
            c.app_state.borrow().save();
        });
    }
    {
        let c = ctx.clone();
        ctx.row_passwordless.connect_active_notify(move |sw| {
            if *c.suppress_switch_signal.borrow() {
                return;
            }
            let wants_enable = sw.is_active();
            sw.set_sensitive(false);
            let (tx, rx) = mpsc::channel::<Result<bool, String>>();
            polkit::set_passwordless_async(wants_enable, tx);

            let c2 = c.clone();
            let sw2 = sw.clone();
            glib::timeout_add_local(Duration::from_millis(80), move || match rx.try_recv() {
                Ok(Ok(enabled)) => {
                    sw2.set_sensitive(true);
                    let s = strings(c2.app_state.borrow().lang);
                    c2.show_toast(if enabled {
                        s.toast_passwordless_on
                    } else {
                        s.toast_passwordless_off
                    });
                    glib::ControlFlow::Break
                }
                Ok(Err(err)) => {
                    sw2.set_sensitive(true);
                    *c2.suppress_switch_signal.borrow_mut() = true;
                    sw2.set_active(!wants_enable);
                    *c2.suppress_switch_signal.borrow_mut() = false;
                    c2.show_toast(&err);
                    glib::ControlFlow::Break
                }
                Err(mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    sw2.set_sensitive(true);
                    glib::ControlFlow::Break
                }
            });
        });
    }
    {
        let c = ctx.clone();
        ctx.row_close_to_tray.connect_active_notify(move |sw| {
            if *c.suppress_switch_signal.borrow() {
                return;
            }
            c.app_state.borrow_mut().close_to_tray = sw.is_active();
            c.app_state.borrow().save();
        });
    }
    {
        let c = ctx.clone();
        ctx.row_autostart.connect_active_notify(move |sw| {
            if *c.suppress_switch_signal.borrow() {
                return;
            }
            let enabled = sw.is_active();
            let minimize = c.app_state.borrow().close_to_tray;
            match autostart::set_enabled(enabled, minimize) {
                Ok(()) => {
                    c.app_state.borrow_mut().autostart_enabled = enabled;
                    c.app_state.borrow().save();
                    let s = strings(c.app_state.borrow().lang);
                    c.show_toast(if enabled {
                        s.toast_autostart_on
                    } else {
                        s.toast_autostart_off
                    });
                }
                Err(e) => {
                    *c.suppress_switch_signal.borrow_mut() = true;
                    sw.set_active(!enabled);
                    *c.suppress_switch_signal.borrow_mut() = false;
                    c.show_toast(&e);
                }
            }
        });
    }
    {
        let c = ctx.clone();
        ctx.row_auto_connect.connect_active_notify(move |sw| {
            if *c.suppress_switch_signal.borrow() {
                return;
            }
            c.app_state.borrow_mut().auto_connect_on_startup = sw.is_active();
            c.app_state.borrow().save();
        });
    }
    {
        let c = ctx.clone();
        ctx.row_auto_updates.connect_active_notify(move |sw| {
            if *c.suppress_switch_signal.borrow() {
                return;
            }
            c.app_state.borrow_mut().auto_check_updates = sw.is_active();
            c.app_state.borrow().save();
        });
    }
    {
        let c = ctx.clone();
        ctx.check_updates_btn.connect_clicked(move |_| {
            c.trigger_update_check(true);
        });
    }

    // Clear logs
    {
        let c = ctx.clone();
        ctx.clear_logs_btn.connect_clicked(move |_| {
            c.log_entries.borrow_mut().clear();
            let s = strings(c.app_state.borrow().lang);
            c.log_buffer.set_text(s.no_logs);
            c.row_logs_expander.set_subtitle("");
        });
    }

    // Delete profile (with confirmation dialog so users never lose a config accidentally)
    {
        let c = ctx.clone();
        ctx.delete_profile_btn.connect_clicked(move |_| {
            c.confirm_delete_selected_profile();
        });
    }

    // Lab buttons
    {
        let c = ctx.clone();
        ctx.lab_btn_normal.connect_clicked(move |_| {
            c.vpn.borrow_mut().trigger_lab_preset(LabNetworkPreset::Normal);
            c.highlight_lab_chip(Some("normal"));
        });
    }
    {
        let c = ctx.clone();
        ctx.lab_btn_slow.connect_clicked(move |_| {
            c.vpn.borrow_mut().trigger_lab_preset(LabNetworkPreset::LowSpeed);
            c.highlight_lab_chip(Some("slow"));
        });
    }
    {
        let c = ctx.clone();
        ctx.lab_btn_cut.connect_clicked(move |_| {
            c.vpn.borrow_mut().trigger_lab_preset(LabNetworkPreset::InternetCut);
            c.highlight_lab_chip(Some("cut"));
        });
    }
    {
        let c = ctx.clone();
        ctx.lab_btn_restore.connect_clicked(move |_| {
            c.vpn.borrow_mut().trigger_lab_preset(LabNetworkPreset::RestoreOnline);
            c.highlight_lab_chip(Some("normal"));
        });
    }
    {
        let c = ctx.clone();
        ctx.lab_btn_sample.connect_clicked(move |_| {
            c.open_sample_import_preview();
        });
    }

    // Window actions: Toggle Simulation Lab & About
    {
        let act_lab = gio::SimpleAction::new("toggle-lab", None);
        let c = ctx.clone();
        act_lab.connect_activate(move |_, _| {
            let next = !*c.lab_mode.borrow();
            *c.lab_mode.borrow_mut() = next;
            c.lab_bar.set_visible(next);
            if next {
                c.app_state.borrow_mut().ensure_lab_profiles();
            } else {
                // Disconnect if currently running a simulated profile, then remove lab placeholders
                let active_is_sim = c
                    .active_profile_id
                    .borrow()
                    .as_ref()
                    .and_then(|id| {
                        c.app_state
                            .borrow()
                            .profiles
                            .iter()
                            .find(|p| &p.id == id)
                            .map(|p| p.is_simulated)
                    })
                    .unwrap_or(false);
                if active_is_sim {
                    c.disconnect_current();
                }
                c.app_state.borrow_mut().remove_lab_profiles();
            }
            c.refresh_workspace_chrome();
            c.rebuild_sidebar();
            c.refresh_detail();
        });
        window.add_action(&act_lab);
    }
    {
        let act_ks = gio::SimpleAction::new("reset-killswitch", None);
        let c = ctx.clone();
        act_ks.connect_activate(move |_, _| {
            let s = strings(c.app_state.borrow().lang);
            match emergency_disable_killswitch() {
                Ok(()) => c.show_toast(s.toast_ks_reset),
                Err(e) => c.show_toast(&e),
            }
        });
        window.add_action(&act_ks);
    }
    {
        let act_upd = gio::SimpleAction::new("check-updates", None);
        let c = ctx.clone();
        act_upd.connect_activate(move |_, _| {
            c.trigger_update_check(true);
        });
        window.add_action(&act_upd);
    }
    {
        let act_paste = gio::SimpleAction::new("paste-config", None);
        let c = ctx.clone();
        act_paste.connect_activate(move |_, _| {
            c.import_from_clipboard();
        });
        window.add_action(&act_paste);
    }
    {
        let act_quit = gio::SimpleAction::new("quit", None);
        let c = ctx.clone();
        act_quit.connect_activate(move |_, _| {
            c.quit_cleanly();
        });
        window.add_action(&act_quit);
    }
    {
        let act_about = gio::SimpleAction::new("about", None);
        let win_ref = window.clone();
        act_about.connect_activate(move |_, _| {
            let about = adw::AboutDialog::builder()
                .application_name("VeloxVPN")
                .version(env!("CARGO_PKG_VERSION"))
                .comments("Lightweight native Linux OpenVPN client in Rust (GTK4 + Libadwaita)")
                .application_icon("network-vpn-symbolic")
                .build();
            about.present(Some(&win_ref));
        });
        window.add_action(&act_about);
    }

    // Keep System Tray Show/Hide label synced when single-instance activation reveals the window
    {
        let c = ctx.clone();
        window.connect_visible_notify(move |_| {
            c.sync_tray();
        });
    }

    // Close-to-Tray vs Clean Quit
    {
        let c = ctx.clone();
        window.connect_close_request(move |win| {
            let force = *c.force_quit.borrow();
            let wants_tray = c.app_state.borrow().close_to_tray && !c.quit_on_close_flag;
            let host_up = c
                .tray
                .borrow()
                .as_ref()
                .map(|t| t.is_host_active())
                .unwrap_or(false);

            if !force && wants_tray && host_up {
                win.set_visible(false);
                c.sync_tray();
                return glib::Propagation::Stop;
            }

            c.vpn.borrow_mut().disconnect_blocking();
            glib::Propagation::Proceed
        });
    }

    // Automatic background update check (or instant preview when `--simulate-update` is passed)
    if simulate_update {
        let sim = updater::simulated_release_info();
        ctx.present_available_update(sim, false);
    } else if ctx.app_state.borrow().auto_check_updates && !start_in_lab {
        let c = ctx.clone();
        glib::timeout_add_local_once(Duration::from_secs(2), move || {
            c.trigger_update_check(false);
        });
    }

    // Auto-Connect on Startup (only if enabled and profile can connect without blocking on password)
    if ctx.app_state.borrow().auto_connect_on_startup && !start_in_lab {
        let c = ctx.clone();
        glib::timeout_add_local_once(Duration::from_millis(380), move || {
            if let Some(p) = c.selected_profile() {
                if !p.requires_auth || p.has_saved_credentials {
                    c.on_connect_button_clicked();
                }
            }
        });
    }

    // Keep tray visible-state accurate if started minimized
    if start_minimized {
        let c = ctx.clone();
        glib::timeout_add_local_once(Duration::from_millis(250), move || {
            c.sync_tray();
        });
    }

    // Event loop receiver polling (every 50ms) + uptime counter refresh
    {
        let c = ctx.clone();
        let mut tick_count: u32 = 0;
        glib::timeout_add_local(Duration::from_millis(50), move || {
            while let Ok(ev) = ev_rx.try_recv() {
                c.handle_vpn_event(ev);
            }
            tick_count = tick_count.wrapping_add(1);
            if tick_count % 20 == 0 && c.connected_since.borrow().is_some() {
                c.refresh_telemetry_labels();
            }
            glib::ControlFlow::Continue
        });
    }

    window
}

impl WindowContext {
    fn selected_profile(&self) -> Option<VpnProfile> {
        let st = self.app_state.borrow();
        st.selected_profile_in_active_workspace().cloned()
    }

    fn refresh_workspace_chrome(&self) {
        let (lang, ws, proton_acc) = {
            let st = self.app_state.borrow();
            (st.lang, st.active_workspace, st.proton_account.clone())
        };
        let s = strings(lang);
        let scanning = *self.proton_scanning.borrow();

        match ws {
            ProfileSource::Default => {
                self.workspace_btn_label.set_text(s.profiles);
                self.workspace_menu_btn.remove_css_class("proton-active");
                self.import_header_btn.set_visible(true);
                self.paste_header_btn.set_visible(true);
                self.drop_btn.set_visible(true);
                self.proton_panel.set_visible(false);
            }
            ProfileSource::Proton => {
                self.workspace_btn_label.set_text(s.ws_proton);
                self.workspace_menu_btn.add_css_class("proton-active");
                self.import_header_btn.set_visible(false);
                self.paste_header_btn.set_visible(false);
                self.drop_btn.set_visible(false);
                if let Some(acc) = proton_acc {
                    self.proton_panel.set_visible(true);
                    self.proton_user_lbl.set_text(&acc.username);
                    let badge_txt = if acc.max_tier == 0 {
                        "Free"
                    } else {
                        "Plus / Pro"
                    };
                    self.proton_plan_badge.set_text(badge_txt);
                    self.proton_workers_badge.set_text(
                        &s.proton_scan_workers_fmt
                            .replace("{w}", &recommended_worker_count().to_string()),
                    );
                    let is_ir = acc
                        .last_detected_country
                        .as_deref()
                        .map(|c| c.eq_ignore_ascii_case("IR"))
                        .unwrap_or(false)
                        || *self.proton_force_iran_filter.borrow();
                    if is_ir && acc.last_ipv6_filtered_count > 0 {
                        self.proton_iran_badge.set_text(
                            &s.proton_scan_iran_badge_fmt
                                .replace("{n}", &acc.last_ipv6_filtered_count.to_string()),
                        );
                        self.proton_iran_badge.set_visible(true);
                    } else {
                        self.proton_iran_badge.set_visible(false);
                    }
                    self.proton_settings_btn
                        .set_tooltip_text(Some(s.ws_switch_proton_account));
                    self.update_proton_scan_button_visual(scanning);
                } else {
                    self.proton_panel.set_visible(false);
                }
            }
        }
    }

    fn update_proton_scan_button_visual(&self, scanning: bool) {
        let s = strings(self.app_state.borrow().lang);
        let inner = GtkBox::new(Orientation::Horizontal, 5);
        inner.set_halign(Align::Center);
        if scanning {
            inner.append(&Image::from_icon_name("media-playback-stop-symbolic"));
            inner.append(&Label::new(Some(s.proton_stop_keep_btn)));
            self.proton_scan_btn.remove_css_class("suggested-action");
            self.proton_scan_btn.add_css_class("destructive-action");
        } else {
            inner.append(&Image::from_icon_name("view-refresh-symbolic"));
            inner.append(&Label::new(Some(s.proton_update_scan_btn)));
            self.proton_scan_btn.remove_css_class("destructive-action");
            self.proton_scan_btn.add_css_class("suggested-action");
        }
        self.proton_scan_btn.set_child(Some(&inner));
    }

    fn refresh_workspace_popover(&self) {
        while let Some(child) = self.workspace_popover_box.first_child() {
            self.workspace_popover_box.remove(&child);
        }

        let (lang, ws, def_count, pro_count, proton_acc) = {
            let st = self.app_state.borrow();
            (
                st.lang,
                st.active_workspace,
                st.workspace_count(ProfileSource::Default),
                st.workspace_count(ProfileSource::Proton),
                st.proton_account.clone(),
            )
        };
        let s = strings(lang);

        // 1. Default Profiles workspace item
        let def_btn = Button::new();
        def_btn.add_css_class("flat");
        def_btn.add_css_class("velox-ws-popover-btn");
        if ws == ProfileSource::Default {
            def_btn.add_css_class("active");
        }
        let def_row = GtkBox::new(Orientation::Horizontal, 8);
        def_row.set_valign(Align::Center);
        def_row.append(&Image::from_icon_name("folder-symbolic"));
        let def_col = GtkBox::new(Orientation::Vertical, 1);
        def_col.set_hexpand(true);
        let def_lbl = Label::new(Some(s.ws_default));
        def_lbl.set_halign(Align::Start);
        def_lbl.set_xalign(0.0);
        def_lbl.add_css_class("heading");
        let def_sub = Label::new(Some(s.ws_default_sub));
        def_sub.set_halign(Align::Start);
        def_sub.set_xalign(0.0);
        def_sub.add_css_class("caption");
        def_sub.add_css_class("velox-muted");
        def_col.append(&def_lbl);
        def_col.append(&def_sub);
        def_row.append(&def_col);
        let def_cnt = Label::new(Some(&def_count.to_string()));
        def_cnt.add_css_class("velox-ws-count");
        def_row.append(&def_cnt);
        if ws == ProfileSource::Default {
            def_row.append(&Image::from_icon_name("object-select-symbolic"));
        }
        def_btn.set_child(Some(&def_row));
        {
            let c = self.clone();
            def_btn.connect_clicked(move |_| {
                c.workspace_popover.popdown();
                c.switch_workspace(ProfileSource::Default);
            });
        }
        self.workspace_popover_box.append(&def_btn);

        // 2. ProtonVPN workspace item
        let pro_btn = Button::new();
        pro_btn.add_css_class("flat");
        pro_btn.add_css_class("velox-ws-popover-btn");
        if ws == ProfileSource::Proton {
            pro_btn.add_css_class("active");
        }
        let pro_row = GtkBox::new(Orientation::Horizontal, 8);
        pro_row.set_valign(Align::Center);
        pro_row.append(&Image::from_icon_name("security-high-symbolic"));
        let pro_col = GtkBox::new(Orientation::Vertical, 1);
        pro_col.set_hexpand(true);
        let pro_lbl = Label::new(Some(s.ws_proton));
        pro_lbl.set_halign(Align::Start);
        pro_lbl.set_xalign(0.0);
        pro_lbl.add_css_class("heading");
        let pro_sub_txt = match proton_acc.as_ref() {
            Some(acc) => format!(
                "{} · {}",
                acc.username,
                if acc.max_tier == 0 { "Free" } else { "Plus/Pro" }
            ),
            None => s.ws_proton_not_connected.to_string(),
        };
        let pro_sub = Label::new(Some(&pro_sub_txt));
        pro_sub.set_halign(Align::Start);
        pro_sub.set_xalign(0.0);
        pro_sub.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        pro_sub.add_css_class("caption");
        pro_sub.add_css_class("velox-muted");
        pro_col.append(&pro_lbl);
        pro_col.append(&pro_sub);
        pro_row.append(&pro_col);
        if proton_acc.is_some() {
            let pro_cnt = Label::new(Some(&pro_count.to_string()));
            pro_cnt.add_css_class("velox-ws-count");
            pro_row.append(&pro_cnt);
        }
        if ws == ProfileSource::Proton {
            pro_row.append(&Image::from_icon_name("object-select-symbolic"));
        }
        pro_btn.set_child(Some(&pro_row));
        {
            let c = self.clone();
            pro_btn.connect_clicked(move |_| {
                c.workspace_popover.popdown();
                c.switch_workspace(ProfileSource::Proton);
            });
        }
        self.workspace_popover_box.append(&pro_btn);

        self.workspace_popover_box
            .append(&Separator::new(Orientation::Horizontal));

        // 3. "+ Add Proton Account" (or "Switch Proton Account") wizard launcher
        let add_lbl_txt = if proton_acc.is_some() {
            s.ws_switch_proton_account
        } else {
            s.ws_add_proton
        };
        let add_btn = Button::new();
        add_btn.add_css_class("flat");
        add_btn.add_css_class("velox-ws-popover-btn");
        let add_row = GtkBox::new(Orientation::Horizontal, 8);
        add_row.append(&Image::from_icon_name("list-add-symbolic"));
        let add_lbl = Label::new(Some(add_lbl_txt));
        add_lbl.set_halign(Align::Start);
        add_lbl.set_xalign(0.0);
        add_lbl.add_css_class("heading");
        add_row.append(&add_lbl);
        add_btn.set_child(Some(&add_row));
        {
            let c = self.clone();
            add_btn.connect_clicked(move |_| {
                c.workspace_popover.popdown();
                c.open_proton_wizard();
            });
        }
        self.workspace_popover_box.append(&add_btn);

        // 4. Sign Out ProtonVPN (only when signed in)
        if proton_acc.is_some() {
            let out_btn = Button::new();
            out_btn.add_css_class("velox-flat-danger");
            let out_row = GtkBox::new(Orientation::Horizontal, 8);
            out_row.append(&Image::from_icon_name("system-log-out-symbolic"));
            let out_lbl = Label::new(Some(s.ws_signout_proton));
            out_lbl.set_halign(Align::Start);
            out_lbl.set_xalign(0.0);
            out_row.append(&out_lbl);
            out_btn.set_child(Some(&out_row));
            {
                let c = self.clone();
                out_btn.connect_clicked(move |_| {
                    c.workspace_popover.popdown();
                    c.confirm_signout_proton();
                });
            }
            self.workspace_popover_box.append(&out_btn);
        }
    }

    fn switch_workspace(&self, target: ProfileSource) {
        {
            let mut st = self.app_state.borrow_mut();
            st.switch_workspace(target);
            st.save();
        }
        self.refresh_workspace_chrome();
        self.rebuild_sidebar();
        self.refresh_detail();
    }

    fn open_proton_wizard(&self) {
        let lang = self.app_state.borrow().lang;
        let existing = self.app_state.borrow().proton_account.clone();
        let lab = *self.lab_mode.borrow();
        let c = self.clone();
        show_proton_wizard(&self.window, lang, existing.as_ref(), lab, move |res| {
            if res.account.is_lab_demo {
                *c.lab_proton_secrets.borrow_mut() = Some(res.secrets.clone());
            } else if let Err(e) = res.secrets.save_to_vault(&c.cred_store) {
                c.show_toast(&e);
            }
            *c.proton_force_iran_filter.borrow_mut() = res.force_iran_ipv6_filter;
            {
                let mut st = c.app_state.borrow_mut();
                st.proton_account = Some(res.account);
                st.switch_workspace(ProfileSource::Proton);
                st.save();
            }
            c.refresh_workspace_chrome();
            c.rebuild_sidebar();
            c.refresh_detail();
            if res.start_scan_now {
                c.start_proton_scan(Some(res.force_iran_ipv6_filter));
            }
        });
    }

    fn confirm_signout_proton(&self) {
        let lang = self.app_state.borrow().lang;
        let (heading, body, cancel_lbl, ok_lbl) = match lang {
            Lang::En => (
                "Sign out of ProtonVPN?",
                "This clears your ProtonVPN tokens and removes Proton servers. Your Default manual profiles stay untouched.",
                "Cancel",
                "Sign Out",
            ),
            Lang::Fa => (
                "خروج از اکانت پروتون VPN؟",
                "توکن‌های پروتون و لیست سرورهای پروتون پاک می‌شوند. کانفیگ‌های شخصی (پیش‌فرض) شما دست‌نخورده می‌مانند.",
                "لغو",
                "خروج از اکانت",
            ),
        };
        let alert = adw::AlertDialog::builder()
            .heading(heading)
            .body(body)
            .build();
        alert.add_response("cancel", cancel_lbl);
        alert.add_response("signout", ok_lbl);
        alert.set_response_appearance("signout", adw::ResponseAppearance::Destructive);
        alert.set_default_response(Some("cancel"));
        alert.set_close_response("cancel");

        let c = self.clone();
        alert.connect_response(None, move |_, resp| {
            if resp == "signout" {
                if let Some(cancel) = c.proton_scan_cancel.borrow_mut().take() {
                    cancel.store(true, Ordering::Relaxed);
                }
                *c.proton_scanning.borrow_mut() = false;

                // Disconnect only if currently connected to a Proton profile
                let active_is_proton = c
                    .active_profile_id
                    .borrow()
                    .as_ref()
                    .and_then(|id| {
                        c.app_state
                            .borrow()
                            .profiles
                            .iter()
                            .find(|p| &p.id == id)
                            .map(|p| p.source == ProfileSource::Proton)
                    })
                    .unwrap_or(false);
                if active_is_proton {
                    c.disconnect_current();
                }

                let proxy_opt = c
                    .app_state
                    .borrow()
                    .proton_account
                    .as_ref()
                    .and_then(|a| a.proxy_url.clone());
                if let Some(sec) = ProtonSessionSecrets::load_from_vault(&c.cred_store) {
                    thread::spawn(move || {
                        logout_proton_remote(&sec, proxy_opt.as_deref());
                    });
                }
                ProtonSessionSecrets::clear_from_vault(&c.cred_store);
                *c.lab_proton_secrets.borrow_mut() = None;

                {
                    let mut st = c.app_state.borrow_mut();
                    st.clear_proton_workspace();
                    st.save();
                }
                let s = strings(c.app_state.borrow().lang);
                c.show_toast(s.proton_signed_out_toast);
                c.refresh_workspace_chrome();
                c.rebuild_sidebar();
                c.refresh_detail();
            }
        });
        alert.present(Some(&self.window));
    }

    fn on_proton_scan_button_clicked(&self) {
        if *self.proton_scanning.borrow() {
            if let Some(flag) = self.proton_scan_cancel.borrow().as_ref() {
                flag.store(true, Ordering::Relaxed);
            }
            return;
        }
        self.start_proton_scan(None);
    }

    fn start_proton_scan(&self, force_iran_override: Option<bool>) {
        if *self.proton_scanning.borrow() {
            return;
        }
        let Some(account) = self.app_state.borrow().proton_account.clone() else {
            self.open_proton_wizard();
            return;
        };
        let secrets = if account.is_lab_demo {
            match self.lab_proton_secrets.borrow().clone() {
                Some(sec) => sec,
                None => crate::proton::api::lab_demo_proton_account(account.max_tier > 0).1,
            }
        } else {
            match ProtonSessionSecrets::load_from_vault(&self.cred_store) {
                Some(sec) => sec,
                None => {
                    self.open_proton_wizard();
                    return;
                }
            }
        };

        let force_iran = force_iran_override.unwrap_or(*self.proton_force_iran_filter.borrow());
        let cancel_flag = Arc::new(AtomicBool::new(false));
        *self.proton_scanning.borrow_mut() = true;
        *self.proton_scan_cancel.borrow_mut() = Some(Arc::clone(&cancel_flag));

        self.update_proton_scan_button_visual(true);
        self.proton_scan_progress.set_fraction(0.0);
        self.proton_scan_progress.set_visible(true);
        self.proton_scan_status_lbl.set_visible(true);
        let s = strings(self.app_state.borrow().lang);
        self.proton_scan_status_lbl.set_text(s.proton_scan_detecting);

        let (tx, rx) = mpsc::channel::<ScanEvent>();
        start_proton_server_scan(
            account.clone(),
            secrets.clone(),
            force_iran,
            cancel_flag,
            tx,
        );

        let c = self.clone();
        let initial_secrets = secrets;
        let proto_pref = account.protocol_pref;
        let is_lab = account.is_lab_demo;

        glib::timeout_add_local(Duration::from_millis(60), move || {
            let mut finished = false;
            while let Ok(ev) = rx.try_recv() {
                let s = strings(c.app_state.borrow().lang);
                match ev {
                    ScanEvent::Stage(ScanStage::DetectingLocation) => {
                        c.proton_scan_status_lbl.set_text(s.proton_scan_detecting);
                        c.proton_scan_progress.pulse();
                    }
                    ScanEvent::Stage(ScanStage::FetchingServers) => {
                        c.proton_scan_status_lbl.set_text(s.proton_scan_fetching);
                        c.proton_scan_progress.pulse();
                    }
                    ScanEvent::Stage(ScanStage::Scanning {
                        total,
                        workers,
                        ipv6_removed,
                        iran_filter_active,
                    }) => {
                        c.proton_workers_badge.set_text(
                            &s.proton_scan_workers_fmt
                                .replace("{w}", &workers.to_string()),
                        );
                        if iran_filter_active {
                            c.proton_iran_badge.set_text(
                                &s.proton_scan_iran_badge_fmt
                                    .replace("{n}", &ipv6_removed.to_string()),
                            );
                            c.proton_iran_badge.set_visible(true);
                        } else {
                            c.proton_iran_badge.set_visible(false);
                        }
                        c.proton_scan_progress.set_fraction(0.0);
                        let txt = s
                            .proton_scan_progress_fmt
                            .replace("{tested}", "0")
                            .replace("{total}", &total.to_string())
                            .replace("{found}", "0");
                        c.proton_scan_status_lbl.set_text(&txt);
                    }
                    ScanEvent::Progress {
                        tested,
                        total,
                        reachable,
                        best_ms,
                    } => {
                        let frac = if total == 0 {
                            1.0
                        } else {
                            (tested as f64 / total as f64).clamp(0.0, 1.0)
                        };
                        c.proton_scan_progress.set_fraction(frac);
                        let mut txt = s
                            .proton_scan_progress_fmt
                            .replace("{tested}", &tested.to_string())
                            .replace("{total}", &total.to_string())
                            .replace("{found}", &reachable.to_string());
                        if let Some(ms) = best_ms {
                            txt.push_str(&format!(" · \u{2066}{ms} ms\u{2069}"));
                        }
                        c.proton_scan_status_lbl.set_text(&txt);
                    }
                    ScanEvent::Finished {
                        results,
                        detected_country,
                        ipv6_removed,
                        iran_filter_active,
                        updated_tier,
                        updated_plan_title,
                        updated_secrets,
                    } => {
                        finished = true;
                        *c.proton_scanning.borrow_mut() = false;
                        *c.proton_scan_cancel.borrow_mut() = None;
                        c.proton_scan_progress.set_visible(false);
                        c.proton_scan_status_lbl.set_visible(false);
                        c.update_proton_scan_button_visual(false);

                        let effective_secrets = updated_secrets
                            .clone()
                            .unwrap_or_else(|| initial_secrets.clone());
                        if !is_lab {
                            let _ = effective_secrets.save_to_vault(&c.cred_store);
                        } else {
                            *c.lab_proton_secrets.borrow_mut() = Some(effective_secrets.clone());
                        }

                        let mut materialized = Vec::with_capacity(results.len());
                        for item in &results {
                            if let Ok(prof) = materialize_proton_profile(
                                &item.candidate,
                                &effective_secrets,
                                proto_pref,
                                iran_filter_active,
                                item.latency_ms,
                                item.reachable_tcp_port,
                                is_lab,
                                &c.cred_store,
                            ) {
                                materialized.push(prof);
                            }
                        }

                        let found_len = materialized.len();
                        {
                            let mut st = c.app_state.borrow_mut();
                            if let Some(ref mut acc) = st.proton_account {
                                if let Some(t) = updated_tier {
                                    acc.max_tier = t;
                                }
                                if let Some(title) = updated_plan_title {
                                    acc.plan_title = title;
                                }
                                acc.last_synced_unix = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .ok()
                                    .map(|d| d.as_secs());
                                acc.last_detected_country = detected_country;
                                acc.last_ipv6_filtered_count = ipv6_removed;
                            }
                            if found_len > 0 {
                                st.replace_proton_profiles(materialized);
                            }
                            st.save();
                        }

                        let toast_msg = if found_len > 0 {
                            s.proton_scan_done_toast_fmt
                                .replace("{n}", &found_len.to_string())
                        } else {
                            s.proton_scan_none_toast.to_string()
                        };
                        c.show_toast(&toast_msg);
                        c.refresh_workspace_chrome();
                        c.rebuild_sidebar();
                        c.refresh_detail();
                    }
                    ScanEvent::Error(err) => {
                        finished = true;
                        *c.proton_scanning.borrow_mut() = false;
                        *c.proton_scan_cancel.borrow_mut() = None;
                        c.proton_scan_progress.set_visible(false);
                        c.proton_scan_status_lbl.set_visible(false);
                        c.update_proton_scan_button_visual(false);
                        c.show_toast(&err);
                    }
                }
            }
            if finished {
                glib::ControlFlow::Break
            } else {
                glib::ControlFlow::Continue
            }
        });
    }

    fn toggle_pin_profile(&self, profile_id: &str) {
        let new_pinned = {
            let mut st = self.app_state.borrow_mut();
            let res = st.toggle_pin(profile_id);
            st.save();
            res
        };
        if let Some(pinned) = new_pinned {
            let s = strings(self.app_state.borrow().lang);
            self.show_toast(if pinned {
                s.toast_pinned
            } else {
                s.toast_unpinned
            });
            self.rebuild_sidebar();
            self.sync_tray();
        }
    }

    fn reorder_profile_row(&self, from_vis: usize, to_vis: usize) {
        let changed = {
            let mut st = self.app_state.borrow_mut();
            let ok = st.reorder_visible_profile(from_vis, to_vis);
            if ok {
                st.save();
            }
            ok
        };
        if changed {
            self.rebuild_sidebar();
            self.sync_tray();
        }
    }

    fn show_toast(&self, msg: &str) {
        let toast = adw::Toast::builder().title(msg).timeout(3).build();
        self.toast_overlay.add_toast(toast);
    }

    fn highlight_lab_chip(&self, which: Option<&str>) {
        for btn in [
            &self.lab_btn_normal,
            &self.lab_btn_slow,
            &self.lab_btn_cut,
            &self.lab_btn_restore,
        ] {
            btn.remove_css_class("active");
        }
        match which {
            Some("normal") => self.lab_btn_normal.add_css_class("active"),
            Some("slow") => self.lab_btn_slow.add_css_class("active"),
            Some("cut") => self.lab_btn_cut.add_css_class("active"),
            _ => {}
        }
    }

    fn switch_theme(&self, theme_id: &str) {
        let theme = find_theme(theme_id);
        self.app_state.borrow_mut().theme_id = theme.id.to_string();
        self.app_state.borrow().save();

        apply_theme(&self.css_provider, theme);
        self.particles.set_palette(theme.particles);

        let lang = self.app_state.borrow().lang;
        let s = strings(lang);
        let theme_name = match lang {
            Lang::En => theme.name_en,
            Lang::Fa => theme.name_fa,
        };
        self.show_toast(&format!("{}: {}", s.toast_theme_changed, theme_name));
    }

    fn apply_language(&self, lang: Lang) {
        gtk4::Widget::set_default_direction(if lang.is_rtl() {
            gtk4::TextDirection::Rtl
        } else {
            gtk4::TextDirection::Ltr
        });
        self.particles.set_rtl(lang.is_rtl());

        let s = strings(lang);
        self.lang_btn.set_label(lang.code());
        self.sidebar_page.set_title(s.profiles);
        self.content_page.set_title(s.app_name);
        self.paste_header_btn.set_tooltip_text(Some(s.paste_tooltip));
        self.refresh_deps_banner();
        self.update_banner.set_button_label(Some(s.update_banner_btn));
        if let Some(ref rel) = *self.available_update.borrow() {
            self.update_banner.set_title(&format!(
                "{} \u{2066}v{}\u{2069}",
                s.update_banner_prefix, rel.version
            ));
        }
        self.drop_btn_label.set_text(s.drop_hint);
        self.empty_status.set_title(s.empty_title);
        self.empty_status.set_description(Some(s.empty_subtitle));
        self.empty_import_btn.set_label(s.import_ovpn);

        // Update import button in sidebar header
        let imp_inner = GtkBox::new(Orientation::Horizontal, 5);
        imp_inner.append(&Image::from_icon_name("list-add-symbolic"));
        imp_inner.append(&Label::new(Some(s.import_ovpn)));
        self.import_header_btn.set_child(Some(&imp_inner));

        // Update lab bar labels
        self.lab_lbl.set_text(s.lab_banner);
        self.lab_btn_normal.set_label(s.lab_normal);
        self.lab_btn_slow.set_label(s.lab_low_speed);
        self.lab_btn_cut.set_label(s.lab_cut_net);
        self.lab_btn_restore.set_label(s.lab_restore);
        self.lab_btn_sample.set_label(s.lab_sample);

        // All Libadwaita group/row titles Pango-escaped cleanly!
        self.group_tunnel.set_title(&pango_escape(s.group_tunnel));
        self.row_ip_duration.set_title(&pango_escape(s.row_ip_duration));
        self.row_traffic.set_title(&pango_escape(s.row_traffic));
        self.row_protocol.set_title(&pango_escape(s.row_protocol));

        self.group_security.set_title(&pango_escape(s.group_security));
        self.row_creds.set_title(&pango_escape(s.row_credentials));
        self.forget_creds_btn.set_label(s.forget_creds);
        self.row_dns_guard.set_title(&pango_escape(s.row_dns_guard));
        self.row_dns_guard
            .set_subtitle(&pango_escape(s.row_dns_guard_sub));
        self.row_kill_switch
            .set_title(&pango_escape(s.row_kill_switch));
        self.row_kill_switch
            .set_subtitle(&pango_escape(s.row_kill_switch_sub));
        self.hero_ks_pill.set_text(s.badge_kill_switch);
        self.row_auto_reconnect
            .set_title(&pango_escape(s.row_auto_reconnect));
        self.row_auto_reconnect
            .set_subtitle(&pango_escape(s.row_auto_reconnect_sub));
        self.row_passwordless
            .set_title(&pango_escape(s.row_passwordless));
        self.row_passwordless
            .set_subtitle(&pango_escape(s.row_passwordless_sub));
        self.refresh_bypass_row();

        self.group_system.set_title(&pango_escape(s.group_system));
        self.row_close_to_tray
            .set_title(&pango_escape(s.row_close_to_tray));
        self.row_close_to_tray
            .set_subtitle(&pango_escape(s.row_close_to_tray_sub));
        self.row_autostart.set_title(&pango_escape(s.row_autostart));
        self.row_autostart
            .set_subtitle(&pango_escape(s.row_autostart_sub));
        self.row_auto_connect
            .set_title(&pango_escape(s.row_auto_connect));
        self.row_auto_connect
            .set_subtitle(&pango_escape(s.row_auto_connect_sub));
        self.row_auto_updates
            .set_title(&pango_escape(s.row_auto_updates));
        self.row_auto_updates
            .set_subtitle(&pango_escape(s.row_auto_updates_sub));
        self.row_check_updates
            .set_title(&pango_escape(s.row_check_updates));
        self.check_updates_btn.set_label(s.btn_check_now);

        self.group_compat.set_title(&pango_escape(s.group_compat));
        self.row_compat_fixes
            .set_title(&pango_escape(s.row_compat_fixes));
        self.row_logs_expander.set_title(&pango_escape(s.logs_title));
        self.clear_logs_btn.set_label(s.clear_logs);
        self.delete_profile_btn.set_label(s.delete_profile);

        if self.log_entries.borrow().is_empty() {
            self.log_buffer.set_text(s.no_logs);
        }

        self.refresh_workspace_chrome();
        self.rebuild_sidebar();
        self.refresh_detail();
    }

    fn rebuild_sidebar(&self) {
        *self.suppress_list_signal.borrow_mut() = true;
        while let Some(child) = self.sidebar_list.first_child() {
            self.sidebar_list.remove(&child);
        }

        let (lang, visible, selected_id) = {
            let st = self.app_state.borrow();
            let vis: Vec<VpnProfile> = st.visible_profiles().into_iter().cloned().collect();
            let sel = st
                .selected_profile_id
                .clone()
                .filter(|id| vis.iter().any(|p| &p.id == id))
                .or_else(|| vis.first().map(|p| p.id.clone()));
            (st.lang, vis, sel)
        };
        let s = strings(lang);
        let active_id = self.active_profile_id.borrow().clone();
        let conn_state = *self.conn_state.borrow();

        let mut selected_row_idx: Option<i32> = None;

        for (i, p) in visible.iter().enumerate() {
            let row = ListBoxRow::new();
            if p.pinned {
                row.add_css_class("velox-row-pinned");
            }

            let hbox = GtkBox::new(Orientation::Horizontal, 8);
            hbox.set_margin_top(6);
            hbox.set_margin_bottom(6);
            hbox.set_margin_start(4);
            hbox.set_margin_end(4);
            hbox.set_valign(Align::Center);

            // Subtle drag handle grip icon
            let drag_icon = Image::from_icon_name("list-drag-handle-symbolic");
            drag_icon.add_css_class("velox-drag-handle");
            drag_icon.set_tooltip_text(Some(s.drag_reorder_tooltip));
            hbox.append(&drag_icon);

            // Status dot
            let dot = GtkBox::new(Orientation::Horizontal, 0);
            dot.add_css_class("velox-dot");
            dot.set_valign(Align::Center);
            if active_id.as_deref() == Some(&p.id) {
                match conn_state {
                    ConnectionState::Connected => dot.add_css_class("connected"),
                    ConnectionState::Connecting => dot.add_css_class("connecting"),
                    ConnectionState::LowSpeed => dot.add_css_class("low-speed"),
                    ConnectionState::Reconnecting | ConnectionState::AuthFailed => {
                        dot.add_css_class("reconnecting")
                    }
                    ConnectionState::Disconnected => {}
                }
            }
            hbox.append(&dot);

            // Title & metadata row
            let v = GtkBox::new(Orientation::Vertical, 2);
            v.set_hexpand(true);
            let title = Label::new(Some(&p.name));
            title.set_halign(Align::Start);
            title.set_xalign(0.0);
            title.set_ellipsize(gtk4::pango::EllipsizeMode::End);
            title.add_css_class("heading");

            let proto_tag = match p.protocol {
                VpnProtocol::WireGuard => p.protocol.short_badge(),
                VpnProtocol::OpenVpn => p.proto.as_str(),
            };
            let sub_row = GtkBox::new(Orientation::Horizontal, 5);
            let sub_text = if p.source == ProfileSource::Proton {
                let load_part = p
                    .load_pct
                    .map(|l| format!(" · {l}%"))
                    .unwrap_or_default();
                format!("\u{2066}{proto_tag}{load_part}\u{2069}")
            } else {
                format!("\u{2066}{proto_tag} · {}\u{2069}", p.original_filename)
            };
            let sub = Label::new(Some(&sub_text));
            sub.set_halign(Align::Start);
            sub.set_xalign(0.0);
            sub.set_ellipsize(gtk4::pango::EllipsizeMode::End);
            sub.add_css_class("caption");
            sub.add_css_class("velox-muted");
            sub_row.append(&sub);

            if let Some(ms) = p.last_ping_ms {
                let ping_lbl = Label::new(Some(&format!("\u{2066}{ms} ms\u{2069}")));
                ping_lbl.add_css_class("velox-ping-pill");
                ping_lbl.add_css_class("velox-mono");
                if ms < 90 {
                    ping_lbl.add_css_class("fast");
                } else if ms < 170 {
                    ping_lbl.add_css_class("mid");
                } else {
                    ping_lbl.add_css_class("slow");
                }
                sub_row.append(&ping_lbl);
            }

            v.append(&title);
            v.append(&sub_row);
            hbox.append(&v);

            // Credential badge (compact)
            if p.source == ProfileSource::Default {
                let icon_name = if !p.requires_auth {
                    "security-high-symbolic"
                } else if p.has_saved_credentials {
                    "emblem-ok-symbolic"
                } else {
                    "dialog-password-symbolic"
                };
                let badge = Image::from_icon_name(icon_name);
                badge.add_css_class("velox-muted");
                hbox.append(&badge);
            }

            // Pin / Unpin button
            let pin_btn = Button::from_icon_name("view-pin-symbolic");
            pin_btn.add_css_class("flat");
            pin_btn.add_css_class("velox-pin-btn");
            if p.pinned {
                pin_btn.add_css_class("pinned");
                pin_btn.set_tooltip_text(Some(s.unpin_tooltip));
            } else {
                pin_btn.set_tooltip_text(Some(s.pin_tooltip));
            }
            pin_btn.set_valign(Align::Center);
            {
                let c = self.clone();
                let pid = p.id.clone();
                pin_btn.connect_clicked(move |_| {
                    c.toggle_pin_profile(&pid);
                });
            }
            hbox.append(&pin_btn);

            row.set_child(Some(&hbox));

            // Internal Drag-and-Drop Vertical Reordering using `i32` visible index.
            // Using `i32` guarantees ZERO collision with the window's external file DropTarget
            // (`FileList` / `gio::File` / `String`)!
            let drag_source = DragSource::builder()
                .actions(gdk::DragAction::MOVE)
                .build();
            let drag_idx = i as i32;
            drag_source.connect_prepare(move |_, _, _| {
                Some(gdk::ContentProvider::for_value(&drag_idx.to_value()))
            });
            {
                let row_drag = row.clone();
                drag_source.connect_drag_begin(move |src, _| {
                    row_drag.add_css_class("velox-row-dragging");
                    let paintable = gtk4::WidgetPaintable::new(Some(&row_drag));
                    src.set_icon(Some(&paintable), 12, 12);
                });
            }
            {
                let row_end = row.clone();
                drag_source.connect_drag_end(move |_, _, _| {
                    row_end.remove_css_class("velox-row-dragging");
                });
            }
            row.add_controller(drag_source);

            let row_drop = DropTarget::builder()
                .actions(gdk::DragAction::MOVE)
                .build();
            row_drop.set_types(&[i32::static_type()]);
            {
                let r_mot = row.clone();
                row_drop.connect_motion(move |_, _, y| {
                    let h = r_mot.height().max(1) as f64;
                    if y < h / 2.0 {
                        r_mot.add_css_class("velox-drop-above");
                        r_mot.remove_css_class("velox-drop-below");
                    } else {
                        r_mot.add_css_class("velox-drop-below");
                        r_mot.remove_css_class("velox-drop-above");
                    }
                    gdk::DragAction::MOVE
                });
            }
            {
                let r_leave = row.clone();
                row_drop.connect_leave(move |_| {
                    r_leave.remove_css_class("velox-drop-above");
                    r_leave.remove_css_class("velox-drop-below");
                });
            }
            {
                let c = self.clone();
                let r_drop = row.clone();
                let target_idx = i;
                row_drop.connect_drop(move |_, val, _, y| {
                    r_drop.remove_css_class("velox-drop-above");
                    r_drop.remove_css_class("velox-drop-below");
                    if let Ok(from_i32) = val.get::<i32>() {
                        if from_i32 >= 0 {
                            let from = from_i32 as usize;
                            let h = r_drop.height().max(1) as f64;
                            let drop_below = y >= h / 2.0;
                            let mut dest = if drop_below {
                                target_idx + 1
                            } else {
                                target_idx
                            };
                            if from < dest {
                                dest = dest.saturating_sub(1);
                            }
                            c.reorder_profile_row(from, dest);
                            return true;
                        }
                    }
                    false
                });
            }
            row.add_controller(row_drop);

            self.sidebar_list.append(&row);

            if selected_id.as_deref() == Some(&p.id) {
                selected_row_idx = Some(i as i32);
            }
        }

        if let Some(idx) = selected_row_idx {
            if let Some(r) = self.sidebar_list.row_at_index(idx) {
                self.sidebar_list.select_row(Some(&r));
            }
        }
        *self.suppress_list_signal.borrow_mut() = false;
    }

    fn refresh_detail(&self) {
        let Some(p) = self.selected_profile() else {
            let (lang, ws, has_proton) = {
                let st = self.app_state.borrow();
                (st.lang, st.active_workspace, st.proton_account.is_some())
            };
            let s = strings(lang);
            match ws {
                ProfileSource::Default => {
                    self.empty_status.set_icon_name(Some("network-vpn-symbolic"));
                    self.empty_status.set_title(s.empty_title);
                    self.empty_status.set_description(Some(s.empty_subtitle));
                    self.empty_import_btn.set_label(s.import_ovpn);
                }
                ProfileSource::Proton if !has_proton => {
                    self.empty_status
                        .set_icon_name(Some("security-high-symbolic"));
                    self.empty_status.set_title(s.proton_empty_title);
                    self.empty_status
                        .set_description(Some(s.proton_empty_subtitle));
                    self.empty_import_btn.set_label(s.proton_connect_account_btn);
                }
                ProfileSource::Proton => {
                    self.empty_status
                        .set_icon_name(Some("view-refresh-symbolic"));
                    self.empty_status.set_title(s.proton_no_servers_title);
                    self.empty_status
                        .set_description(Some(s.proton_no_servers_subtitle));
                    self.empty_import_btn.set_label(s.proton_update_scan_btn);
                }
            }
            self.main_stack.set_visible_child_name("empty");
            self.particles.set_mode(ParticleMode::Idle);
            return;
        };
        self.main_stack.set_visible_child_name("detail");

        let lang = self.app_state.borrow().lang;
        let s = strings(lang);
        let active_id = self.active_profile_id.borrow().clone();
        let is_this_active = active_id.as_deref() == Some(&p.id);
        let eff_state = if is_this_active {
            *self.conn_state.borrow()
        } else {
            ConnectionState::Disconnected
        };

        // Hero titles
        self.hero_title.set_text(&p.name);
        self.hero_subtitle.set_text(&format!(
            "\u{2066}{}:{} · {}\u{2069}",
            p.server_host, p.server_port, p.cipher
        ));
        self.hero_proto_pill.remove_css_class("wireguard");
        if p.protocol == VpnProtocol::WireGuard {
            self.hero_proto_pill.add_css_class("wireguard");
            self.hero_proto_pill
                .set_text(&format!("\u{2066}WireGuard · {}\u{2069}", p.server_port));
        } else {
            self.hero_proto_pill
                .set_text(&format!("\u{2066}{} · {}\u{2069}", p.proto, p.server_port));
        }

        for cls in [
            "state-connected",
            "state-connecting",
            "state-low-speed",
            "state-reconnecting",
        ] {
            self.hero_frame.remove_css_class(cls);
        }
        for cls in ["connected", "connecting", "low-speed", "reconnecting"] {
            self.hero_status_pill.remove_css_class(cls);
        }
        for cls in ["connected", "connecting"] {
            self.hero_connect_btn.remove_css_class(cls);
        }
        for cls in ["velox-banner-warn", "velox-banner-error"] {
            self.hero_banner_box.remove_css_class(cls);
        }

        match eff_state {
            ConnectionState::Disconnected => {
                self.hero_status_pill.set_text(s.status_disconnected);
                self.hero_connect_btn.set_label(s.connect);
                let err_for_this = self
                    .startup_error_msg
                    .borrow()
                    .as_ref()
                    .and_then(|(pid, msg)| if pid == &p.id { Some(msg.clone()) } else { None });
                if let Some(err_txt) = err_for_this {
                    self.hero_frame.add_css_class("state-reconnecting");
                    self.hero_banner_box.add_css_class("velox-banner-error");
                    self.hero_banner_icon
                        .set_icon_name(Some("dialog-error-symbolic"));
                    self.hero_banner_label.set_text(&err_txt);
                    self.hero_banner_box.set_visible(true);
                } else {
                    self.hero_banner_box.set_visible(false);
                }
                self.highlight_lab_chip(None);
            }
            ConnectionState::Connecting => {
                self.hero_frame.add_css_class("state-connecting");
                self.hero_status_pill.add_css_class("connecting");
                self.hero_status_pill.set_text(s.status_connecting);
                self.hero_connect_btn.add_css_class("connecting");
                self.hero_connect_btn.set_label(s.cancel);
                self.hero_banner_box.set_visible(false);
            }
            ConnectionState::Connected => {
                self.hero_frame.add_css_class("state-connected");
                self.hero_status_pill.add_css_class("connected");
                self.hero_status_pill.set_text(s.status_connected);
                self.hero_connect_btn.add_css_class("connected");
                self.hero_connect_btn.set_label(s.disconnect);
                self.hero_banner_box.set_visible(false);
                self.highlight_lab_chip(Some("normal"));
            }
            ConnectionState::LowSpeed => {
                self.hero_frame.add_css_class("state-low-speed");
                self.hero_status_pill.add_css_class("low-speed");
                self.hero_status_pill.set_text(s.status_low_speed);
                self.hero_connect_btn.add_css_class("connected");
                self.hero_connect_btn.set_label(s.disconnect);

                self.hero_banner_box.add_css_class("velox-banner-warn");
                self.hero_banner_icon
                    .set_icon_name(Some("dialog-warning-symbolic"));
                self.hero_banner_label.set_text(s.warning_low_speed);
                self.hero_banner_box.set_visible(true);
                self.highlight_lab_chip(Some("slow"));
            }
            ConnectionState::Reconnecting => {
                self.hero_frame.add_css_class("state-reconnecting");
                self.hero_status_pill.add_css_class("reconnecting");
                self.hero_status_pill.set_text(s.status_reconnecting);
                self.hero_connect_btn.add_css_class("connected");
                self.hero_connect_btn.set_label(s.disconnect);

                self.hero_banner_box.add_css_class("velox-banner-error");
                self.hero_banner_icon
                    .set_icon_name(Some("network-error-symbolic"));
                self.hero_banner_label.set_text(s.warning_connection_lost);
                self.hero_banner_box.set_visible(true);
                self.highlight_lab_chip(Some("cut"));
            }
            ConnectionState::AuthFailed => {
                self.hero_frame.add_css_class("state-reconnecting");
                self.hero_status_pill.add_css_class("reconnecting");
                self.hero_status_pill.set_text(s.status_auth_failed);
                self.hero_connect_btn.set_label(s.connect);
                self.hero_banner_box.add_css_class("velox-banner-error");
                self.hero_banner_icon
                    .set_icon_name(Some("dialog-error-symbolic"));
                self.hero_banner_label.set_text(s.auth_err_banner);
                self.hero_banner_box.set_visible(true);
            }
        }

        // Protocol & Auth rows (escaped cleanly)
        self.val_protocol.set_text(&format!(
            "\u{2066}{} {} · {}\u{2069}",
            p.proto, p.server_port, p.cipher
        ));

        if p.protocol == VpnProtocol::WireGuard {
            self.row_creds
                .set_subtitle(&pango_escape(s.cred_wg_keypair));
            self.forget_creds_btn.set_visible(false);
        } else if !p.requires_auth {
            self.row_creds.set_subtitle(&pango_escape(s.cred_cert_only));
            self.forget_creds_btn.set_visible(false);
        } else if p.has_saved_credentials {
            let hint = p
                .saved_username_hint
                .as_deref()
                .map(|u| format!("{} ({})", s.cred_saved, u))
                .unwrap_or_else(|| s.cred_saved.to_string());
            self.row_creds.set_subtitle(&pango_escape(&hint));
            self.forget_creds_btn.set_visible(true);
        } else {
            self.row_creds.set_subtitle(&pango_escape(s.cred_required));
            self.forget_creds_btn.set_visible(false);
        }

        let compat_summary = if p.compat_notes.is_empty() {
            match p.protocol {
                VpnProtocol::WireGuard => "Kernel WireGuard tunnel · DNS Guard ready".to_string(),
                VpnProtocol::OpenVpn => "Native OpenVPN 2.6/2.7 ready".to_string(),
            }
        } else {
            p.compat_notes.join("  ·  ")
        };
        self.row_compat_fixes
            .set_subtitle(&pango_escape(&compat_summary));

        self.refresh_deps_banner();

        let ks_armed = self.app_state.borrow().kill_switch
            && matches!(
                eff_state,
                ConnectionState::Connected
                    | ConnectionState::LowSpeed
                    | ConnectionState::Reconnecting
            );
        self.hero_ks_pill.set_visible(ks_armed);

        self.refresh_telemetry_labels();
        self.sync_tray();
    }

    fn sync_tray(&self) {
        let Some(ref tray) = *self.tray.borrow() else {
            return;
        };
        let st = self.app_state.borrow();
        let s = strings(st.lang);
        let conn_state = *self.conn_state.borrow();
        let active_id = self.active_profile_id.borrow().clone();
        let active_name = active_id
            .as_ref()
            .and_then(|id| st.profiles.iter().find(|p| &p.id == id))
            .map(|p| p.name.clone());

        let summary_line = match conn_state {
            ConnectionState::Disconnected => s.status_disconnected.to_string(),
            ConnectionState::Connecting => s.status_connecting.to_string(),
            ConnectionState::Connected => s.status_connected.to_string(),
            ConnectionState::LowSpeed => s.status_low_speed.to_string(),
            ConnectionState::Reconnecting => s.status_reconnecting.to_string(),
            ConnectionState::AuthFailed => s.status_auth_failed.to_string(),
        };

        let profiles = st
            .visible_profiles()
            .into_iter()
            .take(20)
            .map(|p| TrayProfileItem {
                id: p.id.clone(),
                name: p.name.clone(),
                is_selected: st.selected_profile_id.as_deref() == Some(&p.id),
                is_active: active_id.as_deref() == Some(&p.id)
                    && !matches!(
                        conn_state,
                        ConnectionState::Disconnected | ConnectionState::AuthFailed
                    ),
            })
            .collect();

        let ks_armed = st.kill_switch
            && matches!(
                conn_state,
                ConnectionState::Connected
                    | ConnectionState::LowSpeed
                    | ConnectionState::Reconnecting
            );

        tray.update(TraySnapshot {
            state: conn_state,
            active_name,
            summary_line,
            window_visible: self.window.is_visible(),
            rtl: st.lang.is_rtl(),
            kill_switch_armed: ks_armed,
            profiles,
        });
    }

    fn refresh_deps_banner(&self) {
        let s = strings(self.app_state.borrow().lang);
        let selected_proto = self
            .selected_profile()
            .map(|p| p.protocol)
            .unwrap_or(VpnProtocol::OpenVpn);

        let ovpn_ok = *self.openvpn_available.borrow();
        let wg_ok = *self.wireguard_available.borrow();

        let missing = if self.simulate_missing_wireguard && !wg_ok {
            Some(DependencyKind::WireGuard)
        } else if self.simulate_missing_openvpn && !ovpn_ok {
            Some(DependencyKind::OpenVpn)
        } else {
            match selected_proto {
                VpnProtocol::WireGuard if !wg_ok => Some(DependencyKind::WireGuard),
                VpnProtocol::OpenVpn if !ovpn_ok => Some(DependencyKind::OpenVpn),
                _ => None,
            }
        };

        if let Some(kind) = missing {
            *self.active_missing_dep.borrow_mut() = kind;
            match kind {
                DependencyKind::OpenVpn => {
                    self.deps_banner.set_title(s.deps_banner_title);
                    self.deps_banner.set_button_label(Some(s.deps_banner_btn));
                }
                DependencyKind::WireGuard => {
                    self.deps_banner.set_title(s.wg_deps_banner_title);
                    self.deps_banner.set_button_label(Some(s.wg_deps_banner_btn));
                }
            }
            self.deps_banner.set_revealed(true);
        } else {
            self.deps_banner.set_revealed(false);
        }
    }

    fn open_install_dependency_dialog(&self, kind: DependencyKind) {
        let lang = self.app_state.borrow().lang;
        let c_toast = self.clone();
        let c_done = self.clone();
        show_install_dependency_dialog(
            &self.window,
            lang,
            kind,
            move |msg| c_toast.show_toast(msg),
            move || {
                match kind {
                    DependencyKind::OpenVpn => *c_done.openvpn_available.borrow_mut() = true,
                    DependencyKind::WireGuard => *c_done.wireguard_available.borrow_mut() = true,
                }
                c_done.refresh_deps_banner();
            },
        );
    }

    fn handle_tray_command(&self, cmd: TrayCommand) {
        match cmd {
            TrayCommand::ToggleWindow => {
                if self.window.is_visible() {
                    self.window.set_visible(false);
                } else {
                    self.window.present();
                }
                self.sync_tray();
            }
            TrayCommand::ToggleConnect => {
                self.on_connect_button_clicked();
            }
            TrayCommand::SelectAndConnect(profile_id) => {
                {
                    let mut st = self.app_state.borrow_mut();
                    if let Some(src) = st
                        .profiles
                        .iter()
                        .find(|p| p.id == profile_id)
                        .map(|p| p.source)
                    {
                        st.switch_workspace(src);
                    }
                    st.set_selected_profile(Some(profile_id));
                    st.save();
                }
                self.refresh_workspace_chrome();
                self.rebuild_sidebar();
                self.refresh_detail();
                self.on_connect_button_clicked();
            }
            TrayCommand::Quit => {
                self.quit_cleanly();
            }
        }
    }

    fn quit_cleanly(&self) {
        *self.force_quit.borrow_mut() = true;
        self.vpn.borrow_mut().disconnect_blocking();
        self.window.close();
    }

    fn refresh_telemetry_labels(&self) {
        let Some(p) = self.selected_profile() else {
            return;
        };
        let is_this_active = self.active_profile_id.borrow().as_deref() == Some(&p.id);
        let st = *self.conn_state.borrow();
        let show_live = is_this_active
            && matches!(
                st,
                ConnectionState::Connected
                    | ConnectionState::LowSpeed
                    | ConnectionState::Reconnecting
            );

        if !show_live {
            self.val_ip_duration.set_text("—");
            self.val_traffic.set_text("—");
            self.hero_telemetry_bar.set_visible(false);
            return;
        }

        let ip = self
            .tunnel_ip
            .borrow()
            .clone()
            .unwrap_or_else(|| "tun0".into());
        let uptime = self
            .connected_since
            .borrow()
            .map(|t| format_duration(t.elapsed().as_secs()))
            .unwrap_or_else(|| "00:00:00".into());
        self.val_ip_duration
            .set_text(&format!("\u{2066}{ip}  ·  {uptime}\u{2069}"));

        let down = *self.down_bps.borrow();
        let up = *self.up_bps.borrow();
        let ping_txt = self
            .latency_ms
            .borrow()
            .map(|ms| format!("  ·  {ms} ms"))
            .unwrap_or_default();
        self.val_traffic.set_text(&format!(
            "\u{2066}↓ {}  ·  ↑ {}{}\u{2069}",
            format_rate(down),
            format_rate(up),
            ping_txt
        ));

        self.hero_telemetry_label.set_text(&format!(
            "\u{2066}{ip}  ·  ↓ {}  ·  ↑ {}{}  ·  {uptime}\u{2069}",
            format_rate(down),
            format_rate(up),
            ping_txt
        ));
        self.hero_telemetry_bar.set_visible(true);
    }

    fn on_connect_button_clicked(&self) {
        let Some(profile) = self.selected_profile() else {
            return;
        };
        let active_id = self.active_profile_id.borrow().clone();
        let st = *self.conn_state.borrow();

        if active_id.as_deref() == Some(&profile.id)
            && !matches!(
                st,
                ConnectionState::Disconnected | ConnectionState::AuthFailed
            )
        {
            self.disconnect_current();
            return;
        }

        // For real profiles, verify the matching engine (`openvpn` or `wireguard-tools`) is installed!
        if !profile.is_simulated {
            let (kind, available) = match profile.protocol {
                VpnProtocol::OpenVpn => {
                    let ok = *self.openvpn_available.borrow()
                        || (!self.simulate_missing_openvpn && deps::is_openvpn_installed());
                    if ok {
                        *self.openvpn_available.borrow_mut() = true;
                    }
                    (DependencyKind::OpenVpn, ok)
                }
                VpnProtocol::WireGuard => {
                    let ok = *self.wireguard_available.borrow()
                        || (!self.simulate_missing_wireguard && deps::is_wireguard_installed());
                    if ok {
                        *self.wireguard_available.borrow_mut() = true;
                    }
                    (DependencyKind::WireGuard, ok)
                }
            };
            if !available {
                if active_id.is_some() && !matches!(st, ConnectionState::Disconnected) {
                    self.vpn.borrow_mut().disconnect(false);
                    *self.connected_since.borrow_mut() = None;
                    *self.tunnel_ip.borrow_mut() = None;
                }
                *self.active_missing_dep.borrow_mut() = kind;
                self.refresh_deps_banner();
                self.open_install_dependency_dialog(kind);
                return;
            }
            self.refresh_deps_banner();
        }

        if profile.requires_auth {
            // If a previous pkexec admin prompt failed before OpenVPN even ran,
            // reuse the just-entered RAM-only credentials without forcing re-typing!
            let retry = {
                let guard = self.session_retry_creds.borrow();
                guard.as_ref().and_then(|(pid, c, save)| {
                    if pid == &profile.id {
                        Some((c.clone(), *save))
                    } else {
                        None
                    }
                })
            };
            if let Some((retry_creds, wants_save)) = retry {
                self.start_vpn_connect(&profile, Some(retry_creds), wants_save);
                return;
            }

            if profile.has_saved_credentials {
                if let Some(saved) = self.cred_store.load(&profile.id) {
                    self.start_vpn_connect(&profile, Some(saved), false);
                    return;
                } else if profile.is_simulated {
                    let saved = SavedCredentials {
                        username: profile
                            .saved_username_hint
                            .clone()
                            .unwrap_or_else(|| "ali_dev".into()),
                        password: "demo-saved-password".into(),
                    };
                    self.start_vpn_connect(&profile, Some(saved), false);
                    return;
                }
            }
            if active_id.is_some() && !matches!(st, ConnectionState::Disconnected) {
                self.vpn.borrow_mut().disconnect(false);
                *self.connected_since.borrow_mut() = None;
                *self.tunnel_ip.borrow_mut() = None;
            }
            self.prompt_credentials_for(&profile, None);
        } else {
            self.start_vpn_connect(&profile, None, false);
        }
    }

    fn prompt_credentials_for(&self, profile: &VpnProfile, error_msg: Option<&str>) {
        let lang = self.app_state.borrow().lang;
        let default_save = self.app_state.borrow().save_credentials_default;
        let prefill = self
            .last_attempted_user
            .borrow()
            .clone()
            .or_else(|| profile.saved_username_hint.clone());

        let c_pref = self.clone();
        let c_sub = self.clone();
        let prof_clone = profile.clone();

        show_auth_dialog(
            &self.window,
            lang,
            &profile.name,
            &profile.server_host,
            prefill.as_deref(),
            default_save,
            error_msg,
            move |checked| {
                c_pref.app_state.borrow_mut().save_credentials_default = checked;
                c_pref.app_state.borrow().save();
            },
            move |sub| {
                c_sub.app_state.borrow_mut().save_credentials_default = sub.save_credentials;
                c_sub.app_state.borrow().save();
                *c_sub.last_attempted_user.borrow_mut() = Some(sub.creds.username.clone());
                c_sub.start_vpn_connect(&prof_clone, Some(sub.creds), sub.save_credentials);
            },
        );
    }

    fn start_vpn_connect(
        &self,
        profile: &VpnProfile,
        creds: Option<SavedCredentials>,
        wants_save_on_success: bool,
    ) {
        *self.startup_error_msg.borrow_mut() = None;
        if let Some(ref c) = creds {
            *self.session_retry_creds.borrow_mut() =
                Some((profile.id.clone(), c.clone(), wants_save_on_success));
        } else {
            *self.session_retry_creds.borrow_mut() = None;
        }
        if wants_save_on_success {
            if let Some(ref c) = creds {
                *self.pending_save_creds.borrow_mut() = Some((profile.id.clone(), c.clone()));
            }
        } else {
            *self.pending_save_creds.borrow_mut() = None;
        }

        let dns_guard = self.app_state.borrow().dns_guard;
        let kill_switch = self.app_state.borrow().kill_switch;
        let auto_reconnect = self.app_state.borrow().auto_reconnect;
        let bypass_apps = self.app_state.borrow().bypass_apps.clone();

        *self.active_profile_id.borrow_mut() = Some(profile.id.clone());
        *self.conn_state.borrow_mut() = ConnectionState::Connecting;
        *self.connected_since.borrow_mut() = None;
        *self.down_bps.borrow_mut() = 0;
        *self.up_bps.borrow_mut() = 0;
        *self.latency_ms.borrow_mut() = None;

        self.particles.set_mode(ParticleMode::Connecting);
        self.rebuild_sidebar();
        self.refresh_detail();

        self.vpn.borrow_mut().connect(
            profile,
            creds,
            dns_guard,
            kill_switch,
            auto_reconnect,
            bypass_apps,
        );
    }

    fn disconnect_current(&self) {
        *self.pending_save_creds.borrow_mut() = None;
        *self.session_retry_creds.borrow_mut() = None;
        *self.startup_error_msg.borrow_mut() = None;
        *self.connected_since.borrow_mut() = None;
        *self.down_bps.borrow_mut() = 0;
        *self.up_bps.borrow_mut() = 0;
        *self.latency_ms.borrow_mut() = None;
        *self.tunnel_ip.borrow_mut() = None;
        *self.conn_state.borrow_mut() = ConnectionState::Disconnected;
        *self.active_profile_id.borrow_mut() = None;

        self.particles
            .set_mode(ParticleMode::DisconnectScatter { remaining_s: 1.25 });

        self.vpn.borrow_mut().disconnect(false);
        self.rebuild_sidebar();
        self.refresh_detail();
    }

    fn handle_vpn_event(&self, ev: VpnEvent) {
        match ev {
            VpnEvent::StateChanged {
                profile_id,
                state,
                just_disconnected,
                ..
            } => {
                // Ignore late/stale events emitted by a previous session after the user clicked Disconnect
                if self.active_profile_id.borrow().as_deref() != Some(&profile_id) {
                    return;
                }
                *self.conn_state.borrow_mut() = state;
                if matches!(state, ConnectionState::Disconnected | ConnectionState::AuthFailed) {
                    *self.active_profile_id.borrow_mut() = None;
                    *self.connected_since.borrow_mut() = None;
                    *self.down_bps.borrow_mut() = 0;
                    *self.up_bps.borrow_mut() = 0;
                    *self.latency_ms.borrow_mut() = None;
                } else {
                    *self.active_profile_id.borrow_mut() = Some(profile_id.clone());
                }

                match state {
                    ConnectionState::Disconnected => {
                        if just_disconnected {
                            self.particles
                                .set_mode(ParticleMode::DisconnectScatter { remaining_s: 1.25 });
                        } else {
                            self.particles.set_mode(ParticleMode::Idle);
                        }
                    }
                    ConnectionState::Connecting => {
                        self.particles.set_mode(ParticleMode::Connecting);
                    }
                    ConnectionState::Connected => {
                        if self.connected_since.borrow().is_none() {
                            *self.connected_since.borrow_mut() = Some(Instant::now());
                        }
                        self.particles
                            .set_mode(ParticleMode::Connected { speed_factor: 0.72 });
                    }
                    ConnectionState::LowSpeed => {
                        self.particles.set_mode(ParticleMode::LowSpeed);
                    }
                    ConnectionState::Reconnecting => {
                        self.particles.set_mode(ParticleMode::StalledReconnecting);
                    }
                    ConnectionState::AuthFailed => {
                        self.particles
                            .set_mode(ParticleMode::DisconnectScatter { remaining_s: 0.9 });
                    }
                }

                self.rebuild_sidebar();
                self.refresh_detail();
            }
            VpnEvent::AuthSucceeded { profile_id } => {
                if self.active_profile_id.borrow().as_deref() != Some(&profile_id) {
                    return;
                }
                *self.session_retry_creds.borrow_mut() = None;
                *self.startup_error_msg.borrow_mut() = None;
                let pending = self.pending_save_creds.borrow_mut().take();
                if let Some((pid, creds)) = pending {
                    if pid == profile_id {
                        if self.cred_store.save(&pid, &creds).is_ok() {
                            let mut st = self.app_state.borrow_mut();
                            if let Some(p) = st.profiles.iter_mut().find(|p| p.id == pid) {
                                p.has_saved_credentials = true;
                                p.saved_username_hint = Some(creds.username.clone());
                            }
                            st.save();
                        }
                    }
                }
                self.rebuild_sidebar();
                self.refresh_detail();
            }
            VpnEvent::AuthFailed { profile_id, reason } => {
                if self.active_profile_id.borrow().as_deref() != Some(&profile_id) {
                    return;
                }
                self.append_log(LogLevel::Error, &format!("Auth failed ({reason}) — credentials not saved"));
                *self.pending_save_creds.borrow_mut() = None;
                *self.session_retry_creds.borrow_mut() = None;
                *self.startup_error_msg.borrow_mut() = None;
                *self.conn_state.borrow_mut() = ConnectionState::AuthFailed;
                *self.active_profile_id.borrow_mut() = None;
                *self.connected_since.borrow_mut() = None;

                {
                    let mut st = self.app_state.borrow_mut();
                    if let Some(p) = st.profiles.iter_mut().find(|p| p.id == profile_id) {
                        if p.has_saved_credentials {
                            p.has_saved_credentials = false;
                            self.cred_store.delete(&profile_id);
                        }
                    }
                    st.save();
                }

                self.particles
                    .set_mode(ParticleMode::DisconnectScatter { remaining_s: 0.85 });
                self.rebuild_sidebar();
                self.refresh_detail();

                let prof = self
                    .app_state
                    .borrow()
                    .profiles
                    .iter()
                    .find(|p| p.id == profile_id)
                    .cloned();
                if let Some(p) = prof {
                    let s = strings(self.app_state.borrow().lang);
                    self.prompt_credentials_for(&p, Some(s.auth_err_banner));
                }
            }
            VpnEvent::StartupError {
                profile_id,
                message,
                is_admin_auth_error,
            } => {
                if self.active_profile_id.borrow().as_deref() != Some(&profile_id) {
                    return;
                }
                *self.conn_state.borrow_mut() = ConnectionState::Disconnected;
                *self.active_profile_id.borrow_mut() = None;
                *self.connected_since.borrow_mut() = None;
                *self.down_bps.borrow_mut() = 0;
                *self.up_bps.borrow_mut() = 0;
                *self.latency_ms.borrow_mut() = None;
                if !is_admin_auth_error {
                    *self.session_retry_creds.borrow_mut() = None;
                }
                *self.startup_error_msg.borrow_mut() = Some((profile_id, message.clone()));
                self.append_log(LogLevel::Error, &message);
                self.particles.set_mode(ParticleMode::Idle);
                self.show_toast(&message);
                self.rebuild_sidebar();
                self.refresh_detail();
            }
            VpnEvent::Telemetry {
                profile_id,
                down_bps,
                up_bps,
                tunnel_ip,
                latency_ms,
                speed_factor,
            } => {
                if self.active_profile_id.borrow().as_deref() == Some(&profile_id) {
                    *self.down_bps.borrow_mut() = down_bps;
                    *self.up_bps.borrow_mut() = up_bps;
                    if tunnel_ip.is_some() {
                        *self.tunnel_ip.borrow_mut() = tunnel_ip;
                    }
                    *self.latency_ms.borrow_mut() = latency_ms;
                    self.particles.set_speed_factor(speed_factor);
                    self.refresh_telemetry_labels();
                }
            }
            VpnEvent::Log { level, message } => {
                self.append_log(level, &message);
            }
        }
    }

    fn append_log(&self, level: LogLevel, msg: &str) {
        let tag = match level {
            LogLevel::Info => "INFO ",
            LogLevel::Tls => "TLS  ",
            LogLevel::Auth => "AUTH ",
            LogLevel::Route => "ROUTE",
            LogLevel::Warn => "WARN ",
            LogLevel::Error => "ERR  ",
        };
        let line = format!("[{tag}] {msg}");
        let count = {
            let mut logs = self.log_entries.borrow_mut();
            logs.push(line);
            if logs.len() > 80 {
                logs.remove(0);
            }
            let text = logs.join("\n");
            self.log_buffer.set_text(&text);
            logs.len()
        };

        // Keep newest log visible when expanded + show live latest event in collapsed subtitle
        let mut end_iter = self.log_buffer.end_iter();
        self.log_view
            .scroll_to_iter(&mut end_iter, 0.0, false, 0.0, 1.0);
        let preview = if msg.chars().count() > 54 {
            format!("{}…", msg.chars().take(54).collect::<String>())
        } else {
            msg.to_string()
        };
        self.row_logs_expander
            .set_subtitle(&pango_escape(&format!("{count} events · {preview}")));
    }

    fn forget_selected_credentials(&self) {
        let Some(p) = self.selected_profile() else {
            return;
        };
        self.cred_store.delete(&p.id);
        {
            let mut st = self.app_state.borrow_mut();
            if let Some(prof) = st.profiles.iter_mut().find(|x| x.id == p.id) {
                prof.has_saved_credentials = false;
                prof.saved_username_hint = None;
            }
            st.save();
        }
        let s = strings(self.app_state.borrow().lang);
        self.show_toast(s.toast_creds_cleared);
        self.rebuild_sidebar();
        self.refresh_detail();
    }

    fn confirm_delete_selected_profile(&self) {
        let Some(p) = self.selected_profile() else {
            return;
        };
        let lang = self.app_state.borrow().lang;
        let (heading, body, cancel_lbl, del_lbl) = match lang {
            Lang::En => (
                format!("Remove \"{}\"?", p.name),
                "This deletes the imported profile and any saved credentials for it.".to_string(),
                "Cancel",
                "Remove",
            ),
            Lang::Fa => (
                format!("حذف کانفیگ «{}»؟", p.name),
                "این پروفایل و رمز ذخیره‌شده آن حذف خواهد شد.".to_string(),
                "لغو",
                "حذف کن",
            ),
        };
        let alert = adw::AlertDialog::builder()
            .heading(&heading)
            .body(&body)
            .build();
        alert.add_response("cancel", cancel_lbl);
        alert.add_response("delete", del_lbl);
        alert.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
        alert.set_default_response(Some("cancel"));
        alert.set_close_response("cancel");

        let c = self.clone();
        alert.connect_response(None, move |_, resp| {
            if resp == "delete" {
                c.delete_selected_profile();
            }
        });
        alert.present(Some(&self.window));
    }

    fn delete_selected_profile(&self) {
        let Some(p) = self.selected_profile() else {
            return;
        };
        if self.active_profile_id.borrow().as_deref() == Some(&p.id) {
            self.disconnect_current();
        }
        self.cred_store.delete(&p.id);
        if !p.is_simulated {
            if let Some(parent) = p.config_path.parent() {
                let _ = std::fs::remove_dir_all(parent);
            }
        }
        {
            let mut st = self.app_state.borrow_mut();
            st.profiles.retain(|x| x.id != p.id);
            st.reconcile_selection();
            st.save();
        }
        let s = strings(self.app_state.borrow().lang);
        self.show_toast(s.toast_profile_deleted);
        self.rebuild_sidebar();
        self.refresh_detail();
    }

    fn open_file_chooser(&self) {
        let filter = gtk4::FileFilter::new();
        filter.set_name(Some("VPN Config (*.ovpn, *.conf)"));
        filter.add_pattern("*.ovpn");
        filter.add_pattern("*.OVPN");
        filter.add_pattern("*.conf");
        filter.add_pattern("*.CONF");
        filter.add_pattern("*.wg");

        let filters = gio::ListStore::new::<gtk4::FileFilter>();
        filters.append(&filter);

        let s = strings(self.app_state.borrow().lang);
        let chooser = gtk4::FileDialog::builder()
            .title(s.import_ovpn)
            .filters(&filters)
            .build();

        let c = self.clone();
        chooser.open(Some(&self.window), gio::Cancellable::NONE, move |res| {
            if let Ok(file) = res {
                if let Some(path) = file.path() {
                    c.handle_ovpn_path(path);
                }
            }
        });
    }

    fn refresh_bypass_row(&self) {
        let s = strings(self.app_state.borrow().lang);
        let n = self.app_state.borrow().bypass_apps.len();
        let sub = if n == 0 {
            s.row_bypass_apps_sub_off.to_string()
        } else {
            s.row_bypass_apps_sub_count.replace("{}", &n.to_string())
        };
        self.row_bypass_apps
            .set_title(&pango_escape(s.row_bypass_apps));
        self.row_bypass_apps.set_subtitle(&pango_escape(&sub));
        self.bypass_apps_btn.set_label(s.bypass_configure_btn);
    }

    fn handle_text_or_uri_payload(&self, raw: &str) -> bool {
        let paths = parse_uri_or_path_lines(raw);
        if let Some(first_path) = paths.into_iter().next() {
            self.handle_ovpn_path(first_path);
            return true;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        let fname = if crate::vpn::config::is_wireguard_text(trimmed) {
            "wireguard-pasted.conf"
        } else {
            "openvpn-pasted.ovpn"
        };
        if let Ok(parsed) = parse_config_str(fname, trimmed, None) {
            self.present_parsed_import(parsed);
            return true;
        }
        false
    }

    fn import_from_clipboard(&self) {
        let Some(display) = gdk::Display::default() else {
            self.import_from_system_clipboard_or_dialog();
            return;
        };
        let clipboard = display.clipboard();

        // 1. Try reading copied files (Ctrl+C on a .ovpn / .conf file in Nautilus/Dolphin/Thunar)
        let c1 = self.clone();
        let clip_text_fallback = clipboard.clone();
        clipboard.read_value_async(
            gdk::FileList::static_type(),
            glib::Priority::DEFAULT,
            gio::Cancellable::NONE,
            move |res| {
                if let Ok(val) = res {
                    if let Ok(list) = val.get::<gdk::FileList>() {
                        for file in list.files() {
                            if let Some(path) = file.path() {
                                if path.exists() {
                                    c1.handle_ovpn_path(path);
                                    return;
                                }
                            }
                        }
                    }
                }
                // 2. Try GTK4 plain-text clipboard read
                let c2 = c1.clone();
                clip_text_fallback.read_text_async(gio::Cancellable::NONE, move |text_res| {
                    if let Ok(Some(text)) = text_res {
                        if c2.handle_text_or_uri_payload(&text) {
                            return;
                        }
                    }
                    // 3. Fallback to wl-paste / xclip / xsel (Wayland/Hyprland/Qt/cliphist safe!)
                    c2.import_from_system_clipboard_or_dialog();
                });
            },
        );
    }

    fn import_from_system_clipboard_or_dialog(&self) {
        let (tx, rx) = mpsc::channel::<Option<String>>();
        thread::spawn(move || {
            let _ = tx.send(read_system_clipboard_fallback());
        });

        let c = self.clone();
        glib::timeout_add_local(Duration::from_millis(60), move || match rx.try_recv() {
            Ok(Some(raw)) => {
                if !c.handle_text_or_uri_payload(&raw) {
                    c.open_manual_paste_dialog(Some(&raw));
                }
                glib::ControlFlow::Break
            }
            Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                c.open_manual_paste_dialog(None);
                glib::ControlFlow::Break
            }
            Err(mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
        });
    }

    fn open_manual_paste_dialog(&self, prefill: Option<&str>) {
        let s = strings(self.app_state.borrow().lang);
        let dialog = adw::Dialog::builder()
            .title(s.paste_dialog_title)
            .content_width(500)
            .content_height(380)
            .build();

        let toolbar = adw::ToolbarView::new();
        toolbar.add_top_bar(&adw::HeaderBar::new());

        let body = GtkBox::new(Orientation::Vertical, 12);
        body.set_margin_top(14);
        body.set_margin_bottom(20);
        body.set_margin_start(20);
        body.set_margin_end(20);

        let desc = Label::new(Some(s.paste_dialog_subtitle));
        desc.set_halign(Align::Start);
        desc.set_xalign(0.0);
        desc.set_wrap(true);
        desc.add_css_class("velox-muted");
        body.append(&desc);

        let buf = TextBuffer::new(None);
        if let Some(txt) = prefill {
            buf.set_text(txt);
        }
        let view = TextView::with_buffer(&buf);
        view.set_wrap_mode(WrapMode::WordChar);
        view.add_css_class("velox-log-view");
        view.set_left_margin(10);
        view.set_right_margin(10);
        view.set_top_margin(8);
        view.set_bottom_margin(8);

        let scroll = ScrolledWindow::builder()
            .vexpand(true)
            .min_content_height(180)
            .child(&view)
            .build();
        body.append(&scroll);

        let err_lbl = Label::new(None);
        err_lbl.set_halign(Align::Start);
        err_lbl.set_xalign(0.0);
        err_lbl.set_wrap(true);
        err_lbl.add_css_class("velox-banner-error");
        err_lbl.set_visible(false);
        body.append(&err_lbl);

        let actions = GtkBox::new(Orientation::Horizontal, 10);
        actions.set_halign(Align::End);
        let cancel_btn = Button::with_label(s.cancel);
        cancel_btn.add_css_class("pill");
        let import_btn = Button::with_label(s.paste_dialog_import_btn);
        import_btn.add_css_class("suggested-action");
        import_btn.add_css_class("pill");
        actions.append(&cancel_btn);
        actions.append(&import_btn);
        body.append(&actions);

        toolbar.set_content(Some(&body));
        dialog.set_child(Some(&toolbar));

        {
            let dlg = dialog.clone();
            cancel_btn.connect_clicked(move |_| {
                dlg.close();
            });
        }
        {
            let c = self.clone();
            let dlg = dialog.clone();
            let buf_r = buf.clone();
            let err_r = err_lbl.clone();
            let empty_msg = s.paste_empty_toast;
            import_btn.connect_clicked(move |_| {
                let start = buf_r.start_iter();
                let end = buf_r.end_iter();
                let text = buf_r.text(&start, &end, false).to_string();
                if c.handle_text_or_uri_payload(&text) {
                    dlg.close();
                } else {
                    err_r.set_text(empty_msg);
                    err_r.set_visible(true);
                }
            });
        }

        dialog.present(Some(&self.window));
        view.grab_focus();
    }

    fn handle_ovpn_path(&self, path: PathBuf) {
        match parse_config_file(&path) {
            Ok(parsed) => self.present_parsed_import(parsed),
            Err(e) => self.show_toast(&e),
        }
    }

    fn present_parsed_import(&self, parsed: ParsedConfig) {
        let c = self.clone();
        let lang = self.app_state.borrow().lang;
        show_import_dialog(&self.window, lang, parsed, move |parsed_cfg, name, connect_now| {
            match import_parsed_profile(&parsed_cfg, Some(name)) {
                Ok(mut new_prof) => {
                    new_prof.source = ProfileSource::Default;
                    let new_id = new_prof.id.clone();
                    {
                        let mut st = c.app_state.borrow_mut();
                        st.switch_workspace(ProfileSource::Default);
                        // Insert right after pinned Default items (so pins remain locked at top!)
                        let insert_pos = st
                            .profiles
                            .iter()
                            .take_while(|p| p.source == ProfileSource::Default && p.pinned)
                            .count();
                        st.profiles.insert(insert_pos, new_prof);
                        st.normalize_workspace_order();
                        st.set_selected_profile(Some(new_id));
                        st.save();
                    }
                    let s = strings(c.app_state.borrow().lang);
                    c.show_toast(s.toast_imported);
                    c.refresh_workspace_chrome();
                    c.rebuild_sidebar();
                    c.refresh_detail();
                    if connect_now {
                        c.on_connect_button_clicked();
                    }
                }
                Err(e) => c.show_toast(&e),
            }
        });
    }

    fn present_available_update(&self, info: ReleaseInfo, open_dialog_now: bool) {
        let s = strings(self.app_state.borrow().lang);
        self.update_banner.set_title(&format!(
            "{} \u{2066}v{}\u{2069}",
            s.update_banner_prefix, info.version
        ));
        self.update_banner.set_button_label(Some(s.update_banner_btn));
        self.update_banner.set_revealed(true);
        *self.available_update.borrow_mut() = Some(info);
        if open_dialog_now {
            self.open_update_dialog();
        }
    }

    fn trigger_update_check(&self, interactive: bool) {
        let s = strings(self.app_state.borrow().lang);
        if interactive {
            self.show_toast(s.update_checking_toast);
            self.check_updates_btn.set_sensitive(false);
        }
        let (tx, rx) = mpsc::channel::<UpdateCheckResult>();
        updater::check_for_update_async(tx);

        let c = self.clone();
        glib::timeout_add_local(Duration::from_millis(120), move || {
            match rx.try_recv() {
                Ok(UpdateCheckResult::Available(info)) => {
                    c.check_updates_btn.set_sensitive(true);
                    c.present_available_update(info, interactive);
                    glib::ControlFlow::Break
                }
                Ok(UpdateCheckResult::UpToDate(ver)) => {
                    c.check_updates_btn.set_sensitive(true);
                    if interactive {
                        let s = strings(c.app_state.borrow().lang);
                        c.show_toast(&format!("{} (v{ver})", s.update_uptodate_toast));
                    }
                    glib::ControlFlow::Break
                }
                Ok(UpdateCheckResult::Error(err)) => {
                    c.check_updates_btn.set_sensitive(true);
                    if interactive {
                        let s = strings(c.app_state.borrow().lang);
                        c.show_toast(&format!("{}: {err}", s.update_err_toast));
                    }
                    glib::ControlFlow::Break
                }
                Err(mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    c.check_updates_btn.set_sensitive(true);
                    glib::ControlFlow::Break
                }
            }
        });
    }

    fn open_update_dialog(&self) {
        let Some(info) = self.available_update.borrow().clone() else {
            return;
        };
        let lang = self.app_state.borrow().lang;
        let c_toast = self.clone();
        let c_quit = self.clone();
        show_update_dialog(
            &self.window,
            lang,
            info,
            move |msg| c_toast.show_toast(msg),
            move || c_quit.quit_cleanly(),
        );
    }

    fn open_sample_import_preview(&self) {
        let sample_wg = "\
[Interface]\n\
PrivateKey = YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=\n\
Address = 10.2.0.2/32\n\
DNS = 10.2.0.1, 1.1.1.1\n\
\n\
[Peer]\n\
PublicKey = YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=\n\
PresharedKey = Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=\n\
AllowedIPs = 0.0.0.0/0, ::/0\n\
Endpoint = jp-tyo02.velox-wg.net:51820\n";
        if let Ok(parsed) = parse_config_str("jp-tokyo-wireguard.conf", sample_wg, None) {
            let c = self.clone();
            let lang = self.app_state.borrow().lang;
            show_import_dialog(&self.window, lang, parsed, move |parsed_cfg, name, connect_now| {
                let mut new_prof = match import_parsed_profile(&parsed_cfg, Some(name)) {
                    Ok(p) => p,
                    Err(e) => {
                        c.show_toast(&e);
                        return;
                    }
                };
                new_prof.is_simulated = true;
                new_prof.source = ProfileSource::Default;
                let new_id = new_prof.id.clone();
                {
                    let mut st = c.app_state.borrow_mut();
                    st.switch_workspace(ProfileSource::Default);
                    st.profiles.insert(0, new_prof);
                    st.normalize_workspace_order();
                    st.set_selected_profile(Some(new_id));
                    st.save();
                }
                let s = strings(c.app_state.borrow().lang);
                c.show_toast(s.toast_imported);
                c.refresh_workspace_chrome();
                c.rebuild_sidebar();
                c.refresh_detail();
                if connect_now {
                    c.on_connect_button_clicked();
                }
            });
        }
    }
}

fn format_duration(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

fn format_rate(bps: u64) -> String {
    if bps >= 1_000_000 {
        format!("{:.1} MB/s", bps as f64 / 1_000_000.0)
    } else if bps >= 1_000 {
        format!("{:.0} KB/s", bps as f64 / 1_000.0)
    } else {
        format!("{bps} B/s")
    }
}

/// Reads system clipboard using native Wayland (`wl-paste`) or X11 (`xclip` / `xsel`) tools
/// when GTK4's async clipboard read returns empty or unsupported MIME types.
fn read_system_clipboard_fallback() -> Option<String> {
    let candidates: &[(&str, &[&str])] = &[
        ("wl-paste", &["--no-newline", "--type", "text/uri-list"]),
        ("wl-paste", &["--no-newline", "--type", "x-special/gnome-copied-files"]),
        ("wl-paste", &["--no-newline"]),
        ("xclip", &["-o", "-selection", "clipboard", "-t", "text/uri-list"]),
        ("xclip", &["-o", "-selection", "clipboard"]),
        ("xsel", &["-ob"]),
    ];

    for (bin, args) in candidates {
        if let Ok(out) = Command::new(bin).args(*args).output() {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).into_owned();
                if !s.trim().is_empty() {
                    return Some(s);
                }
            }
        }
    }
    None
}

/// Parses `text/uri-list`, `x-special/gnome-copied-files` (`copy\nfile:///...`), or raw
/// local file paths into existing `PathBuf`s.
pub fn parse_uri_or_path_lines(raw: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for raw_line in raw.lines() {
        let line = raw_line.trim().trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Header line used by x-special/gnome-copied-files
        if line.eq_ignore_ascii_case("copy") || line.eq_ignore_ascii_case("cut") {
            continue;
        }
        let candidate = if let Some(rest) = line.strip_prefix("file://") {
            let path_part = rest.strip_prefix("localhost").unwrap_or(rest);
            PathBuf::from(percent_decode(path_part))
        } else {
            let unquoted = line.trim_matches('"').trim_matches('\'');
            if !unquoted.starts_with('/') {
                continue;
            }
            PathBuf::from(unquoted)
        };
        if candidate.exists() && candidate.is_file() {
            out.push(candidate);
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = &input[i + 1..i + 3];
            if let Ok(b) = u8::from_str_radix(hex, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_file_uris_gnome_copied_files_and_percent_encoding() {
        let tmp_dir = std::env::temp_dir().join(format!("velox_dnd_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let spaced_file = tmp_dir.join("my server.ovpn");
        std::fs::write(&spaced_file, "client\nremote example.com 1194\n").unwrap();

        let encoded = spaced_file.to_string_lossy().replace(' ', "%20");
        let payload = format!("copy\nfile://{encoded}\r\n");
        let parsed = parse_uri_or_path_lines(&payload);
        assert_eq!(parsed, vec![spaced_file.clone()]);

        let raw_path_payload = format!("\"{}\"\n", spaced_file.display());
        assert_eq!(parse_uri_or_path_lines(&raw_path_payload), vec![spaced_file]);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
