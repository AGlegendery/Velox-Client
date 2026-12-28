use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;
use gtk4::{
    Align, Box as GtkBox, Button, Image, Label, Orientation, ScrolledWindow, Spinner, TextBuffer,
    TextView, WrapMode,
};
use libadwaita as adw;
use libadwaita::prelude::*;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

use crate::i18n::{pango_escape, strings, Lang};
use crate::system::deps::{
    detect_install_plan_for, spawn_auto_install, DependencyKind, InstallProgress,
};

/// Opens a clean Libadwaita dialog when `openvpn` or `wireguard-tools` is missing:
/// - Explains why the engine is required and shows the detected Linux distro & package manager.
/// - Displays the exact manual terminal command with a 1-click Copy button.
/// - Offers a 1-click **Install Automatically** button running the distro's package manager
///   via `pkexec` with live streaming installer output!
pub fn show_install_dependency_dialog<FInstalled, FToast>(
    parent: &impl IsA<gtk4::Widget>,
    lang: Lang,
    kind: DependencyKind,
    on_toast: FToast,
    on_installed: FInstalled,
) where
    FToast: Fn(&str) + 'static,
    FInstalled: Fn() + 'static,
{
    let s = strings(lang);
    let plan = detect_install_plan_for(kind);

    let (dialog_title, missing_heading, missing_body, installing_msg, success_msg) = match kind {
        DependencyKind::OpenVpn => (
            s.deps_dialog_title,
            s.deps_missing_heading,
            s.deps_missing_body,
            s.deps_installing,
            s.deps_installed_toast,
        ),
        DependencyKind::WireGuard => (
            s.wg_deps_dialog_title,
            s.wg_deps_missing_heading,
            s.wg_deps_missing_body,
            s.wg_deps_installing,
            s.wg_deps_installed_toast,
        ),
    };

    let dialog = adw::Dialog::builder()
        .title(dialog_title)
        .content_width(500)
        .build();

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());

    let body = GtkBox::new(Orientation::Vertical, 15);
    body.set_margin_top(14);
    body.set_margin_bottom(22);
    body.set_margin_start(22);
    body.set_margin_end(22);

    // Header icon + explanation
    let top_row = GtkBox::new(Orientation::Horizontal, 14);
    top_row.set_valign(Align::Start);
    let warn_icon = Image::from_icon_name("dialog-warning-symbolic");
    warn_icon.set_pixel_size(32);
    top_row.append(&warn_icon);

    let text_col = GtkBox::new(Orientation::Vertical, 4);
    let title_lbl = Label::new(Some(missing_heading));
    title_lbl.set_halign(Align::Start);
    title_lbl.set_xalign(0.0);
    title_lbl.set_wrap(true);
    title_lbl.add_css_class("title-3");

    let desc_lbl = Label::new(Some(missing_body));
    desc_lbl.set_halign(Align::Start);
    desc_lbl.set_xalign(0.0);
    desc_lbl.set_wrap(true);
    desc_lbl.add_css_class("velox-muted");

    text_col.append(&title_lbl);
    text_col.append(&desc_lbl);
    top_row.append(&text_col);
    body.append(&top_row);

    // Detected System & Manual Command card
    let info_list = gtk4::ListBox::new();
    info_list.add_css_class("boxed-list");
    info_list.set_selection_mode(gtk4::SelectionMode::None);

    let distro_row = adw::ActionRow::builder()
        .title(&pango_escape(s.deps_detected_distro))
        .subtitle(&pango_escape(&format!(
            "{} · {}",
            plan.distro_name, plan.pkg_manager
        )))
        .build();
    distro_row.add_prefix(&Image::from_icon_name("computer-symbolic"));
    info_list.append(&distro_row);

    let cmd_row = adw::ActionRow::builder()
        .title(&pango_escape(s.deps_manual_cmd))
        .subtitle(&pango_escape(&format!(
            "\u{2066}{}\u{2069}",
            plan.manual_command
        )))
        .build();
    cmd_row.add_prefix(&Image::from_icon_name("utilities-terminal-symbolic"));

    let copy_btn = Button::with_label(s.deps_copy_btn);
    copy_btn.add_css_class("pill");
    copy_btn.set_valign(Align::Center);
    cmd_row.add_suffix(&copy_btn);
    info_list.append(&cmd_row);

    body.append(&info_list);

    // Inline error / status box (hidden until install starts or fails)
    let status_box = GtkBox::new(Orientation::Horizontal, 8);
    status_box.set_visible(false);
    let spinner = Spinner::new();
    let status_lbl = Label::new(None);
    status_lbl.set_halign(Align::Start);
    status_lbl.set_xalign(0.0);
    status_lbl.set_wrap(true);
    status_lbl.set_hexpand(true);
    status_box.append(&spinner);
    status_box.append(&status_lbl);
    body.append(&status_box);

    // Live installer output log (shown once auto-install starts)
    let log_buffer = TextBuffer::new(None);
    let log_view = TextView::with_buffer(&log_buffer);
    log_view.set_editable(false);
    log_view.set_cursor_visible(false);
    log_view.set_wrap_mode(WrapMode::WordChar);
    log_view.add_css_class("velox-log-view");

    let log_scroll = ScrolledWindow::builder()
        .min_content_height(110)
        .max_content_height(170)
        .child(&log_view)
        .visible(false)
        .build();
    body.append(&log_scroll);

    // Action Buttons
    let actions = GtkBox::new(Orientation::Horizontal, 10);
    actions.set_halign(Align::End);
    actions.set_margin_top(4);

    let close_btn = Button::with_label(s.cancel);
    close_btn.add_css_class("pill");
    actions.append(&close_btn);

    let has_auto = plan.auto_install_argv.is_some();
    let install_btn = Button::with_label(s.deps_install_now);
    install_btn.add_css_class("suggested-action");
    install_btn.add_css_class("pill");
    install_btn.set_sensitive(has_auto);
    actions.append(&install_btn);

    body.append(&actions);

    toolbar.set_content(Some(&body));
    dialog.set_child(Some(&toolbar));

    let on_toast = Rc::new(on_toast);
    let on_installed = Rc::new(on_installed);

    // Copy Command button (updates button label inline + fires toast)
    {
        let cmd_text = plan.manual_command.clone();
        let toast_cb = on_toast.clone();
        let copied_msg = s.deps_copied_toast;
        let copy_label = s.deps_copy_btn;
        let copied_label = s.deps_copied_btn;
        let btn_ref = copy_btn.clone();
        copy_btn.connect_clicked(move |_| {
            if let Some(display) = gdk::Display::default() {
                display.clipboard().set_text(&cmd_text);
                toast_cb(copied_msg);
                btn_ref.set_label(copied_label);
                btn_ref.add_css_class("suggested-action");
                let b = btn_ref.clone();
                glib::timeout_add_local_once(Duration::from_millis(1800), move || {
                    b.set_label(copy_label);
                    b.remove_css_class("suggested-action");
                });
            }
        });
    }

    // Close button
    {
        let dlg = dialog.clone();
        close_btn.connect_clicked(move |_| {
            dlg.close();
        });
    }

    // 1-Click Auto-Install button
    {
        let plan_clone = plan.clone();
        let btn_ref = install_btn.clone();
        let close_ref = close_btn.clone();
        let st_box = status_box.clone();
        let st_lbl = status_lbl.clone();
        let spin = spinner.clone();
        let l_scroll = log_scroll.clone();
        let l_buf = log_buffer.clone();
        let l_view = log_view.clone();
        let dlg = dialog.clone();
        let toast_cb = on_toast.clone();
        let done_cb = on_installed.clone();

        install_btn.connect_clicked(move |_| {
            btn_ref.set_sensitive(false);
            close_ref.set_sensitive(false);
            st_box.remove_css_class("velox-banner-error");
            st_box.add_css_class("velox-banner-warn");
            st_box.set_visible(true);
            spin.set_visible(true);
            spin.start();
            st_lbl.set_text(installing_msg);
            l_scroll.set_visible(true);
            l_buf.set_text("");

            let (tx, rx) = mpsc::channel::<InstallProgress>();
            spawn_auto_install(kind, plan_clone.clone(), tx);

            let btn_p = btn_ref.clone();
            let close_p = close_ref.clone();
            let st_box_p = st_box.clone();
            let st_lbl_p = st_lbl.clone();
            let spin_p = spin.clone();
            let l_buf_p = l_buf.clone();
            let l_view_p = l_view.clone();
            let dlg_p = dlg.clone();
            let toast_p = toast_cb.clone();
            let done_p = done_cb.clone();

            glib::timeout_add_local(Duration::from_millis(80), move || {
                while let Ok(ev) = rx.try_recv() {
                    match ev {
                        InstallProgress::Log(line) => {
                            let mut end = l_buf_p.end_iter();
                            l_buf_p.insert(&mut end, &format!("{line}\n"));
                            let mut end2 = l_buf_p.end_iter();
                            l_view_p.scroll_to_iter(&mut end2, 0.0, false, 0.0, 1.0);
                        }
                        InstallProgress::Finished { ok, message } => {
                            spin_p.stop();
                            spin_p.set_visible(false);
                            close_p.set_sensitive(true);
                            if ok {
                                toast_p(success_msg);
                                done_p();
                                dlg_p.close();
                            } else {
                                btn_p.set_sensitive(true);
                                st_box_p.remove_css_class("velox-banner-warn");
                                st_box_p.add_css_class("velox-banner-error");
                                st_lbl_p.set_text(&message);
                            }
                            return glib::ControlFlow::Break;
                        }
                    }
                }
                glib::ControlFlow::Continue
            });
        });
    }

    dialog.present(Some(parent));
}
