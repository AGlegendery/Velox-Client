use gtk4::glib;
use gtk4::prelude::*;
use gtk4::{
    Align, Box as GtkBox, Button, Image, Label, Orientation, ProgressBar, ScrolledWindow,
    TextBuffer, TextView, WrapMode,
};
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

use crate::i18n::{pango_escape, strings, Lang};
use crate::system::updater::{
    relaunch_app, spawn_update_install, ReleaseInfo, UpdateProgress, CURRENT_VERSION,
};

/// Native Libadwaita Software Update dialog:
/// - Displays current -> latest version, detected install method, and release notes.
/// - Downloads the matching asset from GitHub Releases, verifies SHA-256 against `SHA256SUMS.txt`,
///   and atomically upgrades VeloxVPN with live progress and a 1-click Restart button!
pub fn show_update_dialog<FToast, FQuit>(
    parent: &impl IsA<gtk4::Widget>,
    lang: Lang,
    release: ReleaseInfo,
    on_toast: FToast,
    on_restart_quit: FQuit,
) where
    FToast: Fn(&str) + 'static,
    FQuit: Fn() + 'static,
{
    let s = strings(lang);

    let dialog = adw::Dialog::builder()
        .title(s.update_dialog_title)
        .content_width(520)
        .build();

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());

    let body = GtkBox::new(Orientation::Vertical, 14);
    body.set_margin_top(14);
    body.set_margin_bottom(22);
    body.set_margin_start(22);
    body.set_margin_end(22);

    // Header icon + heading + explanation
    let top_row = GtkBox::new(Orientation::Horizontal, 14);
    top_row.set_valign(Align::Start);
    let icon = Image::from_icon_name("software-update-available-symbolic");
    icon.set_pixel_size(32);
    top_row.append(&icon);

    let text_col = GtkBox::new(Orientation::Vertical, 4);
    let heading_lbl = Label::new(Some(&format!(
        "{} \u{2066}v{}\u{2069}",
        s.update_heading_prefix, release.version
    )));
    heading_lbl.set_halign(Align::Start);
    heading_lbl.set_xalign(0.0);
    heading_lbl.set_wrap(true);
    heading_lbl.add_css_class("title-3");

    let desc_lbl = Label::new(Some(s.update_body));
    desc_lbl.set_halign(Align::Start);
    desc_lbl.set_xalign(0.0);
    desc_lbl.set_wrap(true);
    desc_lbl.add_css_class("velox-muted");

    text_col.append(&heading_lbl);
    text_col.append(&desc_lbl);
    top_row.append(&text_col);
    body.append(&top_row);

    // Version & Install Strategy card
    let info_list = gtk4::ListBox::new();
    info_list.add_css_class("boxed-list");
    info_list.set_selection_mode(gtk4::SelectionMode::None);

    let ver_row = adw::ActionRow::builder()
        .title(&pango_escape(s.update_version_row))
        .subtitle(&pango_escape(&format!(
            "\u{2066}v{CURRENT_VERSION}  →  v{}\u{2069}",
            release.version
        )))
        .build();
    ver_row.add_prefix(&Image::from_icon_name("emblem-system-symbolic"));
    info_list.append(&ver_row);

    let method_sub = match lang {
        Lang::En => release.strategy.label_en(),
        Lang::Fa => release.strategy.label_fa(),
    };
    let method_row = adw::ActionRow::builder()
        .title(&pango_escape(s.update_method_row))
        .subtitle(&pango_escape(&method_sub))
        .build();
    method_row.add_prefix(&Image::from_icon_name("system-software-install-symbolic"));
    info_list.append(&method_row);

    body.append(&info_list);

    // Release notes box
    let notes_heading = Label::new(Some(s.update_notes_label));
    notes_heading.set_halign(Align::Start);
    notes_heading.set_xalign(0.0);
    notes_heading.add_css_class("caption-heading");
    notes_heading.add_css_class("velox-muted");
    body.append(&notes_heading);

    let notes_buf = TextBuffer::new(None);
    let clean_notes = if release.notes.trim().is_empty() {
        release.title.clone()
    } else {
        release.notes.trim().to_string()
    };
    notes_buf.set_text(&clean_notes);

    let notes_view = TextView::with_buffer(&notes_buf);
    notes_view.set_editable(false);
    notes_view.set_cursor_visible(false);
    notes_view.set_wrap_mode(WrapMode::WordChar);
    notes_view.add_css_class("velox-log-view");

    let notes_scroll = ScrolledWindow::builder()
        .min_content_height(96)
        .max_content_height(150)
        .child(&notes_view)
        .build();
    body.append(&notes_scroll);

    // Progress bar + live status label (hidden until update begins)
    let progress_bar = ProgressBar::new();
    progress_bar.set_show_text(true);
    progress_bar.set_visible(false);
    body.append(&progress_bar);

    let status_lbl = Label::new(None);
    status_lbl.set_halign(Align::Start);
    status_lbl.set_xalign(0.0);
    status_lbl.set_wrap(true);
    status_lbl.set_visible(false);
    body.append(&status_lbl);

    // Action buttons
    let actions = GtkBox::new(Orientation::Horizontal, 10);
    actions.set_halign(Align::End);
    actions.set_margin_top(4);

    let later_btn = Button::with_label(s.update_later_btn);
    later_btn.add_css_class("pill");
    actions.append(&later_btn);

    let install_btn = Button::with_label(s.update_install_btn);
    install_btn.add_css_class("suggested-action");
    install_btn.add_css_class("pill");
    install_btn.set_sensitive(release.strategy.can_auto_install());
    actions.append(&install_btn);

    let restart_btn = Button::with_label(s.update_restart_btn);
    restart_btn.add_css_class("suggested-action");
    restart_btn.add_css_class("pill");
    restart_btn.set_visible(false);
    actions.append(&restart_btn);

    body.append(&actions);

    toolbar.set_content(Some(&body));
    dialog.set_child(Some(&toolbar));

    let on_toast = Rc::new(on_toast);
    let on_restart_quit = Rc::new(on_restart_quit);
    let restart_target: Rc<RefCell<Option<PathBuf>>> = Rc::new(RefCell::new(None));

    // Later / Close button
    {
        let dlg = dialog.clone();
        later_btn.connect_clicked(move |_| {
            dlg.close();
        });
    }

    // Restart VeloxVPN button (shown after successful install)
    {
        let rt_ref = restart_target.clone();
        let toast_cb = on_toast.clone();
        let quit_cb = on_restart_quit.clone();
        let dlg = dialog.clone();
        restart_btn.connect_clicked(move |_| {
            if let Some(ref exe) = *rt_ref.borrow() {
                match relaunch_app(exe) {
                    Ok(()) => {
                        dlg.close();
                        quit_cb();
                    }
                    Err(e) => toast_cb(&e),
                }
            }
        });
    }

    // Download & Install Update button
    {
        let rel_clone = release.clone();
        let btn_inst = install_btn.clone();
        let btn_later = later_btn.clone();
        let btn_rest = restart_btn.clone();
        let pbar = progress_bar.clone();
        let st_lbl = status_lbl.clone();
        let n_buf = notes_buf.clone();
        let n_view = notes_view.clone();
        let rt_ref = restart_target.clone();
        let toast_cb = on_toast.clone();
        let starting_msg = s.update_downloading;
        let done_toast = s.update_done_toast;

        install_btn.connect_clicked(move |_| {
            btn_inst.set_sensitive(false);
            btn_later.set_sensitive(false);
            pbar.set_visible(true);
            pbar.set_fraction(0.08);
            pbar.set_text(Some(starting_msg));
            st_lbl.set_visible(true);
            st_lbl.remove_css_class("velox-banner-error");
            st_lbl.set_text(starting_msg);
            n_buf.set_text("");

            let (tx, rx) = mpsc::channel::<UpdateProgress>();
            spawn_update_install(rel_clone.clone(), tx);

            let btn_inst_p = btn_inst.clone();
            let btn_later_p = btn_later.clone();
            let btn_rest_p = btn_rest.clone();
            let pbar_p = pbar.clone();
            let st_lbl_p = st_lbl.clone();
            let n_buf_p = n_buf.clone();
            let n_view_p = n_view.clone();
            let rt_p = rt_ref.clone();
            let toast_p = toast_cb.clone();

            glib::timeout_add_local(Duration::from_millis(80), move || {
                while let Ok(ev) = rx.try_recv() {
                    match ev {
                        UpdateProgress::Stage { fraction, message } => {
                            pbar_p.set_fraction(fraction.clamp(0.0, 1.0));
                            pbar_p.set_text(Some(&message));
                            st_lbl_p.set_text(&message);
                        }
                        UpdateProgress::Log(line) => {
                            let mut end = n_buf_p.end_iter();
                            n_buf_p.insert(&mut end, &format!("{line}\n"));
                            let mut end2 = n_buf_p.end_iter();
                            n_view_p.scroll_to_iter(&mut end2, 0.0, false, 0.0, 1.0);
                        }
                        UpdateProgress::Finished {
                            ok,
                            message,
                            restart_exe,
                        } => {
                            btn_later_p.set_sensitive(true);
                            st_lbl_p.set_text(&message);
                            if ok {
                                pbar_p.set_fraction(1.0);
                                btn_inst_p.set_visible(false);
                                btn_rest_p.set_visible(true);
                                *rt_p.borrow_mut() = restart_exe;
                                toast_p(done_toast);
                            } else {
                                btn_inst_p.set_sensitive(true);
                                st_lbl_p.add_css_class("velox-banner-error");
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
