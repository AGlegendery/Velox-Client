use gtk4::prelude::*;
use gtk4::{Align, Box as GtkBox, Button, CheckButton, Label, Orientation};
use libadwaita as adw;
use libadwaita::prelude::*;
use std::rc::Rc;

use crate::i18n::{pango_escape, strings, Lang};
use crate::storage::credentials::SavedCredentials;

#[derive(Debug, Clone)]
pub struct AuthSubmission {
    pub creds: SavedCredentials,
    pub save_credentials: bool,
}

/// Smart Credential Prompt Dialog implementing the exact user spec:
/// - Checkbox defaults ON on first run (`default_save_pref = true`).
/// - If user unchecks it, remembers OFF for future prompts (`on_pref_changed(false)`).
/// - If authentication fails, re-prompts with clear red alert and NEVER saves invalid creds.
pub fn show_auth_dialog<FSubmit, FPref>(
    parent: &impl IsA<gtk4::Widget>,
    lang: Lang,
    profile_name: &str,
    server_host: &str,
    prefill_username: Option<&str>,
    default_save_pref: bool,
    error_message: Option<&str>,
    on_pref_changed: FPref,
    on_submit: FSubmit,
) where
    FPref: Fn(bool) + 'static,
    FSubmit: Fn(AuthSubmission) + 'static,
{
    let s = strings(lang);
    let dialog = adw::Dialog::builder()
        .title(s.auth_title)
        .content_width(440)
        .build();

    let toolbar = adw::ToolbarView::new();
    let header = adw::HeaderBar::new();
    toolbar.add_top_bar(&header);

    let body = GtkBox::new(Orientation::Vertical, 16);
    body.set_margin_top(14);
    body.set_margin_bottom(22);
    body.set_margin_start(22);
    body.set_margin_end(22);

    // Header badge + subtitle
    let top_row = GtkBox::new(Orientation::Horizontal, 12);
    top_row.set_valign(Align::Center);
    let lock_icon = gtk4::Image::from_icon_name("dialog-password-symbolic");
    lock_icon.set_pixel_size(28);
    top_row.append(&lock_icon);

    let sub_box = GtkBox::new(Orientation::Vertical, 2);
    let sub = Label::new(Some(&format!("{} {}", s.auth_subtitle, profile_name)));
    sub.set_halign(Align::Start);
    sub.set_xalign(0.0);
    sub.set_wrap(true);
    sub.add_css_class("heading");
    let host_lbl = Label::new(Some(server_host));
    host_lbl.set_halign(Align::Start);
    host_lbl.set_xalign(0.0);
    host_lbl.add_css_class("velox-muted");
    host_lbl.add_css_class("velox-mono");
    host_lbl.add_css_class("caption");
    sub_box.append(&sub);
    sub_box.append(&host_lbl);
    top_row.append(&sub_box);
    body.append(&top_row);

    // Optional AUTH_FAILED inline banner
    if let Some(err) = error_message {
        let err_box = GtkBox::new(Orientation::Horizontal, 10);
        err_box.add_css_class("velox-banner-error");
        let icon = gtk4::Image::from_icon_name("dialog-error-symbolic");
        let err_lbl = Label::new(Some(err));
        err_lbl.set_wrap(true);
        err_lbl.set_xalign(0.0);
        err_lbl.set_hexpand(true);
        err_box.append(&icon);
        err_box.append(&err_lbl);
        body.append(&err_box);
    }

    // Native Libadwaita EntryRows inside boxed-list
    let form_list = gtk4::ListBox::new();
    form_list.add_css_class("boxed-list");
    form_list.set_selection_mode(gtk4::SelectionMode::None);

    let user_row = adw::EntryRow::builder()
        .title(&pango_escape(s.auth_username))
        .text(prefill_username.unwrap_or(""))
        .build();

    let pass_row = adw::PasswordEntryRow::builder()
        .title(&pango_escape(s.auth_password))
        .build();

    form_list.append(&user_row);
    form_list.append(&pass_row);
    body.append(&form_list);

    // Stateful "Save credentials" Checkbox inside an authentic Adwaita ActionRow
    let save_list = gtk4::ListBox::new();
    save_list.add_css_class("boxed-list");
    save_list.set_selection_mode(gtk4::SelectionMode::None);

    let save_check = CheckButton::new();
    save_check.set_active(default_save_pref);
    save_check.set_valign(Align::Center);
    save_check.update_property(&[gtk4::accessible::Property::Label(s.auth_save_check)]);

    let save_row = adw::ActionRow::builder()
        .title(&pango_escape(s.auth_save_check))
        .subtitle(&pango_escape(if default_save_pref {
            s.auth_save_hint_on
        } else {
            s.auth_save_hint_off
        }))
        .activatable_widget(&save_check)
        .build();
    save_row.add_prefix(&save_check);
    save_list.append(&save_row);
    body.append(&save_list);

    {
        let row_clone = save_row.clone();
        let hint_on = pango_escape(s.auth_save_hint_on);
        let hint_off = pango_escape(s.auth_save_hint_off);
        save_check.connect_toggled(move |cb| {
            let active = cb.is_active();
            row_clone.set_subtitle(if active { &hint_on } else { &hint_off });
            on_pref_changed(active);
        });
    }

    // Action buttons
    let btn_row = GtkBox::new(Orientation::Horizontal, 10);
    btn_row.set_halign(Align::End);
    btn_row.set_margin_top(4);

    let cancel_btn = Button::with_label(s.cancel);
    cancel_btn.add_css_class("pill");

    let submit_btn = Button::with_label(s.auth_connect_btn);
    submit_btn.add_css_class("suggested-action");
    submit_btn.add_css_class("pill");

    btn_row.append(&cancel_btn);
    btn_row.append(&submit_btn);
    body.append(&btn_row);

    toolbar.set_content(Some(&body));
    dialog.set_child(Some(&toolbar));

    let on_submit = Rc::new(on_submit);

    {
        let dlg = dialog.clone();
        cancel_btn.connect_clicked(move |_| {
            dlg.close();
        });
    }

    let do_submit = {
        let dlg = dialog.clone();
        let u_row = user_row.clone();
        let p_row = pass_row.clone();
        let cb = save_check.clone();
        let submit_fn = on_submit.clone();
        move || {
            let username = u_row.text().trim().to_string();
            let password = p_row.text().to_string();
            if username.is_empty() {
                u_row.grab_focus();
                return;
            }
            let save_credentials = cb.is_active();
            dlg.close();
            submit_fn(AuthSubmission {
                creds: SavedCredentials { username, password },
                save_credentials,
            });
        }
    };

    {
        let f = do_submit.clone();
        submit_btn.connect_clicked(move |_| f());
    }
    {
        let f = do_submit.clone();
        pass_row.connect_entry_activated(move |_| f());
    }
    {
        let p = pass_row.clone();
        user_row.connect_entry_activated(move |_| {
            p.grab_focus();
        });
    }

    dialog.present(Some(parent));

    if error_message.is_some() || prefill_username.map(|u| !u.is_empty()).unwrap_or(false) {
        pass_row.grab_focus();
    } else {
        user_row.grab_focus();
    }
}
