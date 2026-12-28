use gtk4::prelude::*;
use gtk4::{Align, Box as GtkBox, Button, Label, Orientation};
use libadwaita as adw;
use libadwaita::prelude::*;
use std::rc::Rc;

use crate::i18n::{pango_escape, strings, Lang};
use crate::storage::state::VpnProtocol;
use crate::vpn::config::ParsedConfig;

pub fn show_import_dialog<F>(
    parent: &impl IsA<gtk4::Widget>,
    lang: Lang,
    parsed: ParsedConfig,
    on_confirm: F,
) where
    F: Fn(ParsedConfig, String, bool) + 'static,
{
    let s = strings(lang);
    let is_wg = parsed.protocol == VpnProtocol::WireGuard;

    let dialog = adw::Dialog::builder()
        .title(if is_wg {
            s.import_title_wg
        } else {
            s.import_title
        })
        .content_width(480)
        .build();

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());

    let body = GtkBox::new(Orientation::Vertical, 16);
    body.set_margin_top(14);
    body.set_margin_bottom(22);
    body.set_margin_start(22);
    body.set_margin_end(22);

    let subtitle = Label::new(Some(if is_wg {
        s.import_subtitle_wg
    } else {
        s.import_subtitle
    }));
    subtitle.set_halign(Align::Start);
    subtitle.set_xalign(0.0);
    subtitle.set_wrap(true);
    subtitle.add_css_class("velox-muted");
    body.append(&subtitle);

    let list = gtk4::ListBox::new();
    list.add_css_class("boxed-list");
    list.set_selection_mode(gtk4::SelectionMode::None);

    let name_row = adw::EntryRow::builder()
        .title(&pango_escape(s.import_name_label))
        .text(&parsed.suggested_name)
        .build();
    list.append(&name_row);

    let server_row = adw::ActionRow::builder()
        .title(&pango_escape(&format!(
            "\u{2066}{}:{}\u{2069}",
            parsed.server_host, parsed.server_port
        )))
        .subtitle(&pango_escape(&format!(
            "\u{2066}{} · {}\u{2069}",
            parsed.proto, parsed.cipher
        )))
        .build();
    server_row.add_prefix(&gtk4::Image::from_icon_name("network-server-symbolic"));
    list.append(&server_row);

    let auth_label = if is_wg {
        s.cred_wg_keypair
    } else if parsed.requires_auth {
        s.cred_required
    } else {
        s.cred_cert_only
    };
    let auth_row = adw::ActionRow::builder()
        .title(&pango_escape(auth_label))
        .subtitle(&pango_escape(&format!(
            "\u{2066}{}\u{2069}",
            parsed.original_filename
        )))
        .build();
    auth_row.add_prefix(&gtk4::Image::from_icon_name(if parsed.requires_auth {
        "dialog-password-symbolic"
    } else {
        "security-high-symbolic"
    }));
    list.append(&auth_row);

    body.append(&list);

    // Compatibility adjustments box
    let compat_box = GtkBox::new(Orientation::Vertical, 6);
    let compat_hdr = Label::new(Some(s.import_compat_title));
    compat_hdr.set_halign(Align::Start);
    compat_hdr.add_css_class("caption-heading");
    compat_hdr.add_css_class("velox-muted");
    compat_box.append(&compat_hdr);

    for note in &parsed.compat_notes {
        let chip = Label::new(Some(&format!("✓  {note}")));
        chip.set_halign(Align::Start);
        chip.set_xalign(0.0);
        chip.set_wrap(true);
        chip.add_css_class("velox-compat-chip");
        compat_box.append(&chip);
    }
    if parsed.needs_legacy_provider || parsed.uses_compression {
        let extra = format!(
            "✓  Runtime flags ready ({}{})",
            if parsed.needs_legacy_provider {
                "OpenSSL legacy"
            } else {
                ""
            },
            if parsed.uses_compression {
                if parsed.needs_legacy_provider {
                    " + compression"
                } else {
                    "compression compat"
                }
            } else {
                ""
            }
        );
        let chip = Label::new(Some(&extra));
        chip.set_halign(Align::Start);
        chip.set_xalign(0.0);
        chip.set_wrap(true);
        chip.add_css_class("velox-compat-chip");
        compat_box.append(&chip);
    }
    body.append(&compat_box);

    // Action row
    let actions = GtkBox::new(Orientation::Horizontal, 10);
    actions.set_halign(Align::End);
    actions.set_margin_top(4);

    let cancel_btn = Button::with_label(s.cancel);
    cancel_btn.add_css_class("pill");

    let add_btn = Button::with_label(s.import_add_btn);
    add_btn.add_css_class("pill");

    let add_conn_btn = Button::with_label(s.import_add_connect_btn);
    add_conn_btn.add_css_class("suggested-action");
    add_conn_btn.add_css_class("pill");

    actions.append(&cancel_btn);
    actions.append(&add_btn);
    actions.append(&add_conn_btn);
    body.append(&actions);

    toolbar.set_content(Some(&body));
    dialog.set_child(Some(&toolbar));

    let on_confirm = Rc::new(on_confirm);
    let parsed_rc = Rc::new(parsed);

    {
        let dlg = dialog.clone();
        cancel_btn.connect_clicked(move |_| {
            dlg.close();
        });
    }
    {
        let dlg = dialog.clone();
        let nr = name_row.clone();
        let cb = on_confirm.clone();
        let pr = parsed_rc.clone();
        add_btn.connect_clicked(move |_| {
            let name = nr.text().to_string();
            dlg.close();
            cb((*pr).clone(), name, false);
        });
    }
    {
        let dlg = dialog.clone();
        let nr = name_row.clone();
        let cb = on_confirm.clone();
        let pr = parsed_rc.clone();
        add_conn_btn.connect_clicked(move |_| {
            let name = nr.text().to_string();
            dlg.close();
            cb((*pr).clone(), name, true);
        });
    }

    dialog.present(Some(parent));
}
