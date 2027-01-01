use gtk4::prelude::*;
use gtk4::{
    Align, Box as GtkBox, Button, Image, Label, ListBox, Orientation, ScrolledWindow, SearchEntry,
    SelectionMode,
};
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use crate::i18n::{pango_escape, strings, Lang};
use crate::system::apps::{discover_installed_apps, normalize_binary_name, InstalledApp};

/// Libadwaita dialog letting the user pick installed apps (or add a custom binary name)
/// to bypass the VPN tunnel safely via `cgroup v2 + nftables` split tunneling.
pub fn show_bypass_apps_dialog<FSave, FToast>(
    parent: &impl IsA<gtk4::Widget>,
    lang: Lang,
    current_selected: Vec<String>,
    on_toast: FToast,
    on_save: FSave,
) where
    FToast: Fn(&str) + 'static,
    FSave: Fn(Vec<String>) + 'static,
{
    let s = strings(lang);

    let dialog = adw::Dialog::builder()
        .title(s.bypass_dialog_title)
        .content_width(520)
        .content_height(560)
        .build();

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());

    let body = GtkBox::new(Orientation::Vertical, 12);
    body.set_margin_top(12);
    body.set_margin_bottom(18);
    body.set_margin_start(18);
    body.set_margin_end(18);

    // Explanation subtitle
    let desc_lbl = Label::new(Some(s.bypass_dialog_subtitle));
    desc_lbl.set_halign(Align::Start);
    desc_lbl.set_xalign(0.0);
    desc_lbl.set_wrap(true);
    desc_lbl.add_css_class("velox-muted");
    body.append(&desc_lbl);

    // Search entry
    let search = SearchEntry::new();
    search.set_placeholder_text(Some(s.bypass_search_placeholder));
    body.append(&search);

    // Custom binary add row
    let custom_box = ListBox::new();
    custom_box.add_css_class("boxed-list");
    custom_box.set_selection_mode(SelectionMode::None);
    let custom_row = adw::EntryRow::builder()
        .title(&pango_escape(s.bypass_custom_placeholder))
        .build();
    let add_btn = Button::with_label(s.bypass_add_btn);
    add_btn.add_css_class("pill");
    add_btn.set_valign(Align::Center);
    custom_row.add_suffix(&add_btn);
    custom_box.append(&custom_row);
    body.append(&custom_box);

    // Scrollable list of installed apps
    let app_list = ListBox::new();
    app_list.add_css_class("boxed-list");
    app_list.set_selection_mode(SelectionMode::None);
    let scroll = ScrolledWindow::builder()
        .vexpand(true)
        .min_content_height(260)
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .child(&app_list)
        .build();
    body.append(&scroll);

    // Count summary label
    let count_lbl = Label::new(None);
    count_lbl.set_halign(Align::Start);
    count_lbl.set_xalign(0.0);
    count_lbl.add_css_class("caption");
    count_lbl.add_css_class("velox-muted");
    body.append(&count_lbl);

    // Action buttons
    let actions = GtkBox::new(Orientation::Horizontal, 10);
    actions.set_margin_top(2);

    let clear_btn = Button::with_label(s.bypass_clear_btn);
    clear_btn.add_css_class("pill");
    clear_btn.add_css_class("velox-flat-danger");

    let spacer = GtkBox::new(Orientation::Horizontal, 0);
    spacer.set_hexpand(true);

    let cancel_btn = Button::with_label(s.cancel);
    cancel_btn.add_css_class("pill");

    let save_btn = Button::with_label(s.bypass_save_btn);
    save_btn.add_css_class("suggested-action");
    save_btn.add_css_class("pill");

    actions.append(&clear_btn);
    actions.append(&spacer);
    actions.append(&cancel_btn);
    actions.append(&save_btn);
    body.append(&actions);

    toolbar.set_content(Some(&body));
    dialog.set_child(Some(&toolbar));

    // Shared mutable state
    let selected: Rc<RefCell<HashSet<String>>> = Rc::new(RefCell::new(
        current_selected
            .into_iter()
            .filter_map(|b| normalize_binary_name(&b))
            .collect(),
    ));

    let mut discovered = discover_installed_apps();
    let known_bins: HashSet<String> = discovered.iter().map(|a| a.binary.clone()).collect();
    for sel_bin in selected.borrow().iter() {
        if !known_bins.contains(sel_bin) {
            discovered.push(InstalledApp {
                name: sel_bin.clone(),
                binary: sel_bin.clone(),
                icon: "utilities-terminal-symbolic".into(),
            });
        }
    }
    let all_apps: Rc<RefCell<Vec<InstalledApp>>> = Rc::new(RefCell::new(discovered));
    let on_toast = Rc::new(on_toast);
    let on_save = Rc::new(on_save);

    let update_count = {
        let count_lbl = count_lbl.clone();
        let selected = selected.clone();
        move || {
            let n = selected.borrow().len();
            let txt = if n == 0 {
                s.bypass_none_selected.to_string()
            } else {
                s.bypass_count_fmt.replace("{}", &n.to_string())
            };
            count_lbl.set_text(&txt);
        }
    };

    let rebuild_rows: Rc<RefCell<Option<Rc<dyn Fn(&str)>>>> = Rc::new(RefCell::new(None));
    let rebuild_impl: Rc<dyn Fn(&str)> = {
        let app_list = app_list.clone();
        let all_apps = all_apps.clone();
        let selected = selected.clone();
        let update_count = update_count.clone();
        Rc::new(move |query: &str| {
            while let Some(child) = app_list.first_child() {
                app_list.remove(&child);
            }
            let q = query.trim().to_lowercase();
            let sel_snap = selected.borrow().clone();

            let mut items: Vec<InstalledApp> = all_apps
                .borrow()
                .iter()
                .filter(|a| {
                    q.is_empty()
                        || a.name.to_lowercase().contains(&q)
                        || a.binary.to_lowercase().contains(&q)
                })
                .cloned()
                .collect();

            // Pin currently selected apps to top, then sort alphabetically
            items.sort_by(|a, b| {
                let sa = sel_snap.contains(&a.binary);
                let sb = sel_snap.contains(&b.binary);
                sb.cmp(&sa)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            });

            if items.is_empty() {
                let empty_row = adw::ActionRow::builder()
                    .title(&pango_escape(s.bypass_empty_search))
                    .build();
                empty_row.set_sensitive(false);
                app_list.append(&empty_row);
            } else {
                for app in items.into_iter().take(120) {
                    let is_on = sel_snap.contains(&app.binary);
                    let row = adw::SwitchRow::builder()
                        .title(&pango_escape(&app.name))
                        .subtitle(&pango_escape(&format!("\u{2066}{}\u{2069}", app.binary)))
                        .active(is_on)
                        .build();
                    let icon = Image::from_icon_name(&app.icon);
                    icon.set_pixel_size(20);
                    row.add_prefix(&icon);

                    let bin_key = app.binary.clone();
                    let sel_ref = selected.clone();
                    let uc = update_count.clone();
                    row.connect_active_notify(move |sw| {
                        let mut g = sel_ref.borrow_mut();
                        if sw.is_active() {
                            g.insert(bin_key.clone());
                        } else {
                            g.remove(&bin_key);
                        }
                        drop(g);
                        uc();
                    });
                    app_list.append(&row);
                }
            }
            update_count();
        })
    };
    *rebuild_rows.borrow_mut() = Some(rebuild_impl.clone());
    rebuild_impl("");

    // Live search filtering
    {
        let r_ref = rebuild_impl.clone();
        search.connect_search_changed(move |se| {
            r_ref(&se.text());
        });
    }

    // Add custom binary button
    {
        let custom_row = custom_row.clone();
        let all_apps = all_apps.clone();
        let selected = selected.clone();
        let r_ref = rebuild_impl.clone();
        let search = search.clone();
        let toast_cb = on_toast.clone();
        let blocked_msg = s.bypass_blocked_toast;
        let custom_row_in = custom_row.clone();
        let add_fn = Rc::new(move || {
            let raw = custom_row_in.text().to_string();
            let Some(norm) = normalize_binary_name(&raw) else {
                toast_cb(blocked_msg);
                return;
            };
            {
                let mut apps = all_apps.borrow_mut();
                if !apps.iter().any(|a| a.binary == norm) {
                    apps.push(InstalledApp {
                        name: norm.clone(),
                        binary: norm.clone(),
                        icon: "utilities-terminal-symbolic".into(),
                    });
                }
            }
            selected.borrow_mut().insert(norm);
            custom_row_in.set_text("");
            r_ref(&search.text());
        });

        let af1 = add_fn.clone();
        add_btn.connect_clicked(move |_| af1());
        let af2 = add_fn.clone();
        custom_row.connect_apply(move |_| af2());
    }

    // Clear all
    {
        let selected = selected.clone();
        let r_ref = rebuild_impl.clone();
        let search = search.clone();
        clear_btn.connect_clicked(move |_| {
            selected.borrow_mut().clear();
            r_ref(&search.text());
        });
    }

    // Cancel
    {
        let dlg = dialog.clone();
        cancel_btn.connect_clicked(move |_| {
            dlg.close();
        });
    }

    // Save
    {
        let dlg = dialog.clone();
        let selected = selected.clone();
        let cb = on_save.clone();
        save_btn.connect_clicked(move |_| {
            let mut list: Vec<String> = selected.borrow().iter().cloned().collect();
            list.sort();
            dlg.close();
            cb(list);
        });
    }

    dialog.present(Some(parent));
}
