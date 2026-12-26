use gtk4::gdk;
use gtk4::prelude::*;
use gtk4::{Align, Box as GtkBox, Button, DrawingArea, FlowBox, Image, Label, Orientation};
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::RefCell;
use std::rc::Rc;

use crate::i18n::{strings, Lang};
use crate::ui::themes::{ThemeDef, THEMES};

/// Visual 2x3 Enchanted Theme Gallery rendered natively inside an `adw::Dialog`.
/// Supports LIVE instant preview — clicking any theme transforms the entire app
/// and particles in real time without prematurely closing the gallery!
pub fn show_theme_gallery<F>(
    parent: &impl IsA<gtk4::Widget>,
    lang: Lang,
    current_theme_id: &str,
    on_select: F,
) where
    F: Fn(&'static str) + 'static,
{
    let s = strings(lang);
    let dialog = adw::Dialog::builder()
        .title(s.themes_title)
        .content_width(600)
        .build();

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());

    let body = GtkBox::new(Orientation::Vertical, 14);
    body.set_margin_top(12);
    body.set_margin_bottom(20);
    body.set_margin_start(20);
    body.set_margin_end(20);

    let sub = Label::new(Some(s.themes_subtitle));
    sub.set_halign(Align::Start);
    sub.set_xalign(0.0);
    sub.set_wrap(true);
    sub.add_css_class("velox-muted");
    body.append(&sub);

    let grid = FlowBox::builder()
        .homogeneous(true)
        .min_children_per_line(2)
        .max_children_per_line(3)
        .column_spacing(10)
        .row_spacing(10)
        .selection_mode(gtk4::SelectionMode::None)
        .build();

    let on_select = Rc::new(on_select);
    let card_entries: Rc<RefCell<Vec<(&'static str, Button, Image)>>> =
        Rc::new(RefCell::new(Vec::new()));

    for theme in THEMES {
        let is_active = theme.id == current_theme_id;
        let card_btn = Button::new();
        card_btn.add_css_class("flat");
        card_btn.add_css_class("velox-theme-card");
        if is_active {
            card_btn.add_css_class("active");
        }

        let name = match lang {
            Lang::En => theme.name_en,
            Lang::Fa => theme.name_fa,
        };
        let desc = match lang {
            Lang::En => theme.desc_en,
            Lang::Fa => theme.desc_fa,
        };
        card_btn.update_property(&[gtk4::accessible::Property::Label(name)]);

        let card_box = GtkBox::new(Orientation::Vertical, 8);
        let preview = build_theme_preview_canvas(theme);
        card_box.append(&preview);

        // Name + Dark/Light badge + Checkmark
        let title_row = GtkBox::new(Orientation::Horizontal, 6);
        let title_lbl = Label::new(Some(name));
        title_lbl.set_halign(Align::Start);
        title_lbl.set_xalign(0.0);
        title_lbl.set_hexpand(true);
        title_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        title_lbl.add_css_class("heading");
        title_row.append(&title_lbl);

        let mode_badge = Label::new(Some(match (lang, theme.is_dark) {
            (Lang::En, true) => "Dark",
            (Lang::En, false) => "Light",
            (Lang::Fa, true) => "تیره",
            (Lang::Fa, false) => "روشن",
        }));
        mode_badge.add_css_class("velox-theme-badge");
        title_row.append(&mode_badge);

        let check = Image::from_icon_name("emblem-ok-symbolic");
        check.set_visible(is_active);
        title_row.append(&check);
        card_box.append(&title_row);

        let desc_lbl = Label::new(Some(desc));
        desc_lbl.set_halign(Align::Start);
        desc_lbl.set_xalign(0.0);
        desc_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        desc_lbl.add_css_class("caption");
        desc_lbl.add_css_class("velox-muted");
        card_box.append(&desc_lbl);

        card_btn.set_child(Some(&card_box));
        card_entries
            .borrow_mut()
            .push((theme.id, card_btn.clone(), check));

        let cb = on_select.clone();
        let tid = theme.id;
        let entries_ref = card_entries.clone();
        card_btn.connect_clicked(move |_| {
            cb(tid);
            // Live update active border & checkmark while keeping gallery open for easy comparison
            for (id, btn, chk) in entries_ref.borrow().iter() {
                if *id == tid {
                    btn.add_css_class("active");
                    chk.set_visible(true);
                } else {
                    btn.remove_css_class("active");
                    chk.set_visible(false);
                }
            }
        });

        grid.insert(&card_btn, -1);
    }

    body.append(&grid);

    // Clean Done button at bottom right
    let footer = GtkBox::new(Orientation::Horizontal, 8);
    footer.set_halign(Align::End);
    footer.set_margin_top(4);
    let done_btn = Button::with_label(match lang {
        Lang::En => "Done",
        Lang::Fa => "تایید",
    });
    done_btn.add_css_class("suggested-action");
    done_btn.add_css_class("pill");
    {
        let dlg = dialog.clone();
        done_btn.connect_clicked(move |_| {
            dlg.close();
        });
    }
    footer.append(&done_btn);
    body.append(&footer);

    toolbar.set_content(Some(&body));
    dialog.set_child(Some(&toolbar));
    dialog.present(Some(parent));
}

fn parse_rgb(hex: &str) -> (f64, f64, f64) {
    let rgba = gdk::RGBA::parse(hex).unwrap_or(gdk::RGBA::BLACK);
    (rgba.red() as f64, rgba.green() as f64, rgba.blue() as f64)
}

fn rounded_rect(cr: &gtk4::cairo::Context, x: f64, y: f64, w: f64, h: f64, r: f64) {
    let deg = std::f64::consts::PI / 180.0;
    cr.new_sub_path();
    cr.arc(x + w - r, y + r, r, -90.0 * deg, 0.0);
    cr.arc(x + w - r, y + h - r, r, 0.0, 90.0 * deg);
    cr.arc(x + r, y + h - r, r, 90.0 * deg, 180.0 * deg);
    cr.arc(x + r, y + r, r, 180.0 * deg, 270.0 * deg);
    cr.close_path();
}

fn build_theme_preview_canvas(theme: &'static ThemeDef) -> DrawingArea {
    let da = DrawingArea::new();
    da.set_content_width(160);
    da.set_content_height(74);
    da.set_hexpand(true);

    let bg = parse_rgb(theme.window_bg);
    let side = parse_rgb(theme.sidebar_bg);
    let card = parse_rgb(theme.card_bg);
    let hero1 = parse_rgb(theme.hero_grad_start);
    let hero2 = parse_rgb(theme.hero_grad_end);
    let acc = parse_rgb(theme.accent);
    let conn = parse_rgb(theme.connected);
    let fg = parse_rgb(theme.fg);

    da.set_draw_func(move |_, cr, wi, hi| {
        let w = wi as f64;
        let h = hi as f64;

        rounded_rect(cr, 0.5, 0.5, w - 1.0, h - 1.0, 9.0);
        cr.save().ok();
        cr.clip();

        cr.set_source_rgb(bg.0, bg.1, bg.2);
        cr.rectangle(0.0, 0.0, w, h);
        let _ = cr.fill();

        let sw = w * 0.27;
        cr.set_source_rgb(side.0, side.1, side.2);
        cr.rectangle(0.0, 0.0, sw, h);
        let _ = cr.fill();

        rounded_rect(cr, 5.0, 12.0, sw - 10.0, 11.0, 3.5);
        cr.set_source_rgba(acc.0, acc.1, acc.2, 0.32);
        let _ = cr.fill();

        let hx = sw + 7.0;
        let hy = 9.0;
        let hw = w - hx - 7.0;
        let hh = 34.0;
        let grad = gtk4::cairo::LinearGradient::new(hx, hy, hx + hw, hy + hh);
        grad.add_color_stop_rgb(0.0, hero1.0, hero1.1, hero1.2);
        grad.add_color_stop_rgb(1.0, hero2.0, hero2.1, hero2.2);
        rounded_rect(cr, hx, hy, hw, hh, 6.0);
        let _ = cr.set_source(&grad);
        let _ = cr.fill();

        let dots = [
            (0.20, 0.30, 1.5, 0.78),
            (0.38, 0.65, 1.2, 0.58),
            (0.52, 0.28, 1.7, 0.85),
            (0.66, 0.72, 1.3, 0.65),
            (0.80, 0.26, 1.6, 0.82),
        ];
        for (px, py, rad, al) in dots {
            cr.set_source_rgba(conn.0, conn.1, conn.2, al);
            cr.arc(hx + hw * px, hy + hh * py, rad, 0.0, std::f64::consts::TAU);
            let _ = cr.fill();
        }

        rounded_rect(cr, hx + 7.0, hy + 13.0, hw * 0.42, 4.5, 2.0);
        cr.set_source_rgba(fg.0, fg.1, fg.2, 0.86);
        let _ = cr.fill();

        rounded_rect(cr, hx + hw - 30.0, hy + 11.0, 23.0, 11.0, 5.5);
        cr.set_source_rgb(acc.0, acc.1, acc.2);
        let _ = cr.fill();

        rounded_rect(cr, hx, hy + hh + 6.0, hw, h - (hy + hh + 12.0), 5.0);
        cr.set_source_rgb(card.0, card.1, card.2);
        let _ = cr.fill();

        cr.restore().ok();

        rounded_rect(cr, 0.5, 0.5, w - 1.0, h - 1.0, 9.0);
        cr.set_source_rgba(fg.0, fg.1, fg.2, 0.14);
        cr.set_line_width(1.0);
        let _ = cr.stroke();
    });

    da
}
