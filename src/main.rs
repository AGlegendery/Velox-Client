mod i18n;
mod storage;
mod ui;
mod vpn;

use gtk4::gio;
use gtk4::prelude::*;
use libadwaita as adw;

use crate::i18n::Lang;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let start_in_lab = args.iter().any(|a| a == "--lab" || a == "--demo");
    let override_theme = args
        .windows(2)
        .find(|w| w[0] == "--theme")
        .map(|w| w[1].clone());
    let override_lang = args
        .windows(2)
        .find(|w| w[0] == "--lang")
        .and_then(|w| match w[1].as_str() {
            "fa" => Some(Lang::Fa),
            "en" => Some(Lang::En),
            _ => None,
        });

    let app = adw::Application::builder()
        .application_id("io.github.veloxvpn.Client")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();

    app.connect_activate(move |app| {
        let win = ui::window::build_main_window(
            app,
            start_in_lab,
            override_theme.clone(),
            override_lang,
        );
        win.present();
    });

    // Pass empty args to GTK so our custom CLI flags (--lab, --theme, --lang) aren't rejected
    let empty_args: &[&str] = &["velox-vpn"];
    app.run_with_args(empty_args);
}
