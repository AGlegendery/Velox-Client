mod i18n;
mod storage;
mod system;
mod ui;
mod vpn;

use gtk4::gio;
use gtk4::prelude::*;
use libadwaita as adw;

use crate::i18n::Lang;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--disable-killswitch") {
        match vpn::killswitch::emergency_disable_killswitch() {
            Ok(()) => println!("VeloxVPN: Kill Switch firewall rules cleared cleanly."),
            Err(e) => {
                eprintln!("VeloxVPN: Failed to clear Kill Switch rules: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    if args.iter().any(|a| a == "--print-killswitch-rules") {
        print!(
            "{}",
            vpn::killswitch::render_nft_ruleset("tun0", Some("134.82.69.10"), Some(4569), "udp")
        );
        return;
    }

    let start_in_lab = args.iter().any(|a| a == "--lab" || a == "--demo");
    let start_minimized = args.iter().any(|a| a == "--minimized");
    let quit_on_close = args.iter().any(|a| a == "--quit-on-close");
    let simulate_missing_openvpn = args.iter().any(|a| a == "--simulate-missing-openvpn");
    let simulate_update = args.iter().any(|a| a == "--simulate-update");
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

    app.set_accels_for_action("win.quit", &["<Control>q"]);

    app.connect_activate(move |app| {
        let win = ui::window::build_main_window(
            app,
            start_in_lab,
            start_minimized,
            quit_on_close,
            simulate_missing_openvpn,
            simulate_update,
            override_theme.clone(),
            override_lang,
        );
        if !start_minimized {
            win.present();
        }
    });

    // Pass empty args to GTK so our custom CLI flags aren't rejected by GtkApplication
    let empty_args: &[&str] = &["velox-vpn"];
    app.run_with_args(empty_args);
}
