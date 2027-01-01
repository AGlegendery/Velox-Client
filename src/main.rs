mod i18n;
mod proton;
mod storage;
mod system;
mod ui;
mod vpn;

use gtk4::gio;
use gtk4::prelude::*;
use libadwaita as adw;
use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::thread;
use std::time::{Duration, Instant};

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

    // Used by the built-in Auto-Updater when relaunching after installing a new version:
    // wait briefly for the previous single-instance process to release its D-Bus name.
    if let Some(old_pid) = args
        .windows(2)
        .find(|w| w[0] == "--wait-for-pid")
        .and_then(|w| w[1].parse::<u32>().ok())
    {
        wait_for_pid_exit(old_pid, Duration::from_secs(6));
    }

    let start_in_lab = args.iter().any(|a| a == "--lab" || a == "--demo");
    let start_minimized = args.iter().any(|a| a == "--minimized");
    let quit_on_close = args.iter().any(|a| a == "--quit-on-close");
    let simulate_missing_openvpn = args.iter().any(|a| a == "--simulate-missing-openvpn");
    let simulate_missing_wireguard = args.iter().any(|a| a == "--simulate-missing-wireguard");
    let simulate_update = args.iter().any(|a| a == "--simulate-update");
    let allow_multiple = args.iter().any(|a| a == "--allow-multiple");
    let no_desktop_entry = args.iter().any(|a| a == "--no-desktop-entry");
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

    // Strict Single-Instance by default (standard Freedesktop/GTK4 D-Bus uniqueness).
    // Launching a second time focuses & raises the existing window (even if hidden in System Tray)
    // and exits cleanly so multiple instances never conflict on tunnels, DNS, or tray icons!
    let app_flags = if allow_multiple {
        gio::ApplicationFlags::NON_UNIQUE
    } else {
        gio::ApplicationFlags::FLAGS_NONE
    };

    let app = adw::Application::builder()
        .application_id("io.github.veloxvpn.Client")
        .flags(app_flags)
        .build();

    let mut is_remote_instance = false;
    if !allow_multiple {
        if let Err(e) = app.register(gio::Cancellable::NONE) {
            eprintln!("VeloxVPN: D-Bus application registration warning: {e}");
        } else if app.is_remote() {
            println!("VeloxVPN is already running — focusing existing window.");
            is_remote_instance = true;
        }
    }

    // Auto-install ~/.local/share/applications/velox-vpn.desktop + icon on first run
    // (only for the primary instance, skipped if already installed system-wide or --no-desktop-entry).
    if !is_remote_instance && !no_desktop_entry && !allow_multiple {
        let _ = system::desktop_entry::ensure_desktop_entry();
    }

    app.set_accels_for_action("win.quit", &["<Control>q"]);
    app.set_accels_for_action("win.paste-config", &["<Control>v"]);

    let window_slot: Rc<RefCell<Option<adw::ApplicationWindow>>> = Rc::new(RefCell::new(None));

    app.connect_activate(move |app| {
        // If already running (including hidden in System Tray!), raise & focus the existing window!
        if let Some(ref existing) = *window_slot.borrow() {
            existing.set_visible(true);
            existing.present();
            return;
        }

        let win = ui::window::build_main_window(
            app,
            start_in_lab,
            start_minimized,
            quit_on_close,
            simulate_missing_openvpn,
            simulate_missing_wireguard,
            simulate_update,
            override_theme.clone(),
            override_lang,
        );

        {
            let slot_cleanup = window_slot.clone();
            win.connect_destroy(move |_| {
                *slot_cleanup.borrow_mut() = None;
            });
        }

        *window_slot.borrow_mut() = Some(win.clone());

        if !start_minimized {
            win.present();
        }
    });

    // Pass empty args to GTK so our custom CLI flags aren't rejected by GtkApplication
    let empty_args: &[&str] = &["velox-vpn"];
    app.run_with_args(empty_args);
}

fn wait_for_pid_exit(pid: u32, max_wait: Duration) {
    let proc_path = format!("/proc/{pid}");
    let deadline = Instant::now() + max_wait;
    while Instant::now() < deadline && Path::new(&proc_path).exists() {
        thread::sleep(Duration::from_millis(40));
    }
}
