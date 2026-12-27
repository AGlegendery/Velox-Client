use gtk4::gio;
use gtk4::glib;
use gtk4::glib::variant::{DictEntry, ToVariant, Variant};
use gtk4::glib::VariantTy;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use crate::vpn::ConnectionState;

const SNI_PATH: &str = "/StatusNotifierItem";
const MENU_PATH: &str = "/MenuBar";
const WATCHER_NAME: &str = "org.kde.StatusNotifierWatcher";
const WATCHER_PATH: &str = "/StatusNotifierWatcher";

const SNI_XML: &str = r#"
<node>
  <interface name="org.kde.StatusNotifierItem">
    <property name="Category" type="s" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Title" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconName" type="s" access="read"/>
    <property name="IconPixmap" type="a(iiay)" access="read"/>
    <property name="OverlayIconName" type="s" access="read"/>
    <property name="AttentionIconName" type="s" access="read"/>
    <property name="IconThemePath" type="s" access="read"/>
    <property name="WindowId" type="u" access="read"/>
    <property name="Menu" type="o" access="read"/>
    <property name="ItemIsMenu" type="b" access="read"/>
    <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
    <method name="Activate">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="SecondaryActivate">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="ContextMenu">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="Scroll">
      <arg name="delta" type="i" direction="in"/>
      <arg name="orientation" type="s" direction="in"/>
    </method>
    <signal name="NewTitle"/>
    <signal name="NewIcon"/>
    <signal name="NewToolTip"/>
    <signal name="NewStatus">
      <arg name="status" type="s"/>
    </signal>
  </interface>
</node>
"#;

const DBUSMENU_XML: &str = r#"
<node>
  <interface name="com.canonical.dbusmenu">
    <property name="Version" type="u" access="read"/>
    <property name="TextDirection" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconThemePath" type="as" access="read"/>
    <method name="GetLayout">
      <arg name="parentId" type="i" direction="in"/>
      <arg name="recursionDepth" type="i" direction="in"/>
      <arg name="propertyNames" type="as" direction="in"/>
      <arg name="revision" type="u" direction="out"/>
      <arg name="layout" type="(ia{sv}av)" direction="out"/>
    </method>
    <method name="GetGroupProperties">
      <arg name="ids" type="ai" direction="in"/>
      <arg name="propertyNames" type="as" direction="in"/>
      <arg name="properties" type="a(ia{sv})" direction="out"/>
    </method>
    <method name="GetProperty">
      <arg name="id" type="i" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="Event">
      <arg name="id" type="i" direction="in"/>
      <arg name="eventId" type="s" direction="in"/>
      <arg name="data" type="v" direction="in"/>
      <arg name="timestamp" type="u" direction="in"/>
    </method>
    <method name="EventGroup">
      <arg name="events" type="a(isvu)" direction="in"/>
      <arg name="idErrors" type="ai" direction="out"/>
    </method>
    <method name="AboutToShow">
      <arg name="id" type="i" direction="in"/>
      <arg name="needUpdate" type="b" direction="out"/>
    </method>
    <method name="AboutToShowGroup">
      <arg name="ids" type="ai" direction="in"/>
      <arg name="updatesNeeded" type="ai" direction="out"/>
      <arg name="idErrors" type="ai" direction="out"/>
    </method>
    <signal name="LayoutUpdated">
      <arg name="revision" type="u"/>
      <arg name="parent" type="i"/>
    </signal>
  </interface>
</node>
"#;

#[derive(Debug, Clone)]
pub enum TrayCommand {
    ToggleWindow,
    ToggleConnect,
    SelectAndConnect(String),
    Quit,
}

#[derive(Debug, Clone)]
pub struct TrayProfileItem {
    pub id: String,
    pub name: String,
    pub is_selected: bool,
    pub is_active: bool,
}

#[derive(Debug, Clone)]
pub struct TraySnapshot {
    pub state: ConnectionState,
    pub active_name: Option<String>,
    pub summary_line: String,
    pub window_visible: bool,
    pub rtl: bool,
    pub kill_switch_armed: bool,
    pub profiles: Vec<TrayProfileItem>,
}

impl Default for TraySnapshot {
    fn default() -> Self {
        Self {
            state: ConnectionState::Disconnected,
            active_name: None,
            summary_line: "Disconnected".into(),
            window_visible: true,
            rtl: false,
            kill_switch_armed: false,
            profiles: Vec::new(),
        }
    }
}

struct TrayInner {
    snapshot: TraySnapshot,
    revision: u32,
    conn: Option<gio::DBusConnection>,
    bus_name: String,
    watcher_host_registered: bool,
    _owner_id: Option<gio::OwnerId>,
    _watcher_id: Option<Box<dyn std::any::Any>>,
    _sni_reg: Option<gio::RegistrationId>,
    _menu_reg: Option<gio::RegistrationId>,
}

/// Native Linux System Tray implementation using GLib/GIO D-Bus (`org.kde.StatusNotifierItem`
/// + `com.canonical.dbusmenu`). Works across Hyprland (Quickshell/Waybar), KDE Plasma,
/// GNOME (AppIndicator), XFCE, and Sway with zero extra Rust dependencies!
#[derive(Clone)]
pub struct SystemTray {
    inner: Rc<RefCell<TrayInner>>,
}

impl SystemTray {
    pub fn start<F>(on_cmd: F) -> Self
    where
        F: Fn(TrayCommand) + 'static,
    {
        let pid = std::process::id();
        let bus_name = format!("org.kde.StatusNotifierItem-{pid}-1");
        let inner = Rc::new(RefCell::new(TrayInner {
            snapshot: TraySnapshot::default(),
            revision: 1,
            conn: None,
            bus_name: bus_name.clone(),
            watcher_host_registered: false,
            _owner_id: None,
            _watcher_id: None,
            _sni_reg: None,
            _menu_reg: None,
        }));

        let Ok(conn) = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE) else {
            return Self { inner };
        };

        let on_cmd: Rc<dyn Fn(TrayCommand)> = Rc::new(on_cmd);

        // Register /StatusNotifierItem
        let sni_reg = if let Ok(node) = gio::DBusNodeInfo::for_xml(SNI_XML) {
            if let Some(iface) = node.lookup_interface("org.kde.StatusNotifierItem") {
                let st_call = inner.clone();
                let cmd_call = on_cmd.clone();
                let st_prop = inner.clone();
                conn.register_object(SNI_PATH, &iface)
                    .method_call(move |_conn, _sender, _path, _iface, method, _params, inv| {
                        match method {
                            "Activate" | "ContextMenu" => cmd_call(TrayCommand::ToggleWindow),
                            "SecondaryActivate" => cmd_call(TrayCommand::ToggleConnect),
                            _ => {}
                        }
                        let _ = &st_call;
                        inv.return_value(None);
                    })
                    .property(move |_conn, _sender, _path, _iface, prop| {
                        let guard = st_prop.borrow();
                        let snap = &guard.snapshot;
                        match prop {
                            "Category" => "ApplicationStatus".to_variant(),
                            "Id" => "velox-vpn".to_variant(),
                            "Title" => "VeloxVPN".to_variant(),
                            "Status" => "Active".to_variant(),
                            "IconName" => icon_for_state(snap.state).to_variant(),
                            "IconPixmap" => Variant::array_from_iter_with_type(
                                VariantTy::new("(iiay)").unwrap(),
                                std::iter::empty::<Variant>(),
                            ),
                            "OverlayIconName" => "".to_variant(),
                            "AttentionIconName" => "".to_variant(),
                            "IconThemePath" => "".to_variant(),
                            "WindowId" => 0u32.to_variant(),
                            "Menu" => glib::variant::ObjectPath::try_from(MENU_PATH)
                                .unwrap()
                                .to_variant(),
                            "ItemIsMenu" => false.to_variant(),
                            "ToolTip" => build_tooltip_variant(snap),
                            _ => "".to_variant(),
                        }
                    })
                    .build()
                    .ok()
            } else {
                None
            }
        } else {
            None
        };

        // Register /MenuBar (com.canonical.dbusmenu)
        let menu_reg = if let Ok(node) = gio::DBusNodeInfo::for_xml(DBUSMENU_XML) {
            if let Some(iface) = node.lookup_interface("com.canonical.dbusmenu") {
                let st_call = inner.clone();
                let cmd_call = on_cmd.clone();
                let st_prop = inner.clone();
                conn.register_object(MENU_PATH, &iface)
                    .method_call(move |_conn, _sender, _path, _iface, method, params, inv| {
                        match method {
                            "GetLayout" => {
                                let parent_id: i32 = params.child_value(0).get().unwrap_or(0);
                                let guard = st_call.borrow();
                                let rev = guard.revision;
                                let layout = build_menu_layout(&guard.snapshot, parent_id);
                                let out = Variant::tuple_from_iter([rev.to_variant(), layout]);
                                inv.return_value(Some(&out));
                            }
                            "GetGroupProperties" => {
                                let ids: Vec<i32> =
                                    params.child_value(0).get().unwrap_or_default();
                                let guard = st_call.borrow();
                                let items = build_group_properties(&guard.snapshot, &ids);
                                let out = Variant::tuple_from_iter([items]);
                                inv.return_value(Some(&out));
                            }
                            "GetProperty" => {
                                let id: i32 = params.child_value(0).get().unwrap_or(0);
                                let name: String = params.child_value(1).get().unwrap_or_default();
                                let guard = st_call.borrow();
                                let props = item_properties(&guard.snapshot, id);
                                let val = props
                                    .get(name.as_str())
                                    .cloned()
                                    .unwrap_or_else(|| "".to_variant());
                                let out = Variant::tuple_from_iter([val.to_variant()]);
                                inv.return_value(Some(&out));
                            }
                            "Event" => {
                                let id: i32 = params.child_value(0).get().unwrap_or(0);
                                let ev_id: String =
                                    params.child_value(1).get().unwrap_or_default();
                                if ev_id == "clicked" {
                                    handle_menu_click(&st_call.borrow().snapshot, id, &cmd_call);
                                }
                                inv.return_value(None);
                            }
                            "EventGroup" => {
                                let empty_errs = Vec::<i32>::new().to_variant();
                                let out = Variant::tuple_from_iter([empty_errs]);
                                inv.return_value(Some(&out));
                            }
                            "AboutToShow" => {
                                let out = Variant::tuple_from_iter([false.to_variant()]);
                                inv.return_value(Some(&out));
                            }
                            "AboutToShowGroup" => {
                                let empty = Vec::<i32>::new().to_variant();
                                let out = Variant::tuple_from_iter([empty.clone(), empty]);
                                inv.return_value(Some(&out));
                            }
                            _ => inv.return_value(None),
                        }
                    })
                    .property(move |_conn, _sender, _path, _iface, prop| {
                        let guard = st_prop.borrow();
                        match prop {
                            "Version" => 3u32.to_variant(),
                            "TextDirection" => {
                                (if guard.snapshot.rtl { "rtl" } else { "ltr" }).to_variant()
                            }
                            "Status" => "normal".to_variant(),
                            "IconThemePath" => Vec::<String>::new().to_variant(),
                            _ => "".to_variant(),
                        }
                    })
                    .build()
                    .ok()
            } else {
                None
            }
        } else {
            None
        };

        // Own well-known StatusNotifierItem name
        let bn_acq = bus_name.clone();
        let owner_id = gio::bus_own_name_on_connection(
            &conn,
            &bus_name,
            gio::BusNameOwnerFlags::NONE,
            move |c, _| {
                register_with_watcher(&c, &bn_acq);
            },
            |_, _| {},
        );

        // Watch StatusNotifierWatcher so if Waybar/Quickshell/Plasma restarts, we re-register automatically!
        let inner_watch = inner.clone();
        let watcher_id = gio::bus_watch_name_on_connection(
            &conn,
            WATCHER_NAME,
            gio::BusNameWatcherFlags::NONE,
            move |c, _, _| {
                let bn = inner_watch.borrow().bus_name.clone();
                inner_watch.borrow_mut().watcher_host_registered = true;
                register_with_watcher(&c, &bn);
            },
            {
                let inner_vanish = inner.clone();
                move |_, _| {
                    inner_vanish.borrow_mut().watcher_host_registered = false;
                }
            },
        );

        {
            let mut g = inner.borrow_mut();
            g.conn = Some(conn);
            g._owner_id = Some(owner_id);
            g._watcher_id = Some(Box::new(watcher_id));
            g._sni_reg = sni_reg;
            g._menu_reg = menu_reg;
        }

        Self { inner }
    }

    pub fn is_host_active(&self) -> bool {
        self.inner.borrow().watcher_host_registered
    }

    pub fn update(&self, snapshot: TraySnapshot) {
        let mut g = self.inner.borrow_mut();
        g.snapshot = snapshot;
        g.revision = g.revision.wrapping_add(1);
        let rev = g.revision;
        if let Some(ref conn) = g.conn {
            let _ = conn.emit_signal(
                None,
                SNI_PATH,
                "org.kde.StatusNotifierItem",
                "NewIcon",
                None,
            );
            let _ = conn.emit_signal(
                None,
                SNI_PATH,
                "org.kde.StatusNotifierItem",
                "NewToolTip",
                None,
            );
            let _ = conn.emit_signal(
                None,
                SNI_PATH,
                "org.kde.StatusNotifierItem",
                "NewStatus",
                Some(&Variant::tuple_from_iter(["Active".to_variant()])),
            );
            let _ = conn.emit_signal(
                None,
                MENU_PATH,
                "com.canonical.dbusmenu",
                "LayoutUpdated",
                Some(&Variant::tuple_from_iter([rev.to_variant(), 0i32.to_variant()])),
            );
        }
    }
}

fn register_with_watcher(conn: &gio::DBusConnection, bus_name: &str) {
    conn.call(
        Some(WATCHER_NAME),
        WATCHER_PATH,
        WATCHER_NAME,
        "RegisterStatusNotifierItem",
        Some(&Variant::tuple_from_iter([bus_name.to_variant()])),
        None,
        gio::DBusCallFlags::NONE,
        3000,
        gio::Cancellable::NONE,
        |_| {},
    );
}

fn icon_for_state(state: ConnectionState) -> &'static str {
    match state {
        ConnectionState::Connected => "network-vpn-symbolic",
        ConnectionState::Connecting => "network-vpn-acquiring-symbolic",
        ConnectionState::LowSpeed | ConnectionState::Reconnecting | ConnectionState::AuthFailed => {
            "network-error-symbolic"
        }
        ConnectionState::Disconnected => "network-vpn-disconnected-symbolic",
    }
}

fn build_tooltip_variant(snap: &TraySnapshot) -> Variant {
    let icon = icon_for_state(snap.state).to_variant();
    let empty_pix = Variant::array_from_iter_with_type(
        VariantTy::new("(iiay)").unwrap(),
        std::iter::empty::<Variant>(),
    );
    let title = "VeloxVPN".to_variant();
    let subtitle = if snap.kill_switch_armed {
        format!("{} · Kill Switch ON", snap.summary_line)
    } else {
        snap.summary_line.clone()
    }
    .to_variant();
    Variant::tuple_from_iter([icon, empty_pix, title, subtitle])
}

fn handle_menu_click(snap: &TraySnapshot, id: i32, on_cmd: &Rc<dyn Fn(TrayCommand)>) {
    match id {
        3 => on_cmd(TrayCommand::ToggleConnect),
        4 => on_cmd(TrayCommand::ToggleWindow),
        99 => on_cmd(TrayCommand::Quit),
        x if x >= 100 => {
            let idx = (x - 100) as usize;
            if let Some(p) = snap.profiles.get(idx) {
                on_cmd(TrayCommand::SelectAndConnect(p.id.clone()));
            }
        }
        _ => {}
    }
}

fn props_to_variant(props: &HashMap<&'static str, Variant>) -> Variant {
    let entries: Vec<Variant> = props
        .iter()
        .map(|(k, v)| DictEntry::new(*k, v.clone()).to_variant())
        .collect();
    Variant::array_from_iter_with_type(VariantTy::new("{sv}").unwrap(), entries)
}

fn item_properties(snap: &TraySnapshot, id: i32) -> HashMap<&'static str, Variant> {
    let mut m: HashMap<&'static str, Variant> = HashMap::new();
    m.insert("visible", true.to_variant());
    match id {
        0 => {
            m.insert("children-display", "submenu".to_variant());
        }
        1 => {
            let header = match (&snap.active_name, snap.kill_switch_armed) {
                (Some(n), true) => format!("VeloxVPN · {n} [Kill Switch]"),
                (Some(n), false) => format!("VeloxVPN · {} ({n})", snap.summary_line),
                (None, _) => format!("VeloxVPN · {}", snap.summary_line),
            };
            m.insert("label", header.to_variant());
            m.insert("enabled", false.to_variant());
        }
        2 | 5 | 90 => {
            m.insert("type", "separator".to_variant());
        }
        3 => {
            let connected_or_busy = !matches!(
                snap.state,
                ConnectionState::Disconnected | ConnectionState::AuthFailed
            );
            let label = if connected_or_busy {
                "Disconnect"
            } else {
                "Connect"
            };
            m.insert("label", label.to_variant());
            m.insert("enabled", (!snap.profiles.is_empty()).to_variant());
            m.insert(
                "icon-name",
                (if connected_or_busy {
                    "network-vpn-disconnected-symbolic"
                } else {
                    "network-vpn-symbolic"
                })
                .to_variant(),
            );
        }
        4 => {
            let label = if snap.window_visible {
                "Hide VeloxVPN"
            } else {
                "Show VeloxVPN"
            };
            m.insert("label", label.to_variant());
            m.insert("enabled", true.to_variant());
        }
        99 => {
            m.insert("label", "Quit VeloxVPN".to_variant());
            m.insert("icon-name", "application-exit-symbolic".to_variant());
            m.insert("enabled", true.to_variant());
        }
        x if x >= 100 => {
            let idx = (x - 100) as usize;
            if let Some(p) = snap.profiles.get(idx) {
                let prefix = if p.is_active {
                    "● "
                } else if p.is_selected {
                    "▸ "
                } else {
                    "  "
                };
                m.insert("label", format!("{prefix}{}", p.name).to_variant());
                m.insert("enabled", true.to_variant());
            }
        }
        _ => {}
    }
    m
}

fn make_menu_node(snap: &TraySnapshot, id: i32, children: Vec<Variant>) -> Variant {
    let props = props_to_variant(&item_properties(snap, id));
    let child_arr = Variant::array_from_iter_with_type(
        VariantTy::VARIANT,
        children.into_iter().map(|c| c.to_variant()),
    );
    Variant::tuple_from_iter([id.to_variant(), props, child_arr])
}

fn build_menu_layout(snap: &TraySnapshot, parent_id: i32) -> Variant {
    if parent_id != 0 {
        return make_menu_node(snap, parent_id, Vec::new());
    }

    let mut children = vec![
        make_menu_node(snap, 1, Vec::new()),
        make_menu_node(snap, 2, Vec::new()),
        make_menu_node(snap, 3, Vec::new()),
        make_menu_node(snap, 4, Vec::new()),
    ];

    if !snap.profiles.is_empty() {
        children.push(make_menu_node(snap, 5, Vec::new()));
        for (i, _p) in snap.profiles.iter().take(12).enumerate() {
            children.push(make_menu_node(snap, 100 + i as i32, Vec::new()));
        }
    }

    children.push(make_menu_node(snap, 90, Vec::new()));
    children.push(make_menu_node(snap, 99, Vec::new()));

    make_menu_node(snap, 0, children)
}

fn build_group_properties(snap: &TraySnapshot, ids: &[i32]) -> Variant {
    let entries: Vec<Variant> = ids
        .iter()
        .map(|&id| {
            let props = props_to_variant(&item_properties(snap, id));
            Variant::tuple_from_iter([id.to_variant(), props])
        })
        .collect();
    Variant::array_from_iter_with_type(VariantTy::new("(ia{sv})").unwrap(), entries)
}
