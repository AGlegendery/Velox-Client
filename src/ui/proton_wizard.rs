//! Multi-step native Libadwaita ProtonVPN Account Login Wizard:
//! Step 1: SRP-6a Sign-In (Username/Email + Password + Protocol + optional API Proxy)
//! Step 2 (conditional): 6-digit TOTP 2FA verification
//! Step 3: Detected Plan (Free vs Plus/Pro) & immediate Update & Scan CTA

use gtk4::glib;
use gtk4::prelude::*;
use gtk4::{
    Align, Box as GtkBox, Button, Image, Label, Orientation, ScrolledWindow, Spinner, Stack,
    StackTransitionType, StringList,
};
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::i18n::{pango_escape, strings, Lang};
use crate::proton::api::{
    lab_demo_proton_account, login_proton, verify_proton_2fa, PendingTwoFa, ProtonLoginOutcome,
    ProtonSessionSecrets,
};
use crate::storage::state::{ProtonAccountMeta, ProtonProtocolPref};
use crate::vpn::scanner::recommended_worker_count;

#[derive(Debug, Clone)]
pub struct ProtonWizardResult {
    pub account: ProtonAccountMeta,
    pub secrets: ProtonSessionSecrets,
    pub start_scan_now: bool,
    pub force_iran_ipv6_filter: bool,
}

pub fn show_proton_wizard<F>(
    parent: &adw::ApplicationWindow,
    lang: Lang,
    existing_account: Option<&ProtonAccountMeta>,
    lab_mode: bool,
    on_complete: F,
) where
    F: Fn(ProtonWizardResult) + 'static,
{
    let s = strings(lang);
    let dialog = adw::Dialog::builder()
        .title(s.proton_wiz_title)
        .content_width(510)
        .content_height(560)
        .build();

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());

    let stack = Stack::new();
    stack.set_transition_type(StackTransitionType::SlideLeftRight);
    stack.set_transition_duration(220);

    let pending_2fa: Rc<RefCell<Option<PendingTwoFa>>> = Rc::new(RefCell::new(None));
    let auth_result: Rc<RefCell<Option<(ProtonAccountMeta, ProtonSessionSecrets)>>> =
        Rc::new(RefCell::new(None));
    let on_complete_rc: Rc<dyn Fn(ProtonWizardResult)> = Rc::new(on_complete);

    // =========================================================================
    // STEP 1: SIGN IN (SRP-6a)
    // =========================================================================
    let page1 = GtkBox::new(Orientation::Vertical, 14);
    page1.set_margin_top(16);
    page1.set_margin_bottom(20);
    page1.set_margin_start(22);
    page1.set_margin_end(22);

    let head1 = GtkBox::new(Orientation::Horizontal, 12);
    head1.set_valign(Align::Center);
    let shield_icon = Image::from_icon_name("security-high-symbolic");
    shield_icon.set_pixel_size(34);
    let head1_text = GtkBox::new(Orientation::Vertical, 3);
    let h1_title = Label::new(Some(s.proton_wiz_heading));
    h1_title.set_halign(Align::Start);
    h1_title.set_xalign(0.0);
    h1_title.add_css_class("title-2");
    let h1_sub = Label::new(Some(s.proton_wiz_subtitle));
    h1_sub.set_halign(Align::Start);
    h1_sub.set_xalign(0.0);
    h1_sub.set_wrap(true);
    h1_sub.add_css_class("caption");
    h1_sub.add_css_class("velox-muted");
    head1_text.append(&h1_title);
    head1_text.append(&h1_sub);
    head1.append(&shield_icon);
    head1.append(&head1_text);
    page1.append(&head1);

    let form_group = adw::PreferencesGroup::new();

    let user_entry = adw::EntryRow::builder()
        .title(&pango_escape(s.proton_wiz_username))
        .build();
    if let Some(acc) = existing_account {
        if !acc.is_lab_demo {
            user_entry.set_text(&acc.username);
        }
    }

    let pass_entry = adw::PasswordEntryRow::builder()
        .title(&pango_escape(s.proton_wiz_password))
        .build();

    let proto_items = StringList::new(&[
        s.proton_wiz_proto_wg,
        s.proton_wiz_proto_ovpn_udp,
        s.proton_wiz_proto_ovpn_tcp,
    ]);
    let proto_row = adw::ComboRow::builder()
        .title(&pango_escape(s.proton_wiz_protocol))
        .model(&proto_items)
        .selected(match existing_account.map(|a| a.protocol_pref) {
            Some(ProtonProtocolPref::OpenVpnUdp) => 1,
            Some(ProtonProtocolPref::OpenVpnTcp) => 2,
            _ => 0,
        })
        .build();

    let proxy_entry = adw::EntryRow::builder()
        .title(&pango_escape(s.proton_wiz_proxy_label))
        .build();
    if let Some(proxy) = existing_account.and_then(|a| a.proxy_url.as_deref()) {
        proxy_entry.set_text(proxy);
    }

    form_group.add(&user_entry);
    form_group.add(&pass_entry);
    form_group.add(&proto_row);
    form_group.add(&proxy_entry);
    page1.append(&form_group);

    let proxy_hint = Label::new(Some(s.proton_wiz_proxy_hint));
    proxy_hint.set_halign(Align::Start);
    proxy_hint.set_xalign(0.0);
    proxy_hint.set_wrap(true);
    proxy_hint.add_css_class("caption");
    proxy_hint.add_css_class("velox-muted");
    page1.append(&proxy_hint);

    let err1_banner = Label::new(None);
    err1_banner.set_halign(Align::Fill);
    err1_banner.set_xalign(0.0);
    err1_banner.set_wrap(true);
    err1_banner.set_visible(false);
    page1.append(&err1_banner);

    // Optional Lab Mode quick demo buttons (strictly hidden during normal use!)
    if lab_mode {
        let lab_row = GtkBox::new(Orientation::Horizontal, 8);
        let btn_lab_free = Button::with_label("Lab Demo · Free Plan");
        btn_lab_free.add_css_class("pill");
        let btn_lab_pro = Button::with_label("Lab Demo · Plus/Pro Plan");
        btn_lab_pro.add_css_class("pill");
        lab_row.append(&btn_lab_free);
        lab_row.append(&btn_lab_pro);
        page1.append(&lab_row);

        let auth_res_f = auth_result.clone();
        let stack_f = stack.clone();
        let dlg_f = dialog.clone();
        let on_comp_f = on_complete_rc.clone();
        btn_lab_free.connect_clicked(move |_| {
            let (acc, sec) = lab_demo_proton_account(false);
            *auth_res_f.borrow_mut() = Some((acc.clone(), sec.clone()));
            let _ = stack_f;
            on_comp_f(ProtonWizardResult {
                account: acc,
                secrets: sec,
                start_scan_now: true,
                force_iran_ipv6_filter: true,
            });
            dlg_f.close();
        });

        let auth_res_p = auth_result.clone();
        let dlg_p = dialog.clone();
        let on_comp_p = on_complete_rc.clone();
        btn_lab_pro.connect_clicked(move |_| {
            let (acc, sec) = lab_demo_proton_account(true);
            *auth_res_p.borrow_mut() = Some((acc.clone(), sec.clone()));
            on_comp_p(ProtonWizardResult {
                account: acc,
                secrets: sec,
                start_scan_now: true,
                force_iran_ipv6_filter: true,
            });
            dlg_p.close();
        });
    }

    let spinner1 = Spinner::new();
    spinner1.set_visible(false);
    let actions1 = GtkBox::new(Orientation::Horizontal, 10);
    actions1.set_halign(Align::End);
    actions1.set_valign(Align::End);
    actions1.set_vexpand(true);
    let cancel1_btn = Button::with_label(s.cancel);
    cancel1_btn.add_css_class("pill");
    let signin_btn = Button::with_label(s.proton_wiz_signin_btn);
    signin_btn.add_css_class("suggested-action");
    signin_btn.add_css_class("pill");
    actions1.append(&spinner1);
    actions1.append(&cancel1_btn);
    actions1.append(&signin_btn);
    page1.append(&actions1);

    let scroll1 = ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .child(&page1)
        .build();
    stack.add_named(&scroll1, Some("login"));

    // =========================================================================
    // STEP 2: TWO-FACTOR AUTHENTICATION (CONDITIONAL)
    // =========================================================================
    let page2 = GtkBox::new(Orientation::Vertical, 16);
    page2.set_margin_top(20);
    page2.set_margin_bottom(20);
    page2.set_margin_start(22);
    page2.set_margin_end(22);

    let h2_title = Label::new(Some(s.proton_wiz_2fa_heading));
    h2_title.set_halign(Align::Start);
    h2_title.set_xalign(0.0);
    h2_title.add_css_class("title-2");
    let h2_sub = Label::new(Some(s.proton_wiz_2fa_subtitle));
    h2_sub.set_halign(Align::Start);
    h2_sub.set_xalign(0.0);
    h2_sub.set_wrap(true);
    h2_sub.add_css_class("velox-muted");
    page2.append(&h2_title);
    page2.append(&h2_sub);

    let grp2 = adw::PreferencesGroup::new();
    let code_entry = adw::EntryRow::builder()
        .title(&pango_escape(s.proton_wiz_2fa_code))
        .build();
    grp2.add(&code_entry);
    page2.append(&grp2);

    let err2_banner = Label::new(None);
    err2_banner.set_halign(Align::Fill);
    err2_banner.set_xalign(0.0);
    err2_banner.set_wrap(true);
    err2_banner.set_visible(false);
    page2.append(&err2_banner);

    let spinner2 = Spinner::new();
    spinner2.set_visible(false);
    let actions2 = GtkBox::new(Orientation::Horizontal, 10);
    actions2.set_halign(Align::End);
    actions2.set_valign(Align::End);
    actions2.set_vexpand(true);
    let back2_btn = Button::with_label(s.proton_wiz_back_btn);
    back2_btn.add_css_class("pill");
    let verify2_btn = Button::with_label(s.proton_wiz_2fa_verify_btn);
    verify2_btn.add_css_class("suggested-action");
    verify2_btn.add_css_class("pill");
    actions2.append(&spinner2);
    actions2.append(&back2_btn);
    actions2.append(&verify2_btn);
    page2.append(&actions2);

    stack.add_named(&page2, Some("twofa"));

    // =========================================================================
    // STEP 3: AUTHENTICATED PLAN SUMMARY & SCAN LAUNCH
    // =========================================================================
    let page3 = GtkBox::new(Orientation::Vertical, 16);
    page3.set_margin_top(20);
    page3.set_margin_bottom(20);
    page3.set_margin_start(22);
    page3.set_margin_end(22);

    let ready_head = GtkBox::new(Orientation::Horizontal, 12);
    let ok_icon = Image::from_icon_name("emblem-ok-symbolic");
    ok_icon.set_pixel_size(34);
    let ready_text_col = GtkBox::new(Orientation::Vertical, 2);
    let h3_title = Label::new(Some(s.proton_wiz_ready_heading));
    h3_title.set_halign(Align::Start);
    h3_title.set_xalign(0.0);
    h3_title.add_css_class("title-2");
    let ready_user_lbl = Label::new(None);
    ready_user_lbl.set_halign(Align::Start);
    ready_user_lbl.set_xalign(0.0);
    ready_user_lbl.add_css_class("velox-mono");
    ready_user_lbl.add_css_class("velox-muted");
    ready_text_col.append(&h3_title);
    ready_text_col.append(&ready_user_lbl);
    ready_head.append(&ok_icon);
    ready_head.append(&ready_text_col);
    page3.append(&ready_head);

    let summary_group = adw::PreferencesGroup::new();
    let row_plan = adw::ActionRow::builder()
        .title(&pango_escape(s.proton_wiz_plan_row))
        .build();
    let row_access = adw::ActionRow::builder()
        .title(&pango_escape(s.proton_wiz_access_row))
        .build();
    let workers_now = recommended_worker_count();
    let row_workers = adw::ActionRow::builder()
        .title(&pango_escape(s.proton_wiz_workers_row))
        .subtitle(&pango_escape(
            &s.proton_scan_workers_fmt
                .replace("{w}", &workers_now.to_string()),
        ))
        .build();
    let row_force_ipv6 = adw::SwitchRow::builder()
        .title(&pango_escape(s.proton_ipv6_toggle_label))
        .subtitle(&pango_escape(s.proton_ipv6_toggle_sub))
        .active(false)
        .build();
    summary_group.add(&row_plan);
    summary_group.add(&row_access);
    summary_group.add(&row_workers);
    summary_group.add(&row_force_ipv6);
    page3.append(&summary_group);

    let actions3 = GtkBox::new(Orientation::Horizontal, 10);
    actions3.set_halign(Align::End);
    actions3.set_valign(Align::End);
    actions3.set_vexpand(true);
    let done3_btn = Button::with_label(s.proton_wiz_done_btn);
    done3_btn.add_css_class("pill");
    let scan_now_btn = Button::with_label(s.proton_wiz_scan_now_btn);
    scan_now_btn.add_css_class("suggested-action");
    scan_now_btn.add_css_class("pill");
    actions3.append(&done3_btn);
    actions3.append(&scan_now_btn);
    page3.append(&actions3);

    stack.add_named(&page3, Some("ready"));
    stack.set_visible_child_name("login");

    toolbar.set_content(Some(&stack));
    dialog.set_child(Some(&toolbar));

    // Helper to transition to Step 3 with detected plan metadata
    let show_ready_step = {
        let stack_r = stack.clone();
        let auth_res_r = auth_result.clone();
        let ready_user_r = ready_user_lbl.clone();
        let row_plan_r = row_plan.clone();
        let row_access_r = row_access.clone();
        let tier_free = s.proton_tier_free_label;
        let tier_pro = s.proton_tier_pro_label;
        Rc::new(move |acc: ProtonAccountMeta, sec: ProtonSessionSecrets| {
            ready_user_r.set_text(&acc.username);
            row_plan_r.set_subtitle(&pango_escape(&acc.plan_title));
            let access_str = if acc.max_tier == 0 { tier_free } else { tier_pro };
            row_access_r.set_subtitle(&pango_escape(access_str));
            *auth_res_r.borrow_mut() = Some((acc, sec));
            stack_r.set_visible_child_name("ready");
        })
    };

    // Cancel Step 1
    {
        let dlg = dialog.clone();
        cancel1_btn.connect_clicked(move |_| {
            dlg.close();
        });
    }

    // Back from Step 2 -> Step 1
    {
        let stack_b = stack.clone();
        back2_btn.connect_clicked(move |_| {
            stack_b.set_visible_child_name("login");
        });
    }

    // Submit Step 1 (SRP-6a Login)
    {
        let user_r = user_entry.clone();
        let pass_r = pass_entry.clone();
        let proto_r = proto_row.clone();
        let proxy_r = proxy_entry.clone();
        let err_r = err1_banner.clone();
        let spin_r = spinner1.clone();
        let btn_r = signin_btn.clone();
        let stack_r = stack.clone();
        let pend_r = pending_2fa.clone();
        let show_ready = show_ready_step.clone();
        let code_r = code_entry.clone();
        let signing_txt = s.proton_wiz_signing_in;
        let signin_txt = s.proton_wiz_signin_btn;
        let hv_notice = s.proton_wiz_hv_notice;

        signin_btn.connect_clicked(move |_| {
            let username = user_r.text().to_string();
            let password = pass_r.text().to_string();
            let proxy = proxy_r.text().to_string();
            let proto = match proto_r.selected() {
                1 => ProtonProtocolPref::OpenVpnUdp,
                2 => ProtonProtocolPref::OpenVpnTcp,
                _ => ProtonProtocolPref::WireGuard,
            };

            err_r.set_visible(false);
            err_r.remove_css_class("velox-banner-error");
            err_r.remove_css_class("velox-banner-warn");
            btn_r.set_sensitive(false);
            btn_r.set_label(signing_txt);
            spin_r.set_visible(true);
            spin_r.start();

            let (tx, rx) = mpsc::channel::<ProtonLoginOutcome>();
            thread::spawn(move || {
                let proxy_opt = if proxy.trim().is_empty() {
                    None
                } else {
                    Some(proxy.trim())
                };
                let outcome = login_proton(&username, &password, proto, proxy_opt);
                let _ = tx.send(outcome);
            });

            let err2 = err_r.clone();
            let spin2 = spin_r.clone();
            let btn2 = btn_r.clone();
            let stack2 = stack_r.clone();
            let pend2 = pend_r.clone();
            let ready2 = show_ready.clone();
            let code2 = code_r.clone();

            glib::timeout_add_local(Duration::from_millis(75), move || match rx.try_recv() {
                Ok(outcome) => {
                    spin2.stop();
                    spin2.set_visible(false);
                    btn2.set_sensitive(true);
                    btn2.set_label(signin_txt);

                    match outcome {
                        ProtonLoginOutcome::Authenticated { account, secrets } => {
                            ready2(account, secrets);
                        }
                        ProtonLoginOutcome::NeedsTwoFa(pend) => {
                            *pend2.borrow_mut() = Some(pend);
                            code2.set_text("");
                            stack2.set_visible_child_name("twofa");
                            code2.grab_focus();
                        }
                        ProtonLoginOutcome::HumanVerificationRequired { methods, message } => {
                            err2.add_css_class("velox-banner-warn");
                            let suffix = if methods.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", methods.join(", "))
                            };
                            err2.set_text(&format!("{hv_notice}\n\n{message}{suffix}"));
                            err2.set_visible(true);
                        }
                        ProtonLoginOutcome::InvalidCredentials(msg)
                        | ProtonLoginOutcome::NetworkError(msg) => {
                            err2.add_css_class("velox-banner-error");
                            err2.set_text(&msg);
                            err2.set_visible(true);
                        }
                    }
                    glib::ControlFlow::Break
                }
                Err(mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    spin2.stop();
                    spin2.set_visible(false);
                    btn2.set_sensitive(true);
                    btn2.set_label(signin_txt);
                    glib::ControlFlow::Break
                }
            });
        });
    }

    // Submit Step 2 (TOTP 2FA)
    {
        let code_r = code_entry.clone();
        let pend_r = pending_2fa.clone();
        let err_r = err2_banner.clone();
        let spin_r = spinner2.clone();
        let btn_r = verify2_btn.clone();
        let show_ready = show_ready_step.clone();
        let hv_notice = s.proton_wiz_hv_notice;

        verify2_btn.connect_clicked(move |_| {
            let Some(pend) = pend_r.borrow().clone() else {
                return;
            };
            let code = code_r.text().to_string();
            err_r.set_visible(false);
            err_r.remove_css_class("velox-banner-error");
            err_r.remove_css_class("velox-banner-warn");
            btn_r.set_sensitive(false);
            spin_r.set_visible(true);
            spin_r.start();

            let (tx, rx) = mpsc::channel::<ProtonLoginOutcome>();
            thread::spawn(move || {
                let res = verify_proton_2fa(&pend, &code);
                let _ = tx.send(res);
            });

            let err2 = err_r.clone();
            let spin2 = spin_r.clone();
            let btn2 = btn_r.clone();
            let ready2 = show_ready.clone();
            glib::timeout_add_local(Duration::from_millis(75), move || match rx.try_recv() {
                Ok(outcome) => {
                    spin2.stop();
                    spin2.set_visible(false);
                    btn2.set_sensitive(true);
                    match outcome {
                        ProtonLoginOutcome::Authenticated { account, secrets } => {
                            ready2(account, secrets);
                        }
                        ProtonLoginOutcome::HumanVerificationRequired { message, .. } => {
                            err2.add_css_class("velox-banner-warn");
                            err2.set_text(&format!("{hv_notice}\n\n{message}"));
                            err2.set_visible(true);
                        }
                        ProtonLoginOutcome::InvalidCredentials(msg)
                        | ProtonLoginOutcome::NetworkError(msg) => {
                            err2.add_css_class("velox-banner-error");
                            err2.set_text(&msg);
                            err2.set_visible(true);
                        }
                        ProtonLoginOutcome::NeedsTwoFa(_) => {
                            err2.add_css_class("velox-banner-error");
                            err2.set_text("2FA verification still required.");
                            err2.set_visible(true);
                        }
                    }
                    glib::ControlFlow::Break
                }
                Err(mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    spin2.stop();
                    spin2.set_visible(false);
                    btn2.set_sensitive(true);
                    glib::ControlFlow::Break
                }
            });
        });
    }

    // Step 3 Buttons: Done vs Update & Scan Now
    {
        let auth_r = auth_result.clone();
        let force_v6 = row_force_ipv6.clone();
        let on_comp = on_complete_rc.clone();
        let dlg = dialog.clone();
        done3_btn.connect_clicked(move |_| {
            if let Some((acc, sec)) = auth_r.borrow().clone() {
                on_comp(ProtonWizardResult {
                    account: acc,
                    secrets: sec,
                    start_scan_now: false,
                    force_iran_ipv6_filter: force_v6.is_active(),
                });
            }
            dlg.close();
        });
    }
    {
        let auth_r = auth_result.clone();
        let force_v6 = row_force_ipv6.clone();
        let on_comp = on_complete_rc.clone();
        let dlg = dialog.clone();
        scan_now_btn.connect_clicked(move |_| {
            if let Some((acc, sec)) = auth_r.borrow().clone() {
                on_comp(ProtonWizardResult {
                    account: acc,
                    secrets: sec,
                    start_scan_now: true,
                    force_iran_ipv6_filter: force_v6.is_active(),
                });
            }
            dlg.close();
        });
    }

    dialog.present(Some(parent));
    user_entry.grab_focus();
}
