// SPDX-License-Identifier: GPL-3.0-or-later

//! The keep-awake toggle in the quick settings and its indicator in the
//! top bar (roadmap M12.41; the owner, 2026-12-20 ~22:46), against the
//! testkit's session manager, which GTK asks the shell's inhibition of as
//! it asks every app's (decision 0209): what it holds, and when it lets go.
//!
//! Requirements: M12.41 -- a toggle that turns the screen's blanking and
//! the machine's suspend off and on, its state shown in the top bar while
//! it is on, its inhibition let go on every path; decision 0209 and the
//! rulebook's R23.15 -- one inhibition of the kit's, `KeptAwake` holding
//! IDLE and SUSPEND, held with no window, the person's choice being the
//! session's, and let go by its drop; R10.3 -- an icon Adwaita has not is
//! the shell's own, in its GResource. The oracles are decision 0209's
//! table, the session manager fake's record of what it holds and was
//! asked, and the row's text.

use adw::prelude::*;
use atomos_desktop_kit::inhibit::Reason;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::session::{Ending, Inhibition};
use atomos_shell::quick_settings::QuickSettings;
use atomos_shell::quick_settings_menu::{KEEP_AWAKE, QuickSettingsMenu};
use atomos_shell::{application, resources};
use atomos_shell_model::quick_settings::Item;

use crate::panel::panel;
use crate::quick_settings::{
    activated, followed, laptop, quick_settings_opened, quick_settings_window, session_manager,
};
use crate::{descendants, looks, registered, state, test, texts, until_undrained};

pub(crate) fn keep_awake_tests() -> Vec<Test> {
    vec![
        test(
            "keep_awake::the_toggle_holds_the_screen_on_and_the_machine_awake_while_it_is_on",
            the_toggle_holds_the_screen_on_and_the_machine_awake_while_it_is_on,
        ),
        test(
            "keep_awake::the_hold_is_let_go_as_it_is_turned_off_and_as_its_view_model_ends",
            the_hold_is_let_go_as_it_is_turned_off_and_as_its_view_model_ends,
        ),
        test(
            "keep_awake::without_a_registered_application_nothing_is_held_and_it_shows_off",
            without_a_registered_application_nothing_is_held_and_it_shows_off,
        ),
        test(
            "keep_awake::a_focused_toggle_is_turned_on_and_off_as_its_key_activates_it",
            a_focused_toggle_is_turned_on_and_off_as_its_key_activates_it,
        ),
        test(
            "keep_awake::the_shell_s_own_icons_are_in_the_icon_theme",
            the_shell_s_own_icons_are_in_the_icon_theme,
        ),
    ]
}

/// The inhibition the shell asks the session for while it keeps awake:
/// decision 0209's `KeptAwake`, in the shell's name, saying why in the
/// person's language.
fn kept_awake() -> Inhibition {
    Inhibition {
        application: application::IDENTIFIER.word().to_owned(),
        why: "Keep awake turned on in the System menu".to_owned(),
        flags: Reason::KeptAwake.flags().bits(),
    }
}

/// The keep-awake toggle of `menu`.
fn toggle_of(menu: &QuickSettingsMenu) -> gtk::ToggleButton {
    descendants(menu.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::ToggleButton>().ok())
        .find(|toggle| toggle.action_name().as_deref() == Some(KEEP_AWAKE))
        .unwrap_or_else(|| panic!("no keep-awake toggle"))
}

fn the_toggle_holds_the_screen_on_and_the_machine_awake_while_it_is_on() {
    // Technique: state transition (off, on, asked on again, off). Oracle:
    // decision 0209's table -- KeptAwake holds IDLE and SUSPEND -- read
    // back from the session manager; the row: the toggle in the quick
    // settings, its state in the top bar while it is on.
    let owners = laptop();
    let session = &owners.session;
    let (state, _) = state();
    let model = followed(&state);
    let (panel, _, _) = panel(&state);
    let indicator = panel.keep_awake_indicator();
    // The popover's menu, which the person's click opens, and the same
    // menu in a window of its own, drawn: a headless display maps a popup
    // only on a person's input.
    let menu = quick_settings_opened(&panel);
    let (window, shown) = quick_settings_window(&model, &state);
    // Off: the toggle alone in its row, Do Not Disturb not shown while no
    // image lays its daemon (R21.9), nothing held, no indicator.
    assert_eq!(
        menu.laid(),
        [
            vec![Item::System],
            vec![Item::Output],
            vec![Item::Brightness],
            vec![Item::KeepAwake]
        ]
    );
    let toggle = toggle_of(&shown);
    assert_eq!(texts(&toggle), ["Keep Awake"]);
    let icon = descendants(toggle.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::Image>().ok())
        .and_then(|image| image.icon_name());
    assert_eq!(icon.as_deref(), Some(resources::KEEP_AWAKE), "the cup");
    assert!(!model.keep_awake() && !menu.keep_awake() && !toggle.is_active());
    assert!(!indicator.is_visible(), "no indicator while it is off");
    assert_eq!(session.held(), Vec::<Inhibition>::new());
    // On, from the popover's menu: one inhibition held, the toggle on in
    // every menu, the indicator shown.
    activated(&menu, KEEP_AWAKE);
    assert!(model.keep_awake() && menu.keep_awake() && shown.keep_awake());
    assert!(toggle_of(&menu).is_active() && toggle.is_active());
    assert_eq!(session.held(), [kept_awake()]);
    assert!(indicator.is_visible(), "the indicator shown while it is on");
    assert_eq!(
        indicator.icon_name().as_deref(),
        Some(resources::KEEP_AWAKE)
    );
    assert_eq!(
        indicator.tooltip_text().as_deref(),
        Some("Keep Awake is on")
    );
    looks(&panel, "panel-keep-awake");
    looks(&window, "quick-settings-keep-awake");
    // Asked on again -- a binding handing the value back -- nothing more
    // is asked of the session.
    let asked = session.inhibited().len();
    model.ask_keep_awake(true);
    assert_eq!(session.inhibited().len(), asked);
    // Off: let go, the toggle off, the indicator gone.
    activated(&menu, KEEP_AWAKE);
    assert!(!model.keep_awake() && !menu.keep_awake() && !shown.keep_awake());
    assert!(!toggle.is_active());
    until_undrained("the session lets it go", || session.held().is_empty());
    assert_eq!(session.uninhibited(), [session.cookie()]);
    assert!(!indicator.is_visible(), "the indicator gone with it");
    window.destroy();
    panel.destroy();
    drop(owners);
}

fn the_hold_is_let_go_as_it_is_turned_off_and_as_its_view_model_ends() {
    // Technique: state transition over the ways out of the process --
    // turned off is the test above's --: another application named, and
    // the ViewModel's end, which is the component's; the same application
    // named again is no way out. The process's own end -- the shell's
    // restart, the session's end -- closes its connection, which the
    // session manager's tests and the desktop's QEMU test hold. Oracle:
    // decision 0209, "let go by its drop on every path", read back from
    // the session manager; `set_application`'s documentation.
    let session = session_manager(Ending::Unserved);
    let model = QuickSettings::new();
    model.set_application(&registered());
    model.ask_keep_awake(true);
    assert_eq!(session.held(), [kept_awake()]);
    // The same application named again -- a second caller, a second panel
    // -- keeps what it holds.
    model.set_application(&registered());
    assert!(model.keep_awake(), "kept as the same application is named");
    assert_eq!(session.held(), [kept_awake()]);
    assert_eq!(session.uninhibited(), Vec::<u32>::new());
    // Another application named: what was held in the first is let go.
    let other = adw::Application::builder()
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    model.set_application(&other);
    assert!(!model.keep_awake());
    until_undrained("let go as another application was named", || {
        session.held().is_empty()
    });
    // The ViewModel's end while it holds.
    model.set_application(&registered());
    model.ask_keep_awake(true);
    assert_eq!(session.held(), [kept_awake()]);
    drop(model);
    until_undrained("let go at the ViewModel's end", || {
        session.held().is_empty()
    });
    assert_eq!(session.inhibited().len(), 2, "held twice");
    assert_eq!(session.uninhibited().len(), 2, "each let go");
}

fn without_a_registered_application_nothing_is_held_and_it_shows_off() {
    // Technique: partition (no application named; one not registered).
    // Oracle: the function's documentation -- nothing held, it shows off
    // -- and the session manager asked nothing.
    let session = session_manager(Ending::Unserved);
    let model = QuickSettings::new();
    let (state, _) = state();
    let (window, menu) = quick_settings_window(&model, &state);
    let toggle = toggle_of(&menu);
    activated(&menu, KEEP_AWAKE);
    assert!(!model.keep_awake() && !menu.keep_awake() && !toggle.is_active());
    let unregistered = adw::Application::builder()
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    model.set_application(&unregistered);
    model.ask_keep_awake(true);
    assert!(
        !model.keep_awake(),
        "an application not registered holds nothing"
    );
    assert_eq!(session.inhibited(), Vec::<Inhibition>::new());
    window.destroy();
}

fn a_focused_toggle_is_turned_on_and_off_as_its_key_activates_it() {
    // Technique: state transition by the keyboard alone. Oracle: the
    // rulebook's R11 -- every control reached and run by its key -- and
    // the session manager's record.
    let session = session_manager(Ending::Unserved);
    let (state, _) = state();
    let model = state.quick_settings();
    let (panel, _, _) = panel(&state);
    let (window, menu) = quick_settings_window(&model, &state);
    let toggle = toggle_of(&menu);
    assert!(toggle.grab_focus(), "the toggle takes the focus");
    assert!(toggle.activate(), "Enter or Space runs it");
    until_undrained("kept awake by its key", || model.keep_awake());
    assert!(toggle.is_active());
    assert_eq!(session.held(), [kept_awake()]);
    assert!(toggle.activate());
    until_undrained("let go by its key", || !model.keep_awake());
    until_undrained("the session lets it go", || session.held().is_empty());
    window.destroy();
    panel.destroy();
}

fn the_shell_s_own_icons_are_in_the_icon_theme() {
    // Technique: partition (registered, not registered). Oracle: R10.3 --
    // the shell's own icon found by its name in the display's theme --
    // and `own_icons`' documentation.
    let _application = registered();
    let display = gtk::gdk::Display::default().unwrap_or_else(|| panic!("no display"));
    assert!(gtk::IconTheme::for_display(&display).has_icon(resources::KEEP_AWAKE));
    // Not registered: said to the journal, and the shell goes on.
    application::own_icons(Err(glib::Error::new(
        gio::ResourceError::Internal,
        "not a resource",
    )));
    application::own_icons(resources::register());
    assert!(
        gtk::IconTheme::for_display(&display)
            .resource_path()
            .iter()
            .any(|path| path.as_str() == resources::ICONS),
        "the resource's icons are looked up in the theme"
    );
}
