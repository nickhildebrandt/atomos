// SPDX-License-Identifier: GPL-3.0-or-later

//! The window as a person and a screen reader meet it: its four faces and
//! their switching, the header's button, the keys, the styles and the
//! languages, and the settings it keeps of itself.

use std::path::Path;
use std::time::Duration;

use adw::prelude::*;
use atomos_clocks::application;
use atomos_clocks::keys;
use atomos_clocks::panel::Panel;
use atomos_clocks::settings::keys as setting;
use atomos_clocks::window::Window;
use atomos_clocks_model::timer::Timer;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, picture, translations};

use crate::{
    MINUTE, TENTH, act, clock, descendants, fresh_settings, golden, key_pressed, looks, registered,
    said, scratch, settled, test, toasted, until, window, window_with,
};

/// How long the tests wait for a window's size to be written: past the
/// window's own half second.
const SETTLING: Duration = TENTH.saturating_mul(6);

/// The places of the pictures' world clocks.
const PLACES: [&str; 3] = ["DE/Berlin/Berlin", "JP/Tokyo", "IS/Reykjav\u{ed}k"];

/// The tests of the window.
pub(crate) fn face_tests() -> Vec<Test> {
    vec![
        test("every_face_is_drawn_and_named", every_face),
        test(
            "the_keyboard_reaches_every_control_of_every_face",
            keyboard_walk,
        ),
        test("the_faces_are_switched_and_the_face_kept", faces_switched),
        test("the_header_offers_what_the_face_adds", header),
        test(
            "escape_is_the_face_s_and_leaves_only_the_standalone_page",
            escape,
        ),
        test("the_window_s_size_and_state_are_kept", size_kept),
        test("the_clock_format_follows_the_desktop", clock_format),
        test("the_dark_style_is_drawn", dark),
        test("the_high_contrast_style_is_drawn_bold", high_contrast),
        test("the_window_speaks_german", german),
        test("the_shortcuts_dialog_lists_every_key_set", shortcuts),
        test("no_key_of_the_system_is_taken", reserved_keys),
        test("the_mirrored_enumeration_is_the_schema_s", enumerations),
        test("the_manual_that_cannot_open_is_said", manual),
        test("an_active_window_withdraws_the_notifications", withdrawn),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
        Test::ignored(
            "the_compiled_resource_is_glib_s",
            "an oracle: needs glib-compile-resources and xmllint, and the mechanism stage runs it",
            compiled_resource,
        ),
    ]
}

/// The settings with the pictures' world clocks.
fn with_clocks(face: &str) -> gio::Settings {
    let settings = fresh_settings();
    settings
        .set_strv(setting::WORLD_CLOCKS, PLACES)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settings
        .set_string(setting::PANEL, face)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settings
}

/// Every face, empty: its picture and its tree, and no control unnamed.
fn every_face() {
    for face in Panel::ALL {
        let window = window(face.word());
        assert_eq!(window.panel(), face);
        assert_eq!(window.page(), "main");
        assert_eq!(window.title().as_deref(), Some("Clocks"));
        looks(&window, face.word());
        window.destroy();
    }
}

/// Whether a widget is a control a person acts on, shown and enabled.
fn is_control(widget: &gtk::Widget) -> bool {
    accessibility::CONTROLS.contains(&widget.accessible_role())
        && widget.is_visible()
        && widget.is_sensitive()
        && widget.is_child_visible()
        && widget.is_focusable()
        && widget.can_focus()
}

/// The controls under a widget, shown and enabled.
fn controls(root: &gtk::Widget, found: &mut Vec<gtk::Widget>) {
    if !root.is_visible() || !root.is_child_visible() {
        return;
    }
    if is_control(root) && root.is_mapped() {
        found.push(root.clone());
    }
    let mut child = root.first_child();
    while let Some(widget) = child {
        controls(&widget, found);
        child = widget.next_sibling();
    }
}

/// One press of Tab in the window.
///
/// A list row moves the focus into its own controls only when it reads
/// `has-focus`, which GTK sets in an active window alone; the test's
/// compositor activates none, so Tab would select the same row again. The
/// walk enters such a row as Tab does in an active window.
fn tab(window: &Window) {
    let before = GtkWindowExt::focus(window);
    if !window.child_focus(gtk::DirectionType::TabForward) {
        GtkWindowExt::set_focus(window, None::<&gtk::Widget>);
        return;
    }
    let row = before
        .filter(|before| GtkWindowExt::focus(window).as_ref() == Some(before))
        .and_then(|before| before.downcast::<gtk::ListBoxRow>().ok());
    if let Some(child) = row.and_then(|row| row.child()) {
        child.child_focus(gtk::DirectionType::TabForward);
    }
}

/// Tab from the window around once, on every face: every control is
/// reached.
fn keyboard_walk() {
    for face in Panel::ALL {
        let window = window_with(&clock(), &with_clocks(face.word()));
        let mut wanted = Vec::new();
        controls(window.upcast_ref(), &mut wanted);
        assert!(!wanted.is_empty(), "{}", face.word());
        let mut reached: Vec<gtk::Widget> = Vec::new();
        for _ in 0..2000 {
            tab(&window);
            settled();
            let Some(focused) = GtkWindowExt::focus(&window) else {
                continue;
            };
            let control = std::iter::successors(Some(focused), gtk::Widget::parent)
                .find(|widget| wanted.contains(widget));
            if let Some(control) = control.filter(|control| !reached.contains(control)) {
                reached.push(control);
            }
            if reached.len() == wanted.len() {
                break;
            }
        }
        let missed: Vec<String> = wanted
            .iter()
            .filter(|widget| !reached.contains(widget))
            .map(|widget| format!("{} {:?}", widget.type_().name(), widget.buildable_id()))
            .collect();
        assert!(
            missed.is_empty(),
            "{}: not reached by Tab: {missed:?}",
            face.word()
        );
        window.destroy();
    }
}

/// `win.set-page`, Alt+1 to Alt+4 and the navigation actions show the
/// faces, each written to the settings at once; a face the settings name
/// is shown by the next window.
fn faces_switched() {
    let settings = fresh_settings();
    let window = window_with(&clock(), &settings);
    assert_eq!(window.panel(), Panel::World);
    act(&window, "win.set-page", Some(&"timer".to_variant()));
    assert_eq!(window.panel(), Panel::Timer);
    assert_eq!(settings.string(setting::PANEL), "timer");
    act(&window, "win.set-page", Some(&"nowhere".to_variant()));
    assert_eq!(window.panel(), Panel::Timer, "an unknown face is not shown");
    act(&window, "win.navigate-forward", None);
    assert_eq!(window.panel(), Panel::World);
    act(&window, "win.navigate-backward", None);
    assert_eq!(window.panel(), Panel::Timer);
    act(&window, "win.navigate-backward", None);
    assert_eq!(window.panel(), Panel::Stopwatch);
    // The window's own shortcuts, Alt+1 to Alt+4, name the faces: GTK
    // keeps a class's shortcuts in a controller of each instance.
    let mut faces = Vec::new();
    let controllers = window.observe_controllers();
    for position in 0..controllers.n_items() {
        let Some(controller) = controllers
            .item(position)
            .and_downcast::<gtk::ShortcutController>()
        else {
            continue;
        };
        // The controller lists its shortcuts as objects.
        let shortcuts = controller
            .iter::<glib::Object>()
            .flatten()
            .filter_map(|shortcut| shortcut.downcast::<gtk::Shortcut>().ok());
        for shortcut in shortcuts {
            let named = shortcut
                .action()
                .and_downcast::<gtk::NamedAction>()
                .map(|action| action.action_name());
            if named.as_deref() == Some("win.set-page") {
                let trigger = shortcut
                    .trigger()
                    .map(|trigger| trigger.to_str().to_string());
                let target = shortcut.arguments();
                let face = target
                    .as_ref()
                    .and_then(|face| face.str().map(str::to_owned));
                faces.push((trigger, face));
                act(&window, "win.set-page", target.as_ref());
            }
        }
    }
    assert_eq!(
        faces,
        keys::FACES
            .iter()
            .map(|(key, face)| (Some((*key).to_owned()), Some((*face).to_owned())))
            .collect::<Vec<_>>()
    );
    assert_eq!(window.panel(), Panel::Timer, "Alt+4 shows the timers last");
    window.destroy();
    settled();
    let next = window_with(&clock(), &settings);
    assert_eq!(next.panel(), Panel::Timer);
    next.destroy();
}

/// The header's button, its name the face's: none on the stopwatch, and
/// on the timers only beside a timer; `win.new` opens each face's dialog.
fn header() {
    let window = window("world");
    let button = header_button(&window);
    let named = |face: &str| {
        act(&window, "win.set-page", Some(&face.to_variant()));
        button
            .is_visible()
            .then(|| button.tooltip_text().map(|text| text.to_string()))
    };
    assert_eq!(named("world"), Some(Some("Add Location".to_owned())));
    act(&window, "win.new", None);
    assert!(window.visible_dialog().is_some(), "the location dialog");
    window.visible_dialog().iter().for_each(|dialog| {
        dialog.force_close();
    });
    settled();
    assert_eq!(named("alarm"), Some(Some("New Alarm".to_owned())));
    act(&window, "win.new", None);
    assert!(window.visible_dialog().is_some(), "the alarm dialog");
    window.visible_dialog().iter().for_each(|dialog| {
        dialog.force_close();
    });
    settled();
    assert_eq!(named("stopwatch"), None);
    assert!(!window.is_action_enabled("win.new"));
    window.activate_new();
    settled();
    assert!(
        window.visible_dialog().is_none(),
        "the stopwatch adds nothing"
    );
    assert_eq!(named("timer"), None, "no timer, no button");
    assert!(
        window
            .timer()
            .start(Timer::new(60, String::new()))
            .is_some(),
        "the timer starts"
    );
    settled();
    assert!(window.timer().has_timers());
    assert!(button.is_visible());
    assert_eq!(button.tooltip_text().as_deref(), Some("New Timer"));
    act(&window, "win.new", None);
    assert!(window.visible_dialog().is_some(), "the timer dialog");
    window.visible_dialog().iter().for_each(|dialog| {
        dialog.force_close();
    });
    window.destroy();
}

/// The header's "new" button.
fn header_button(window: &Window) -> gtk::Button {
    descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| {
            button.action_name().as_deref() == Some("win.new") && button.icon_name().is_some()
        })
        .unwrap_or_else(|| panic!("no header button"))
}

/// Whether the window took Escape.
fn escape_taken(window: &Window) -> bool {
    key_pressed(
        window,
        gtk::gdk::Key::Escape,
        gtk::gdk::ModifierType::empty(),
    )
}

/// Escape on the main page is the face's -- the world clocks' and the
/// alarms' take none -- leaves the standalone page, and does not leave the
/// ringing page; with Control or Alt, or another key, it is not taken.
fn escape() {
    let clock = clock();
    let window = window_with(&clock, &with_clocks("world"));
    assert!(!escape_taken(&window));
    act(&window, "win.set-page", Some(&"alarm".to_variant()));
    assert!(!escape_taken(&window));
    assert!(!key_pressed(
        &window,
        gtk::gdk::Key::Escape,
        gtk::gdk::ModifierType::CONTROL_MASK
    ));
    assert!(!key_pressed(
        &window,
        gtk::gdk::Key::a,
        gtk::gdk::ModifierType::empty()
    ));
    act(&window, "win.set-page", Some(&"world".to_variant()));
    act(
        &window.world(),
        "world.show",
        Some(&"JP/Tokyo".to_variant()),
    );
    assert_eq!(window.page(), "standalone");
    assert_eq!(window.title().as_deref(), Some("Tokyo"));
    until("the standalone page", || window.page() == "standalone");
    assert!(escape_taken(&window));
    until("the main page", || window.page() == "main");
    assert_eq!(window.title().as_deref(), Some("Clocks"));
    // An alarm a minute from now rings, and Escape keeps its page.
    let alarm = atomos_clocks_model::alarm::Alarm::new("ring".to_owned(), 9, 42);
    window.alarm().add(alarm);
    window
        .alarm()
        .item("ring")
        .iter()
        .for_each(|item| item.set_active(true));
    clock.advance(MINUTE);
    settled();
    assert_eq!(window.page(), "ringing");
    assert_eq!(window.title().as_deref(), Some("Alarm"));
    assert!(!window.is_deletable());
    assert!(!escape_taken(&window));
    assert_eq!(window.page(), "ringing");
    registered().activate_action("stop-alarm", Some(&"ring".to_variant()));
    settled();
    until("the main page", || window.page() == "main");
    assert!(window.is_deletable());
    window.destroy();
}

/// The size is written a moment after it last changed, and whether the
/// window is maximized at once; the next window takes both.
fn size_kept() {
    let settings = fresh_settings();
    let window = window_with(&clock(), &settings);
    assert_eq!(window.default_size(), (870, 690));
    window.set_default_size(700, 500);
    window.set_default_size(720, 520);
    settled();
    until("the size written", || {
        settings.get::<(i32, i32)>(setting::WINDOW_SIZE) == (720, 520)
    });
    window.maximize();
    until("the window maximized", || window.is_maximized());
    assert!(settings.boolean(setting::WINDOW_MAXIMIZED));
    // A maximized window's size is not written.
    window.set_default_size(800, 600);
    std::thread::sleep(SETTLING);
    settled();
    assert_eq!(settings.get::<(i32, i32)>(setting::WINDOW_SIZE), (720, 520));
    window.unmaximize();
    until("the window unmaximized", || !window.is_maximized());
    assert!(!settings.boolean(setting::WINDOW_MAXIMIZED));
    window.destroy();
    settled();
    let next = window_with(&clock(), &settings);
    assert_eq!(next.default_size(), (720, 520));
    next.destroy();
    settings
        .set_boolean(setting::WINDOW_MAXIMIZED, true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let maximized = window_with(&clock(), &settings);
    until("the window maximized", || maximized.is_maximized());
    maximized.destroy();
}

/// The desktop's clock format is followed: 12-hour, then 24 again; a
/// window without the desktop's settings writes 24-hour times.
fn clock_format() {
    let interface = gio::Settings::new("org.gnome.desktop.interface");
    interface
        .set_string("clock-format", "12h")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let clock = clock();
    let window = Window::new(
        &registered(),
        &with_clocks("world"),
        &clock,
        Some(interface.clone()),
    );
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    assert!(clock.twelve_hour());
    interface
        .set_string("clock-format", "24h")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    assert!(!clock.twelve_hour());
    interface.reset("clock-format");
    window.destroy();
}

/// The world clocks drawn in a style, compared with the golden of `topic`.
fn drawn_in(topic: &str) {
    let window = window_with(&clock(), &with_clocks("world"));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let classes = window.css_classes();
    window.destroy();
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        classes.iter().any(|class| class == "high-contrast"),
        topic == "high-contrast"
    );
}

/// The dark style's rules are on while it is.
fn dark() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    settled();
    assert!(styles.is_dark());
    drawn_in("dark");
    styles.set_color_scheme(adw::ColorScheme::Default);
    settled();
    assert!(!styles.is_dark());
}

/// The tests that run after every other: GTK, its text scaled once, draws
/// text a little differently even after it is scaled back.
pub(crate) fn last_tests() -> Vec<Test> {
    vec![test(
        "large_text_is_neither_cut_off_nor_outside",
        large_text,
    )]
}

/// GTK's text scaled by one and a half, as the desktop's large text sets
/// it (GTK, without a portal under the test's compositor, does not follow
/// the desktop's `text-scaling-factor` here): on every face no label is cut short, ellipsized or drawn outside
/// the window, unless a list scrolls it.
fn large_text() {
    let display = gtk::gdk::Display::default().unwrap_or_else(|| panic!("no display"));
    let gtk_settings = gtk::Settings::for_display(&display);
    gtk_settings.set_gtk_xft_dpi(LARGE_TEXT_DPI);
    settled();
    for face in Panel::ALL {
        let window = window_with(&clock(), &with_clocks(face.word()));
        if face == Panel::World {
            looks(&window, "large-text");
        }
        let cut: Vec<String> = descendants(window.upcast_ref())
            .iter()
            .filter_map(|widget| widget.downcast_ref::<gtk::Label>())
            .filter(|label| label.is_drawable() && !label.text().is_empty())
            .filter(|label| cut_off(&window, label))
            .map(|label| label.text().to_string())
            .collect();
        assert!(cut.is_empty(), "{}: cut off at 1.5: {cut:?}", face.word());
        window.destroy();
    }
    // GTK's own, "-1"; it draws text a little differently after, which
    // is why this test runs last.
    gtk_settings.set_gtk_xft_dpi(-1);
    settled();
}

/// GTK's dots per inch, in 1024ths, of text scaled by one and a half.
const LARGE_TEXT_DPI: i32 = 96 * 1024 * 3 / 2;

/// Whether a label is drawn narrower than its text, ellipsized, or outside
/// the window where no list scrolls it into view.
fn cut_off(window: &Window, label: &gtk::Label) -> bool {
    let Some(bounds) = label.compute_bounds(window) else {
        return true;
    };
    // The bounds are the label's border box; its measure has its margins
    // too. A label given less height than it needs GTK warns of itself.
    let (wide, ..) = label.measure(gtk::Orientation::Horizontal, -1);
    let wide = wide - label.margin_start() - label.margin_end();
    if f64::from(bounds.width()) < f64::from(wide) || label.layout().is_ellipsized() {
        return true;
    }
    if label.ancestor(gtk::ScrolledWindow::static_type()).is_some() {
        return false;
    }
    let (width, height) = (f64::from(window.width()), f64::from(window.height()));
    bounds.x() < 0.0
        || bounds.y() < 0.0
        || f64::from(bounds.x() + bounds.width()) > width
        || f64::from(bounds.y() + bounds.height()) > height
}

/// The high contrast style's rules are on while it is, the world clocks'
/// times bold.
fn high_contrast() {
    // Without a portal, libadwaita reads the desktop's own setting.
    let settings = gio::Settings::new("org.gnome.desktop.a11y.interface");
    settings
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    assert!(adw::StyleManager::default().is_high_contrast());
    drawn_in("high-contrast");
    // The window follows the style while it is open.
    let window = window("world");
    assert!(window.has_css_class("high-contrast"));
    settings.reset("high-contrast");
    settled();
    assert!(!window.has_css_class("high-contrast"));
    window.destroy();
}

/// The window in German: its picture and its tree.
fn german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_clocks::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::translate_from(compiled.path());
    let window = window_with(&clock(), &with_clocks("world"));
    let drawn = picture::rendered(&window);
    let tree = accessibility::tree(&window);
    window.destroy();
    application::translate_from(Path::new(program::LOCALE_DIRECTORY));
    let drawn = drawn.unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("german", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    accessibility::compare(&tree, &golden("german", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The shortcuts dialog shows every key of the table, each action's keys
/// the application's.
fn shortcuts() {
    let application = registered();
    let window = window("world");
    application.activate_action("shortcuts", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no shortcuts dialog"));
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("shortcuts", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for row in keys::TABLE {
        if let Some(action) = row.action {
            assert_eq!(
                application
                    .accels_for_action(action)
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                row.keys
                    .iter()
                    .map(|key| (*key).to_owned())
                    .collect::<Vec<_>>(),
                "{action}"
            );
        }
    }
    assert_eq!(keys::sections().len(), 5);
    dialog.force_close();
    window.destroy();
}

/// No key of the table is one the desktop keeps: Alt+Tab, Alt+F4, or one
/// with Super.
fn reserved_keys() {
    for row in keys::TABLE {
        for written in row.keys {
            let (key, modifiers) = gtk::accelerator_parse(*written)
                .unwrap_or_else(|| panic!("{written} is no accelerator"));
            let alt = modifiers == gtk::gdk::ModifierType::ALT_MASK;
            assert!(
                !(alt && (key == gtk::gdk::Key::Tab || key == gtk::gdk::Key::F4)),
                "{written}"
            );
            assert!(
                !modifiers.intersects(
                    gtk::gdk::ModifierType::SUPER_MASK | gtk::gdk::ModifierType::META_MASK
                ),
                "{written}"
            );
        }
    }
}

/// The panel enumeration is the schema's, nick for nick.
fn enumerations() {
    let schema = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("data/de.ts13.atomos.Clocks.gschema.xml"),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let start = schema
        .find("<enum id=\"de.ts13.atomos.Clocks.Panel\">")
        .unwrap_or_else(|| panic!("no panel enumeration"));
    let end = schema[start..]
        .find("</enum>")
        .map_or_else(|| panic!("an open enumeration"), |end| start + end);
    let nicks: Vec<(i32, String)> = schema[start..end]
        .lines()
        .filter_map(|line| {
            let value = line
                .split("value=\"")
                .nth(1)?
                .split('"')
                .next()?
                .parse()
                .ok()?;
            let nick = line.split("nick=\"").nth(1)?.split('"').next()?.to_owned();
            Some((value, nick))
        })
        .collect();
    let mirrored: Vec<(i32, String)> = Panel::ALL
        .iter()
        .map(|panel| {
            let value = glib::EnumValue::from_value(&panel.to_value())
                .map_or_else(|| panic!("no value"), |(_, value)| value.value());
            (value, panel.word().to_owned())
        })
        .collect();
    assert_eq!(mirrored, nicks);
}

/// The manual a browser opens is not said; one a browser cannot open is
/// said in a toast.
fn manual() {
    let data = glib::user_data_dir().join("applications");
    std::fs::create_dir_all(&data).unwrap_or_else(|error| panic!("{}", said(&error)));
    let config = glib::user_config_dir();
    std::fs::create_dir_all(&config).unwrap_or_else(|error| panic!("{}", said(&error)));
    let browser = |name: &str, entry: &str| {
        let file = format!("de.ts13.atomos.{name}.desktop");
        std::fs::write(data.join(&file), entry).unwrap_or_else(|error| panic!("{}", said(&error)));
        std::fs::write(
            config.join("mimeapps.list"),
            format!("[Default Applications]\nx-scheme-handler/https={file}\n"),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    let unsaid = |window: &Window| {
        descendants(window.upcast_ref())
            .into_iter()
            .filter(|widget| widget.ancestor(adw::ToastOverlay::static_type()).is_some())
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .all(|label| !label.label().contains("The manual"))
    };
    // A browser that opens it: a program that leaves a mark.
    let marks = scratch("clocks-manual");
    let mark = marks.path().join("opened");
    browser(
        "MarkingBrowser",
        &format!(
            "[Desktop Entry]\nType=Application\nName=Marking\nExec=/usr/bin/touch {}\nMimeType=x-scheme-handler/https;\n",
            mark.display()
        ),
    );
    let opened = window("world");
    act(&opened, "win.help", None);
    until("the browser's mark", || mark.exists());
    settled();
    assert!(unsaid(&opened), "a manual opened is not said");
    opened.destroy();
    browser(
        "UnreachableBrowser",
        "[Desktop Entry]\nType=Application\nName=Unreachable\nExec=true %u\nDBusActivatable=true\nMimeType=x-scheme-handler/https;\n",
    );
    let unopened = window("world");
    act(&unopened, "win.help", None);
    toasted(&unopened, "The manual could not be opened");
    assert!(!unsaid(&unopened));
    unopened.destroy();
}

/// The window withdraws the notifications of the timers and of the
/// alarms as it becomes active; without an application it has none to
/// withdraw.
fn withdrawn() {
    let window = window("alarm");
    window.alarm().add(atomos_clocks_model::alarm::Alarm::new(
        "quiet".to_owned(),
        7,
        0,
    ));
    window.withdraw_notifications();
    // The test's compositor activates no window: the change is said, and
    // the window's answer asked of it.
    window.notify("is-active");
    window.activated(true);
    window.activated(false);
    window.set_application(None::<&gtk::Application>);
    window.withdraw_notifications();
    assert!(window.application().is_none());
    window.destroy();
}

/// The committed compiled schema is what `glib-compile-schemas` makes of
/// the schema.
fn compiled_schema() {
    let directory = crate::scratch("schemas-");
    let status = std::process::Command::new("/usr/bin/glib-compile-schemas")
        .arg("--strict")
        .arg("--targetdir")
        .arg(directory.path())
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("data"))
        .status()
        .unwrap_or_else(|error| {
            panic!(
                "glib-compile-schemas could not be started: {}",
                said(&error)
            )
        });
    assert!(status.success(), "glib-compile-schemas: {status}");
    let compiled = |path: &Path| {
        std::fs::read(path).unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)))
    };
    assert!(
        compiled(&directory.path().join("gschemas.compiled"))
            == compiled(&crate::fixture("settings").join("gschemas.compiled")),
        "the committed gschemas.compiled is not the schema's: run tests/fixtures/settings/make-fixtures.sh"
    );
}

/// The committed resource bundle is what `glib-compile-resources` makes of
/// its list.
fn compiled_resource() {
    let directory = crate::scratch("resources-");
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/resources");
    let made = directory.path().join("clocks.gresource");
    let status = std::process::Command::new("/usr/bin/glib-compile-resources")
        .env_clear()
        .env("XMLLINT", "/usr/bin/xmllint")
        .arg("--sourcedir")
        .arg(&data)
        .arg("--target")
        .arg(&made)
        .arg(data.join("de.ts13.atomos.Clocks.gresource.xml"))
        .status()
        .unwrap_or_else(|error| {
            panic!(
                "glib-compile-resources could not be started: {}",
                said(&error)
            )
        });
    assert!(status.success(), "glib-compile-resources: {status}");
    let read = |path: &Path| {
        std::fs::read(path).unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)))
    };
    assert!(
        read(&made) == read(&data.join("clocks.gresource")),
        "the committed clocks.gresource is not its list's: run data/resources/make-resource.sh"
    );
}
