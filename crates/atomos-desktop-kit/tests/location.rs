// SPDX-License-Identifier: Apache-2.0

//! The path bar and the view options on a headless display, in a header
//! bar as an app of locations has them -- three icon buttons at its start,
//! the path bar its title, the view options at its end: the crumbs a
//! location has, the location asked for by a crumb and by its text, the
//! search and its toggle, the keys that leave them, the texts in the app's
//! language, and the header as a screen reader meets it and as it is drawn
//! at the narrowest width and a wide one, in every mode and style.
//!
//! The references are under `tests/golden/location-header/`;
//! `ATOMOS_BLESS=1` writes them anew.

mod common;
#[path = "common/language.rs"]
mod language;
#[path = "common/line.rs"]
mod line;
#[path = "common/pictures.rs"]
mod pictures;

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::process::ExitCode;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_kit::label::{self, Label};
use atomos_desktop_kit::location::{Mode, PathBar, ViewOptions};
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_desktop_kit::translation;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::wait::{drained, ran_for, until};
use atomos_desktop_testkit::{accessibility, layout, picture, translations};
use gtk::gdk::{Key, ModifierType};

use common::fixture;
use pictures::golden;

/// The program the tests make an app of.
static PROGRAM: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Location"),
    name: "Location Test",
    summary: "Tests the path bar",
    about: Label::new("_About Location Test"),
    domain: "atomos-kit-location-test",
    stylesheet: "",
    licence: Licence::Apache20,
    origin: Origin {
        project: "Upstream",
        version: "1.0",
        copyright: "Copyright The Upstream Authors",
        authors: &["First Author"],
        licence: Licence::Gpl2OrLater,
    },
    sources: &[],
    manual: "desktop/kit-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
    command_line: &line::LINE,
};

/// Where the references of this target are, under `tests/golden/`.
const REFERENCES: &str = "location-header";

/// The location the header shows, two components below the root.
const SHOWN: &str = "/docs/guide";

/// The narrowest width of every window, and a wide one (the HIG's).
const WIDTHS: [i32; 2] = [360, 1024];

/// The height of every window drawn: the narrowest.
const HEIGHT: i32 = 294;

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "a_location_shows_the_root_its_components_and_the_current_one",
            crumbs_shown,
        ),
        Test::new(
            "a_long_name_is_ellipsized_and_whole_in_its_tooltip",
            long_names,
        ),
        Test::new("a_long_location_is_scrolled_to_its_end", long_location),
        Test::new(
            "a_crumb_clicked_asks_for_its_location_and_stays",
            crumb_clicked,
        ),
        Test::new(
            "a_location_typed_is_gone_to_or_marked_as_an_error",
            location_typed,
        ),
        Test::new(
            "searching_and_editing_the_location_switch_the_modes",
            modes_switched,
        ),
        Test::new("escape_in_either_entry_returns_the_crumbs", escape_leaves),
        Test::new("the_toggle_and_the_mode_follow_each_other", toggle_follows),
        Test::new(
            "typing_on_the_capture_widget_starts_a_search",
            typing_searches,
        ),
        Test::new(
            "a_query_set_from_outside_shows_in_the_entry",
            query_from_outside,
        ),
        Test::new(
            "a_query_set_over_another_stays_the_bar_s_and_its_entry_s",
            query_replaced,
        ),
        Test::new(
            "the_texts_are_the_app_s_once_in_its_window",
            texts_translated,
        ),
        Test::new("the_view_options_show_the_app_s_menu", view_options_menu),
        Test::new("a_crumb_opens_the_app_s_menu_for_its_location", crumb_menus),
        Test::new(
            "the_focus_in_the_crumbs_moves_to_the_current_one",
            focus_kept,
        ),
        Test::new(
            "the_keyboard_reaches_every_crumb_and_toggle",
            keyboard_reaches,
        ),
        Test::new("the_header_is_named_for_a_screen_reader", header_named),
        Test::new("the_header_fits_the_narrowest_window", header_fits),
        Test::new("the_header_is_drawn_in_every_mode", modes_drawn),
        Test::new("the_header_is_drawn_dark", dark_drawn),
    ];
    Harness::new(tests)
        .language(|directory| language::bound(PROGRAM.domain, directory))
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

thread_local! {
    /// The test app: one per process, as `GApplication` exports one object
    /// per identifier on the bus.
    static APPLICATION: adw::Application =
        program::application(&PROGRAM, gio::ApplicationFlags::NON_UNIQUE);
}

/// The test app, registered: its startup has run.
fn location_app() -> adw::Application {
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| {
            panic!(
                "the test app could not be registered: {}",
                atomos_error::said(&error)
            )
        });
    application
}

/// Every widget under `root` that is a `T`, depth first, shown or not.
fn found_in<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> Vec<T> {
    let mut found = Vec::new();
    let mut child = root.as_ref().first_child();
    while let Some(widget) = child {
        if let Some(wanted) = widget.downcast_ref::<T>() {
            found.push(wanted.clone());
        }
        found.extend(found_in::<T>(&widget));
        child = widget.next_sibling();
    }
    found
}

/// The one `T` under `root`.
#[track_caller]
fn one_in<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> T {
    let mut found = found_in::<T>(root);
    assert_eq!(found.len(), 1, "one {} is wanted", T::static_type().name());
    found.remove(0)
}

/// The crumbs of a path bar, the root's first.
fn crumbs_of(bar: &PathBar) -> Vec<gtk::Button> {
    found_in::<gtk::Button>(bar)
        .into_iter()
        .filter(|button| button.has_css_class("crumb"))
        .collect()
}

/// The name a crumb shows.
fn crumb_name(crumb: &gtk::Button) -> String {
    one_in::<gtk::Label>(crumb).label().into()
}

/// The names of a path bar's crumbs.
fn crumb_names(bar: &PathBar) -> Vec<String> {
    crumbs_of(bar).iter().map(crumb_name).collect()
}

/// Whether the focus of `window` is in `widget`.
fn focus_in(window: &impl IsA<gtk::Window>, widget: &impl IsA<gtk::Widget>) -> bool {
    window
        .focus()
        .is_some_and(|focus| &focus == widget.as_ref() || focus.is_ancestor(widget))
}

/// Emits a key press on each key controller of `widget`, in the order they
/// were added, as GTK delivers one; whether one handled it.
fn key_on(widget: &impl IsA<gtk::Widget>, key: Key) -> bool {
    let controllers = widget.as_ref().observe_controllers();
    let mut handled = false;
    for position in 0..controllers.n_items() {
        let controller = controllers
            .item(position)
            .and_downcast::<gtk::EventControllerKey>();
        if let Some(controller) = controller.filter(|_| !handled) {
            handled = controller
                .emit_by_name::<bool>("key-pressed", &[&key, &0_u32, &ModifierType::empty()]);
        }
    }
    drained();
    handled
}

/// The view options' menu of the test app: a sort's group, then a toggle.
fn view_menu() -> gio::Menu {
    let menu = gio::Menu::new();
    let sort = gio::Menu::new();
    label::append_entry(&sort, Label::new("Name"), "win.sort::name", |message| {
        message.identifier.to_owned()
    });
    label::append_entry(&sort, Label::new("Size"), "win.sort::size", |message| {
        message.identifier.to_owned()
    });
    label::append_entry(&sort, Label::new("Reversed"), "win.reversed", |message| {
        message.identifier.to_owned()
    });
    menu.append_section(None, &sort);
    let shown = gio::Menu::new();
    label::append_entry(
        &shown,
        Label::new("Show Hidden Files"),
        "win.show-hidden",
        |message| message.identifier.to_owned(),
    );
    menu.append_section(None, &shown);
    menu
}

/// A window of the test app as an app of locations has it.
struct Header {
    /// The window.
    window: adw::ApplicationWindow,
    /// The path bar, the header's title.
    bar: PathBar,
    /// The view options, at the header's end.
    options: ViewOptions,
}

/// A window of the test app `width` wide and the narrowest high, whose
/// header holds three icon buttons, the path bar showing [`SHOWN`] under
/// an archive's name, and the view options; presented.
fn header_window(width: i32) -> Header {
    let application = location_app();
    // The window's close button alone, as the harness lays out every title
    // bar of its display (`harness::DECORATION_LAYOUT`).
    let header = adw::HeaderBar::new();
    for (icon, name) in [
        ("sidebar-show-symbolic", "Show Sidebar"),
        ("go-previous-symbolic", "Back"),
        ("go-next-symbolic", "Forward"),
    ] {
        let button = gtk::Button::builder()
            .icon_name(icon)
            .tooltip_text(name)
            .build();
        button.update_property(&[gtk::accessible::Property::Label(name)]);
        header.pack_start(&button);
    }
    let bar = PathBar::new();
    bar.set_root_label("project.tar.gz");
    bar.set_location(SHOWN);
    header.set_title_widget(Some(&bar));
    let options = ViewOptions::new();
    options.set_menu_model(Some(view_menu()));
    header.pack_end(&options);
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&gtk::Box::builder().vexpand(true).build()));
    // A cursor that blinks would draw two pictures.
    gtk::Settings::for_display(&header.display()).set_gtk_cursor_blink(false);
    let window = adw::ApplicationWindow::builder()
        .application(&application)
        .width_request(WIDTHS[0])
        .height_request(HEIGHT)
        .default_width(width)
        .default_height(HEIGHT)
        .content(&view)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Header {
        window,
        bar,
        options,
    }
}

/// `window` drawn as it is now, held to the reference `name`.
#[track_caller]
fn compared_with(window: &adw::ApplicationWindow, name: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let drawn =
        picture::rendered(window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    picture::compare(&drawn, &golden(REFERENCES, &format!("{name}.png")))
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
}

/// Puts the bar in `mode` as a person does: by its methods, a search with
/// a query typed.
fn entered(bar: &PathBar, mode: Mode) {
    match mode {
        Mode::Path => bar.leave(),
        Mode::Location => bar.edit_location(),
        Mode::Search => {
            bar.search();
            bar.set_query("report");
            bar.search();
        }
    }
}

/// The modes, each by the word a reference is named with.
const MODES: [(Mode, &str); 3] = [
    (Mode::Path, "path"),
    (Mode::Location, "location"),
    (Mode::Search, "search"),
];

fn crumbs_shown() {
    let bar = PathBar::default();
    assert_eq!(
        (
            bar.location(),
            bar.root_icon_name(),
            bar.mode(),
            bar.query()
        ),
        (
            "/".into(),
            "folder-symbolic".into(),
            Mode::Path,
            String::new()
        )
    );
    let notified = Rc::new(Cell::new(0));
    for property in ["location", "root-label", "root-icon-name"] {
        let notified = notified.clone();
        bar.connect_notify_local(Some(property), move |_, _| {
            notified.set(notified.get() + 1);
        });
    }
    bar.set_root_label("project.tar.gz");
    bar.set_location(SHOWN);
    // Set again, nothing changes and nobody is told.
    bar.set_root_label("project.tar.gz");
    bar.set_location(SHOWN);
    assert_eq!(notified.get(), 2);
    assert_eq!(crumb_names(&bar), ["project.tar.gz", "docs", "guide"]);
    let current: Vec<String> = crumbs_of(&bar)
        .iter()
        .filter(|crumb| crumb.has_css_class("current"))
        .map(crumb_name)
        .collect();
    assert_eq!(current, ["guide"]);
    for crumb in crumbs_of(&bar) {
        assert!(crumb.has_css_class("flat"), "{}", crumb_name(&crumb));
    }
    // The root shows its icon; a slash nobody reads stands between two.
    let root = &crumbs_of(&bar)[0];
    assert_eq!(
        one_in::<gtk::Image>(root).icon_name().as_deref(),
        Some("folder-symbolic")
    );
    let separators: Vec<gtk::Label> = found_in::<gtk::Label>(&bar)
        .into_iter()
        .filter(|label| label.label() == "/")
        .collect();
    assert_eq!(separators.len(), 2);
    assert!(
        separators
            .iter()
            .all(|label| label.accessible_role() == gtk::AccessibleRole::Presentation)
    );
    // The root alone is the current crumb.
    bar.set_location("/");
    assert_eq!(crumb_names(&bar), ["project.tar.gz"]);
    assert!(crumbs_of(&bar)[0].has_css_class("current"));
    // A trailing slash makes no crumb of its own.
    bar.set_location("/docs/");
    assert_eq!(crumb_names(&bar), ["project.tar.gz", "docs"]);
    bar.set_root_icon_name("package-x-generic-symbolic");
    bar.set_root_icon_name("package-x-generic-symbolic");
    assert_eq!(
        one_in::<gtk::Image>(&crumbs_of(&bar)[0])
            .icon_name()
            .as_deref(),
        Some("package-x-generic-symbolic")
    );
    assert_eq!(notified.get(), 5);
}

fn long_names() {
    let bar = PathBar::new();
    let long = "a name longer than twenty characters";
    bar.set_location(format!("/{long}/short"));
    let crumbs = crumbs_of(&bar);
    assert_eq!(crumbs[1].tooltip_text().as_deref(), Some(long));
    let label = one_in::<gtk::Label>(&crumbs[1]);
    assert_eq!(
        (label.ellipsize(), label.max_width_chars()),
        (gtk::pango::EllipsizeMode::Middle, 20)
    );
    assert_eq!(crumbs[2].tooltip_text(), None);
    // Its full name names it for a screen reader, not the shortened one.
    assert_eq!(crumb_name(&crumbs[1]), long);
}

fn long_location() {
    let Header { window, bar, .. } = header_window(WIDTHS[0]);
    bar.set_location("/one/two/three/four/five/six/seven/eight");
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let adjustment = one_in::<gtk::ScrolledWindow>(&bar).hadjustment();
    assert!(
        adjustment.upper() > adjustment.page_size(),
        "the crumbs are wider than the bar: {} of {}",
        adjustment.page_size(),
        adjustment.upper()
    );
    assert!(adjustment.value() > 0.0);
    // Drawn so, too: the current crumb is in view.
    let scroller = one_in::<gtk::ScrolledWindow>(&bar);
    let current = crumbs_of(&bar).pop().unwrap_or_else(|| panic!("no crumbs"));
    let bounds = current
        .compute_bounds(&scroller)
        .unwrap_or_else(|| panic!("the current crumb is not drawn"));
    let room = scroller
        .compute_bounds(&scroller)
        .unwrap_or_else(|| panic!("the crumbs are not drawn"))
        .width();
    assert!(
        bounds.x() >= 0.0 && bounds.x() + bounds.width() <= room + 0.5,
        "the current crumb is drawn at {} to {} of {room}",
        bounds.x(),
        bounds.x() + bounds.width()
    );
    assert!(
        (adjustment.value() - (adjustment.upper() - adjustment.page_size())).abs() < 0.5,
        "the crumbs are scrolled to {} of {}",
        adjustment.value(),
        adjustment.upper() - adjustment.page_size()
    );
    // Short again, the crumbs are in view from the root.
    bar.set_root_label("a");
    bar.set_location("/");
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        adjustment.value().abs() < 0.5,
        "the crumbs are scrolled to {} of {} in {}",
        adjustment.value(),
        adjustment.upper(),
        adjustment.page_size()
    );
    window.destroy();
}

fn crumb_clicked() {
    let bar = PathBar::new();
    bar.set_location(SHOWN);
    let asked = Rc::new(RefCell::new(Vec::new()));
    bar.connect_navigate({
        let asked = asked.clone();
        move |_, location| {
            asked.borrow_mut().push(location.to_owned());
            true
        }
    });
    for crumb in crumbs_of(&bar) {
        crumb.emit_clicked();
    }
    assert_eq!(*asked.borrow(), ["/", "/docs", SHOWN]);
    // The app sets where it went: the bar stays where it is.
    assert_eq!((bar.mode(), bar.location()), (Mode::Path, SHOWN.into()));
}

fn location_typed() {
    let Header { window, bar, .. } = header_window(WIDTHS[1]);
    let asked = Rc::new(RefCell::new(Vec::new()));
    bar.connect_navigate({
        let asked = asked.clone();
        move |bar, location| {
            asked.borrow_mut().push(location.to_owned());
            let known = location == "/docs";
            if known {
                bar.set_location(location);
            }
            known
        }
    });
    bar.edit_location();
    let entry = one_in::<gtk::Entry>(&bar);
    assert_eq!(bar.mode(), Mode::Location);
    assert_eq!(entry.text(), SHOWN);
    assert_eq!(entry.selection_bounds(), Some((0, 11)));
    assert!(focus_in(&window, &entry));
    entry.set_text("/nowhere");
    entry.emit_activate();
    assert_eq!(bar.mode(), Mode::Location);
    assert!(entry.has_css_class("error"));
    assert!(focus_in(&window, &entry));
    // An edit takes the error away.
    entry.set_text("/docs");
    assert!(!entry.has_css_class("error"));
    entry.emit_activate();
    assert_eq!((bar.mode(), bar.location()), (Mode::Path, "/docs".into()));
    assert_eq!(*asked.borrow(), ["/nowhere", "/docs"]);
    // Where the entry's text is not the location, it opens with that text.
    bar.set_typed_location("/home/person/docs");
    bar.edit_location();
    assert_eq!(entry.text(), "/home/person/docs");
    bar.leave();
    bar.set_typed_location("");
    bar.edit_location();
    assert_eq!(entry.text(), "/docs");
    bar.leave();
    window.destroy();
    // A bar nobody answers goes nowhere.
    let lone = PathBar::new();
    lone.edit_location();
    let entry = one_in::<gtk::Entry>(&lone);
    entry.emit_activate();
    assert_eq!(lone.mode(), Mode::Location);
    assert!(entry.has_css_class("error"));
}

#[expect(
    clippy::disallowed_types,
    reason = "a test reads the stack of the kit's path bar (rulebook R20.8)"
)]
fn modes_switched() {
    let Header { window, bar, .. } = header_window(WIDTHS[1]);
    let stack = one_in::<gtk::Stack>(&bar);
    let toggle = one_in::<gtk::ToggleButton>(&bar);
    let search = one_in::<gtk::SearchEntry>(&bar);
    let location = one_in::<gtk::Entry>(&bar);
    let shown = || {
        (
            bar.mode(),
            stack.visible_child_name().map(String::from),
            toggle.is_active(),
            bar.query(),
        )
    };
    assert_eq!(
        shown(),
        (Mode::Path, Some("path".into()), false, String::new())
    );
    bar.search();
    assert_eq!(
        shown(),
        (Mode::Search, Some("search".into()), true, String::new())
    );
    assert!(focus_in(&window, &search));
    search.set_text("report");
    until("the query typed", || bar.query() == "report");
    // Searching again selects what is searched, so that typing replaces it.
    bar.search();
    assert_eq!(search.selection_bounds(), Some((0, 6)));
    // Going on with a search another place began -- its query set from
    // outside, the keyboard elsewhere -- focuses the entry with the cursor
    // after the terms and nothing selected, so that typing refines them.
    bar.edit_location();
    bar.set_query("annual");
    bar.search_on();
    assert_eq!(shown().0, Mode::Search);
    assert!(focus_in(&window, &search));
    assert_eq!(search.selection_bounds(), None);
    assert_eq!(search.position(), 6);
    // Editing the location ends the search.
    bar.edit_location();
    assert_eq!(
        shown(),
        (
            Mode::Location,
            Some("location".into()),
            false,
            String::new()
        )
    );
    assert_eq!(search.text(), "");
    assert!(focus_in(&window, &location));
    bar.search();
    assert_eq!(shown().0, Mode::Search);
    bar.set_query("report");
    bar.leave();
    assert_eq!(
        shown(),
        (Mode::Path, Some("path".into()), false, String::new())
    );
    // The mode set as a property shows its page, as the methods do.
    let notified = Rc::new(Cell::new(0));
    bar.connect_mode_notify({
        let notified = notified.clone();
        move |_| notified.set(notified.get() + 1)
    });
    bar.set_mode(Mode::Location);
    bar.set_mode(Mode::Location);
    assert_eq!(stack.visible_child_name().as_deref(), Some("location"));
    assert_eq!(notified.get(), 1);
    window.destroy();
}

fn escape_leaves() {
    let Header { window, bar, .. } = header_window(WIDTHS[1]);
    let location = one_in::<gtk::Entry>(&bar);
    bar.edit_location();
    // Another key is the entry's.
    assert!(!key_on(&location, Key::a));
    assert_eq!(bar.mode(), Mode::Location);
    assert!(key_on(&location, Key::Escape));
    assert_eq!(bar.mode(), Mode::Path);
    // The search entry's own Escape ends the search, and what it searched.
    let search = one_in::<gtk::SearchEntry>(&bar);
    bar.search();
    bar.set_query("report");
    search.emit_by_name::<()>("stop-search", &[]);
    assert_eq!((bar.mode(), bar.query()), (Mode::Path, String::new()));
    assert_eq!(search.text(), "");
    // Leaving an entry that has the focus gives it to the content typing
    // is searched from, as GNOME Files returns it to its view; left from
    // elsewhere, the focus stays where it is.
    let buttons: Vec<gtk::Button> = found_in(&window);
    let [content, elsewhere] = ["Back", "Forward"].map(|name| {
        buttons
            .iter()
            .find(|button| button.tooltip_text().as_deref() == Some(name))
            .cloned()
            .unwrap_or_else(|| panic!("no {name}"))
    });
    bar.set_key_capture_widget(Some(&content));
    bar.edit_location();
    assert!(location.grab_focus());
    assert!(key_on(&location, Key::Escape));
    assert!(focus_in(&window, &content), "the focus went nowhere");
    bar.search();
    assert!(search.grab_focus());
    search.emit_by_name::<()>("stop-search", &[]);
    assert!(focus_in(&window, &content), "the focus went nowhere");
    bar.search();
    assert!(elsewhere.grab_focus());
    bar.leave();
    assert!(focus_in(&window, &elsewhere), "the focus moved");
    bar.set_key_capture_widget(None::<&gtk::Widget>);
    window.destroy();
}

fn toggle_follows() {
    let Header { window, bar, .. } = header_window(WIDTHS[1]);
    let toggle = one_in::<gtk::ToggleButton>(&bar);
    let search = one_in::<gtk::SearchEntry>(&bar);
    assert_eq!(toggle.icon_name().as_deref(), Some("edit-find-symbolic"));
    // Toggled by a person, it searches and leaves.
    toggle.set_active(true);
    assert_eq!(bar.mode(), Mode::Search);
    assert!(focus_in(&window, &search));
    bar.set_query("report");
    toggle.set_active(false);
    assert_eq!((bar.mode(), bar.query()), (Mode::Path, String::new()));
    // It follows the mode, however set.
    bar.set_mode(Mode::Search);
    assert!(toggle.is_active());
    bar.set_mode(Mode::Location);
    assert!(!toggle.is_active());
    toggle.emit_clicked();
    assert_eq!(bar.mode(), Mode::Search);
    window.destroy();
}

fn typing_searches() {
    let Header { window, bar, .. } = header_window(WIDTHS[1]);
    let search = one_in::<gtk::SearchEntry>(&bar);
    let controllers = window.observe_controllers().n_items();
    bar.set_key_capture_widget(Some(&window));
    assert_eq!(
        search.key_capture_widget().as_ref(),
        Some(window.upcast_ref::<gtk::Widget>())
    );
    // GtkSearchEntry listens on the window for what is typed there.
    assert_eq!(window.observe_controllers().n_items(), controllers + 1);
    // A key typed on the window is forwarded to the entry by GTK, which
    // then says the search started; the headless compositor sends no key,
    // so what GTK does with one is done here.
    search.set_text("r");
    search.emit_by_name::<()>("search-started", &[]);
    assert_eq!(bar.mode(), Mode::Search);
    assert!(focus_in(&window, &search));
    assert_eq!((search.position(), search.selection_bounds()), (1, None));
    until("the query typed", || bar.query() == "r");
    bar.set_key_capture_widget(None::<&gtk::Widget>);
    assert_eq!(search.key_capture_widget(), None);
    assert_eq!(window.observe_controllers().n_items(), controllers);
    window.destroy();
}

fn query_from_outside() {
    let bar = PathBar::new();
    let search = one_in::<gtk::SearchEntry>(&bar);
    let notified = Rc::new(Cell::new(0));
    bar.connect_query_notify({
        let notified = notified.clone();
        move |_| notified.set(notified.get() + 1)
    });
    bar.set_query("needle");
    bar.set_query("needle");
    assert_eq!((search.text().as_str(), notified.get()), ("needle", 1));
    // Typed, the query follows the entry once, and the entry keeps it.
    let mut end = 6;
    search.insert_text(" stack", &mut end);
    until("the query typed", || bar.query() == "needle stack");
    assert_eq!(
        (search.text().as_str(), notified.get()),
        ("needle stack", 2)
    );
}

/// A query set from outside over another is the bar's and its entry's, at
/// once and past GTK's delay. GTK replaces the entry's text by deleting it
/// first, which it says at once, the new text only after its delay: taken
/// for typing, the deletion would end the bar's query while the app's kept
/// the new one, and the new text, said late, would bring back a query the
/// app had ended since.
fn query_replaced() {
    let bar = PathBar::new();
    let search = one_in::<gtk::SearchEntry>(&bar);
    let agreed = |query: &str| {
        assert_eq!(
            (bar.query().as_str(), search.text().as_str()),
            (query, query)
        );
    };
    bar.set_query("first");
    agreed("first");
    let told = Rc::new(RefCell::new(Vec::new()));
    bar.connect_query_notify({
        let told = told.clone();
        move |bar| told.borrow_mut().push(bar.query())
    });
    // Told once, of the new query alone: the empty text GTK passes through
    // is no query of its own.
    bar.set_query("second");
    agreed("second");
    assert_eq!(*told.borrow(), ["second"]);
    // Ended before GTK's delay passed, the query stays ended past it.
    bar.set_query("");
    agreed("");
    ran_for(Duration::from_millis(u64::from(search.search_delay()) * 2));
    agreed("");
}

/// What a path bar and view options say: the search's tooltip and
/// placeholder, the view options' tooltip.
fn texts_of(bar: &PathBar, options: &ViewOptions) -> [String; 3] {
    [
        one_in::<gtk::ToggleButton>(bar)
            .tooltip_text()
            .unwrap_or_default()
            .into(),
        one_in::<gtk::SearchEntry>(bar)
            .placeholder_text()
            .unwrap_or_default()
            .into(),
        one_in::<gtk::MenuButton>(options)
            .tooltip_text()
            .unwrap_or_default()
            .into(),
    ]
}

fn texts_translated() {
    let german = translations::compiled(
        &fixture("location").join("de.po"),
        PROGRAM.domain,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    translation::bind(PROGRAM.domain, german.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // In no app's window, the kit's English.
    let (lone, lone_options) = (PathBar::new(), ViewOptions::new());
    let holder = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    holder.append(&lone);
    holder.append(&lone_options);
    let plain = gtk::Window::builder().child(&holder).build();
    let english = texts_of(&lone, &lone_options);
    // In the app's window, the app's language; moved there, the English
    // ones too.
    let Header {
        window,
        bar,
        options,
    } = header_window(WIDTHS[0]);
    let in_app = texts_of(&bar, &options);
    entered(&bar, Mode::Search);
    bar.set_query("");
    compared_with(&window, "search-360-de");
    let tree = accessibility::tree(&window);
    plain.set_child(None::<&gtk::Widget>);
    window.set_content(Some(&holder));
    let moved = texts_of(&lone, &lone_options);
    // A window given its app after its widgets were rooted -- as a window
    // made of a template is -- has them say their texts again.
    let (later, later_options) = (PathBar::new(), ViewOptions::new());
    let later_holder = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    later_holder.append(&later);
    later_holder.append(&later_options);
    let late = adw::ApplicationWindow::builder()
        .content(&later_holder)
        .build();
    let before = texts_of(&later, &later_options);
    late.set_application(Some(&location_app()));
    let after = texts_of(&later, &later_options);
    late.destroy();
    // Bound back to where the image keeps it -- no catalogue there -- so
    // that the tests after this one read English.
    translation::bind(PROGRAM.domain, Path::new(program::LOCALE_DIRECTORY))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window.destroy();
    plain.destroy();
    assert_eq!(english, ["Search", "Search", "View Options"]);
    assert_eq!(in_app, ["Suchen", "Suchen", "Ansichtsoptionen"]);
    assert_eq!(moved, in_app);
    assert_eq!(before, english);
    assert_eq!(after, in_app);
    accessibility::compare(&tree, &golden(REFERENCES, "tree-de.txt"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

fn view_options_menu() {
    let Header {
        window, options, ..
    } = header_window(WIDTHS[1]);
    let button = one_in::<gtk::MenuButton>(&options);
    assert_eq!(
        (
            button.icon_name().as_deref(),
            button.tooltip_text().as_deref(),
            button.is_primary()
        ),
        (
            Some("view-sort-descending-symbolic"),
            Some("View Options"),
            false
        )
    );
    assert_eq!(options.menu_model(), button.menu_model());
    assert!(options.menu_model().is_some());
    options.popup();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let popover = button
        .popover()
        .unwrap_or_else(|| panic!("the view options show no menu"));
    assert!(popover.is_visible());
    let items: Vec<String> = found_in::<gtk::Label>(&popover)
        .iter()
        .filter(|label| label.is_visible())
        .map(|label| label.label().into())
        .collect();
    for item in ["Name", "Size", "Reversed", "Show Hidden Files"] {
        assert!(
            items.iter().any(|shown| shown == item),
            "{item} in {items:?}"
        );
    }
    popover.popdown();
    options.set_menu_model(None::<gio::MenuModel>);
    assert_eq!(button.menu_model(), None);
    // A new one has no menu until the app gives it one.
    assert_eq!(ViewOptions::default().menu_model(), None);
    window.destroy();
}

/// What `setup-menu` was told, each location with whether a menu was
/// shown when it was told.
type CrumbMenuSetUps = Rc<RefCell<Vec<(Option<String>, bool)>>>;

/// The context menu's gesture on `crumb`: the long press, or the
/// secondary click.
fn crumb_gesture(crumb: &gtk::Button, long: bool) -> gtk::Gesture {
    crumb
        .observe_controllers()
        .iter::<glib::Object>()
        .flatten()
        .filter_map(|controller| controller.downcast::<gtk::Gesture>().ok())
        .find(|gesture| {
            if long {
                gesture.is::<gtk::GestureLongPress>()
            } else {
                gesture
                    .downcast_ref::<gtk::GestureClick>()
                    .is_some_and(|click| click.button() == gtk::gdk::BUTTON_SECONDARY)
            }
        })
        .unwrap_or_else(|| panic!("no gesture on the crumb"))
}

/// The Menu key pressed on `bar` as GTK hands a key to a widget that has
/// the focus inside it: through its class's key bindings. Whether a
/// binding took it.
fn crumb_menu_key(bar: &PathBar) -> bool {
    let shortcut = bar
        .observe_controllers()
        .iter::<glib::Object>()
        .flatten()
        .filter_map(|controller| controller.downcast::<gtk::ShortcutController>().ok())
        .flat_map(|controller| {
            controller
                .iter::<glib::Object>()
                .flatten()
                .filter_map(|shortcut| shortcut.downcast::<gtk::Shortcut>().ok())
                .collect::<Vec<_>>()
        })
        .find(|shortcut| {
            shortcut
                .trigger()
                .and_downcast::<gtk::KeyvalTrigger>()
                .is_some_and(|trigger| trigger.keyval() == Key::Menu)
        })
        .unwrap_or_else(|| panic!("no Menu key on the bar"));
    let action = shortcut
        .action()
        .unwrap_or_else(|| panic!("the key does nothing"));
    let taken = action.activate(
        gtk::ShortcutActionFlags::EXCLUSIVE,
        bar,
        shortcut.arguments().as_ref(),
    );
    drained();
    taken
}

/// Closes `menu`, and waits until `setup-menu` is told so and the menu
/// is taken away.
#[track_caller]
fn crumb_menu_closed(menu: &gtk::PopoverMenu, told: &CrumbMenuSetUps) {
    menu.popdown();
    until("the menu's set-up undone", || {
        told.borrow().last().is_some_and(|last| last.0.is_none())
    });
    until("the menu removed", || menu.parent().is_none());
}

/// The menu `crumbs` shows, once it shows one.
#[track_caller]
fn crumb_menu_shown(crumbs: &gtk::Box) -> gtk::PopoverMenu {
    until("a crumb's menu shown", || {
        atomos_desktop_kit::menu::shown(crumbs).is_some()
    });
    atomos_desktop_kit::menu::shown(crumbs).unwrap_or_else(|| panic!("no menu"))
}

fn crumb_menus() {
    let Header { window, bar, .. } = header_window(WIDTHS[1]);
    let crumbs = crumbs_of(&bar);
    let host: gtk::Box = crumbs[0]
        .parent()
        .and_downcast()
        .unwrap_or_else(|| panic!("the crumbs are in no box"));
    let told = CrumbMenuSetUps::default();
    bar.connect_setup_menu({
        let (told, host) = (told.clone(), host.clone());
        move |_, location| {
            told.borrow_mut().push((
                location.map(str::to_owned),
                atomos_desktop_kit::menu::shown(&host).is_some(),
            ));
        }
    });
    let secondary = |crumb: &gtk::Button| {
        crumb_gesture(crumb, false).emit_by_name::<()>("pressed", &[&1_i32, &4.0_f64, &4.0_f64]);
        drained();
    };
    // No menu where the app gave none, nor the menu keys.
    assert_eq!(bar.menu_model(), None);
    secondary(&crumbs[1]);
    assert!(crumbs[1].grab_focus());
    assert!(!crumb_menu_key(&bar));
    assert!(told.borrow().is_empty());
    assert!(atomos_desktop_kit::menu::shown(&host).is_none());
    let model = gio::Menu::new();
    label::append_entry(&model, Label::new("_Open"), "win.open-crumb", |message| {
        message.identifier.to_owned()
    });
    let notified = Rc::new(Cell::new(0));
    bar.connect_notify_local(Some("menu-model"), {
        let notified = notified.clone();
        move |_, _| notified.set(notified.get() + 1)
    });
    bar.set_menu_model(Some(model.upcast_ref::<gio::MenuModel>()));
    // Set again, nothing changes and nobody is told.
    bar.set_menu_model(Some(model.upcast_ref::<gio::MenuModel>()));
    assert_eq!(notified.get(), 1);
    // Told which location before the menu opens; no other while it is.
    secondary(&crumbs[1]);
    let menu = crumb_menu_shown(&host);
    assert_eq!(menu.menu_model(), Some(model.clone().upcast()));
    assert_eq!(*told.borrow(), [(Some("/docs".to_owned()), false)]);
    secondary(&crumbs[2]);
    assert_eq!(told.borrow().len(), 1);
    crumb_menu_closed(&menu, &told);
    told.borrow_mut().clear();
    // A touch's long press on the root's.
    crumb_gesture(&crumbs[0], true).emit_by_name::<()>("pressed", &[&4.0_f64, &4.0_f64]);
    let menu = crumb_menu_shown(&host);
    assert_eq!(
        told.borrow().first().cloned(),
        Some((Some("/".to_owned()), false))
    );
    crumb_menu_closed(&menu, &told);
    told.borrow_mut().clear();
    // The Menu key on the crumb that has the focus; elsewhere, it opens
    // nothing.
    assert!(crumbs[2].grab_focus());
    assert!(crumb_menu_key(&bar));
    let menu = crumb_menu_shown(&host);
    assert_eq!(
        told.borrow().first().cloned(),
        Some((Some(SHOWN.to_owned()), false))
    );
    crumb_menu_closed(&menu, &told);
    told.borrow_mut().clear();
    assert!(one_in::<gtk::ToggleButton>(&bar).grab_focus());
    assert!(crumb_menu_key(&bar));
    assert!(told.borrow().is_empty());
    assert!(atomos_desktop_kit::menu::shown(&host).is_none());
    // The crumbs made anew take an open menu with them, said closed.
    secondary(&crumbs_of(&bar)[1]);
    let menu = crumb_menu_shown(&host);
    bar.set_location("/docs");
    until("the menu's set-up undone", || {
        told.borrow().last().is_some_and(|last| last.0.is_none())
    });
    until("the menu removed", || menu.parent().is_none());
    told.borrow_mut().clear();
    secondary(&crumbs_of(&bar)[1]);
    let menu = crumb_menu_shown(&host);
    crumb_menu_closed(&menu, &told);
    // Its menu taken back, the keys are off again.
    bar.set_menu_model(None::<&gio::MenuModel>);
    assert!(crumbs_of(&bar)[1].grab_focus());
    assert!(!crumb_menu_key(&bar));
    window.destroy();
}

fn focus_kept() {
    let Header { window, bar, .. } = header_window(WIDTHS[1]);
    crumbs_of(&bar)[0].grab_focus();
    bar.set_location("/docs");
    let current = crumbs_of(&bar).pop().unwrap_or_else(|| panic!("no crumbs"));
    assert_eq!(crumb_name(&current), "docs");
    assert!(focus_in(&window, &current));
    // Elsewhere, the focus stays where it is.
    let toggle = one_in::<gtk::ToggleButton>(&bar);
    toggle.grab_focus();
    bar.set_location("/");
    assert!(focus_in(&window, &toggle));
    window.destroy();
}

fn keyboard_reaches() {
    let Header {
        window,
        bar,
        options,
    } = header_window(WIDTHS[1]);
    GtkWindowExt::set_focus(&window, None::<&gtk::Widget>);
    let mut reached = Vec::new();
    for _ in 0..16 {
        window.child_focus(gtk::DirectionType::TabForward);
        reached.extend(GtkWindowExt::focus(&window));
    }
    let mut wanted: Vec<gtk::Widget> = crumbs_of(&bar).into_iter().map(Cast::upcast).collect();
    wanted.push(one_in::<gtk::ToggleButton>(&bar).upcast());
    wanted.push(one_in::<gtk::ToggleButton>(&options).upcast());
    for widget in wanted {
        assert!(
            reached.contains(&widget),
            "the keyboard does not reach {}",
            widget.type_().name()
        );
    }
    window.destroy();
}

fn header_named() {
    for (mode, word) in MODES {
        let Header { window, bar, .. } = header_window(WIDTHS[1]);
        entered(&bar, mode);
        picture::presented(&window)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            accessibility::unnamed(&window),
            Vec::<String>::new(),
            "{word}"
        );
        let name = if mode == Mode::Path {
            "tree.txt".to_owned()
        } else {
            format!("tree-{word}.txt")
        };
        accessibility::compare(&accessibility::tree(&window), &golden(REFERENCES, &name))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        window.destroy();
    }
}

fn header_fits() {
    for (mode, word) in MODES {
        let Header { window, bar, .. } = header_window(WIDTHS[0]);
        entered(&bar, mode);
        assert_eq!(
            layout::fits(&window, WIDTHS[0], HEIGHT),
            Vec::<String>::new(),
            "{word}"
        );
        let (minimum, ..) = bar.measure(gtk::Orientation::Horizontal, -1);
        assert!(minimum <= 120, "{word}: the bar asks for {minimum} pixels");
        window.destroy();
    }
    // The crumbs' natural width grows with them.
    let bar = PathBar::new();
    let natural = |location: &str| {
        bar.set_location(location);
        bar.measure(gtk::Orientation::Horizontal, -1).1
    };
    assert!(natural("/") < natural(SHOWN));
}

fn modes_drawn() {
    for width in WIDTHS {
        for (mode, word) in MODES {
            let Header { window, bar, .. } = header_window(width);
            entered(&bar, mode);
            compared_with(&window, &format!("{word}-{width}"));
            window.destroy();
        }
    }
}

fn dark_drawn() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    drained();
    assert!(styles.is_dark());
    let Header { window, .. } = header_window(WIDTHS[0]);
    compared_with(&window, "dark-360");
    window.destroy();
    styles.set_color_scheme(adw::ColorScheme::Default);
    drained();
}
