// SPDX-License-Identifier: Apache-2.0

//! The patterns an app's views are made of, on a headless display: the
//! empty state -- its icon, title and button, the action the button runs,
//! the focus it takes, its picture and its accessibility tree -- and the
//! label colours, drawn in libadwaita's standalone form of each accent
//! colour in the light and the dark style, a title at a contrast of 4.5:1
//! at least and a swatch at 3:1 against the backgrounds they are drawn on;
//! and a search, whose Enter and match keys act on what is typed.

#[path = "common/app.rs"]
mod app;
#[path = "common/pictures.rs"]
mod pictures;

use std::cell::{Cell, RefCell};
use std::process::ExitCode;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::colour;
use atomos_desktop_kit::empty_state::EmptyState;
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program, WindowState};
use atomos_desktop_kit::search::Search;
use atomos_desktop_testkit::colour as measured;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::wait::{drained, until_undrained};
use atomos_desktop_testkit::{accessibility, layout, picture, typing};
use atomos_error::said;
use atomos_palette::Accent;

use app::{in_window, unwarned};
use pictures::golden;

/// The program the tests make an app of, whose start puts the kit's
/// stylesheet on the display.
static PROGRAM: Program = Program {
    identifier: "de.ts13.atomos.PatternsTest",
    name: "Patterns Test",
    summary: "Tests the kit's patterns",
    about: Label::new("_About Patterns Test"),
    domain: "atomos-patterns-test",
    stylesheet: "",
    licence: Licence::Apache20,
    origin: Origin {
        project: "libadwaita",
        version: "1.7",
        copyright: "Copyright The libadwaita Authors",
        authors: &["Alice Mikhaylenko"],
        licence: Licence::Lgpl21OrLater,
    },
    sources: &[],
    manual: "desktop/patterns-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
};

/// libadwaita 1.7's backgrounds a row or a title sits on in the light
/// style, as its `defaults-light.css` defines them (`window_bg_color` and
/// `dialog_bg_color` #fafafb; `view_bg_color`, `card_bg_color` and
/// `popover_bg_color` #ffffff), each red, green and blue of 255.
const LIGHT: [[u8; 3]; 2] = [[0xfa, 0xfa, 0xfb], [0xff, 0xff, 0xff]];

/// libadwaita 1.7's backgrounds in the dark style, its `defaults-dark.css`:
/// `window_bg_color` #222226, `view_bg_color` #1d1d20, `dialog_bg_color`
/// and `popover_bg_color` #36363a; `card_bg_color`, white at 8 %, laid
/// over the window's and, for the swatch alone, the dialog's.
const DARK: [[u8; 3]; 3] = [[0x22, 0x22, 0x26], [0x1d, 0x1d, 0x20], [0x36, 0x36, 0x3a]];

/// The opacity of the dark style's card over what it lies on.
const DARK_CARD: f64 = 0.08;

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "the_empty_state_shows_its_icon_title_and_button",
            empty_state_shown,
        ),
        Test::new(
            "the_empty_state_s_button_runs_its_action",
            empty_state_acted,
        ),
        Test::new(
            "the_empty_state_gives_the_focus_to_its_button",
            empty_state_focused,
        ),
        Test::new(
            "the_empty_state_is_drawn_and_named_in_the_smallest_window",
            empty_state_drawn,
        ),
        Test::new(
            "every_colour_is_drawn_in_libadwaita_s_standalone_form_in_both_styles",
            colours_drawn,
        ),
        Test::new(
            "a_widget_keeps_the_class_of_one_colour_at_most",
            colours_applied,
        ),
        Test::new("enter_in_a_search_acts_on_what_is_typed", search_entered),
        Test::new(
            "a_match_s_key_in_a_search_finds_in_what_is_typed",
            search_matched,
        ),
    ];
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The empty state of a list of alarms, as an app's interface definition
/// writes it: the type made by GtkBuilder from its name.
fn alarms_state() -> EmptyState {
    EmptyState::ensure_type();
    let builder = gtk::Builder::from_string(
        r#"<interface>
             <object class="AtomosKitEmptyState" id="state">
               <property name="icon-name">alarm-symbolic</property>
               <property name="title">No Alarms</property>
               <property name="label">_Add Alarm</property>
               <property name="action-name">win.new</property>
             </object>
           </interface>"#,
    );
    builder
        .object::<EmptyState>("state")
        .unwrap_or_else(|| panic!("the interface makes the state"))
}

fn empty_state_shown() {
    let state = EmptyState::new("timer-symbolic", "No Timers", "_Add Timer", "win.new");
    let page = state.status_page();
    let button = state.button();
    assert_eq!(page.icon_name().as_deref(), Some("timer-symbolic"));
    assert_eq!(page.title(), "No Timers");
    assert_eq!(button.label().as_deref(), Some("_Add Timer"));
    assert!(button.uses_underline());
    assert!(button.can_shrink());
    assert_eq!(button.halign(), gtk::Align::Center);
    assert_eq!(button.action_name().as_deref(), Some("win.new"));
    for class in ["pill", "suggested-action"] {
        assert!(button.has_css_class(class), "{class}");
    }
    assert_eq!(page.child().as_ref(), Some(button.upcast_ref()));
    // Each property is read back, and followed as it changes.
    assert_eq!(
        (
            state.icon_name(),
            state.title(),
            state.label(),
            state.action_name()
        ),
        (
            "timer-symbolic".to_owned(),
            "No Timers".to_owned(),
            "_Add Timer".to_owned(),
            Some("win.new".to_owned())
        )
    );
    state.set_icon_name("stopwatch-symbolic");
    state.set_title("No Stopwatches");
    state.set_label("_Add Stopwatch");
    state.set_action_name(None::<&str>);
    assert_eq!(page.icon_name().as_deref(), Some("stopwatch-symbolic"));
    assert_eq!(page.title(), "No Stopwatches");
    assert_eq!(button.label().as_deref(), Some("_Add Stopwatch"));
    assert_eq!(button.action_name(), None);
    // Made by GtkBuilder from an interface definition, alike.
    let built = alarms_state();
    assert_eq!(built.status_page().title(), "No Alarms");
    assert_eq!(built.button().label().as_deref(), Some("_Add Alarm"));
    assert_eq!(built.button().action_name().as_deref(), Some("win.new"));
    unwarned();
}

fn empty_state_acted() {
    let state = alarms_state();
    let window = in_window(&PROGRAM, &state, 360, 294);
    let added = Rc::new(Cell::new(0));
    let action = gio::SimpleAction::new("new", None);
    let count = Rc::clone(&added);
    action.connect_activate(move |_, _| count.set(count.get() + 1));
    window.add_action(&action);
    drained();
    assert!(state.button().is_sensitive(), "the action is found");
    state.button().emit_clicked();
    assert_eq!(added.get(), 1);
    // Enter and Space activate it, as every button: GTK shows it pressed
    // a moment and then clicks it.
    assert!(state.button().activate());
    until_undrained("the button's second activation", || added.get() == 2);
    window.destroy();
    unwarned();
}

fn empty_state_focused() {
    let state = alarms_state();
    let window = in_window(&PROGRAM, &state, 360, 294);
    // A button whose action is not found is insensitive, and takes no
    // focus: the window's action first.
    assert!(!state.grab_focus());
    window.add_action(&gio::SimpleAction::new("new", None));
    drained();
    assert!(state.grab_focus());
    // The window's focus, whether the headless display made it active or
    // not.
    assert!(state.button().is_focus());
    window.destroy();
    unwarned();
}

fn empty_state_drawn() {
    let state = alarms_state();
    let window = in_window(&PROGRAM, &state, 360, 294);
    // Drawn as an app shows it: its action there, the button sensitive.
    window.add_action(&gio::SimpleAction::new("new", None));
    drained();
    assert!(state.button().is_sensitive());
    assert_eq!(layout::fits(&window, 360, 294), Vec::<String>::new());
    let tree = accessibility::tree(&window);
    accessibility::compare(&tree, &golden("empty-state", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(tree.contains("No Alarms"), "{tree}");
    assert_eq!(accessibility::unnamed(&window), Vec::<String>::new());
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("empty-state", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    unwarned();
}

/// The backgrounds of a style a coloured title is written on, each in
/// channels of 255: the opaque ones, and in the dark style the card laid
/// over the window. A card inside a dialog has no coloured title: there
/// libadwaita's red reaches 4.1:1 alone (R23.16).
fn text_backgrounds(dark: bool) -> Vec<[f64; 3]> {
    let mut all = opaque(dark);
    if dark {
        all.push(card_over(DARK[0]));
    }
    all
}

/// The backgrounds a swatch is drawn on: every one, the card in a dialog
/// too.
fn mark_backgrounds(dark: bool) -> Vec<[f64; 3]> {
    let mut all = text_backgrounds(dark);
    if dark {
        all.push(card_over(DARK[2]));
    }
    all
}

/// A style's opaque backgrounds, in channels of 255.
fn opaque(dark: bool) -> Vec<[f64; 3]> {
    if dark { DARK.to_vec() } else { LIGHT.to_vec() }
        .into_iter()
        .map(|colour| colour.map(f64::from))
        .collect()
}

/// The dark style's card laid over `under`.
fn card_over(under: [u8; 3]) -> [f64; 3] {
    under.map(|channel| f64::from(channel) * (1.0 - DARK_CARD) + 255.0 * DARK_CARD)
}

/// Each colour's title and swatch drawn in `scheme`'s style: libadwaita's
/// standalone form of the colour, within a step of 255, the title at a
/// contrast of 4.5:1 at least on every background it is written on, the
/// swatch at 3:1 at least on every background.
fn drawn_in(scheme: adw::ColorScheme, dark: bool) {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(scheme);
    drained();
    assert_eq!(styles.is_dark(), dark);
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let swatch = gtk::Box::builder().css_classes(["colour-swatch"]).build();
    let title = gtk::Label::builder()
        .label("Tea")
        .css_classes(["coloured"])
        .build();
    row.append(&swatch);
    row.append(&title);
    let window = in_window(&PROGRAM, &row, 360, 294);
    for colour in Accent::ALL {
        colour::apply(&row, Some(colour));
        picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
        let expected = measured::standalone(colour, dark);
        let written = measured::channels(&title.color());
        for (drawn, wanted) in written.iter().zip(expected) {
            assert!(
                (drawn - wanted).abs() <= 1.0,
                "{colour:?}, dark {dark}: drawn {written:?}, libadwaita's {expected:?}"
            );
        }
        for background in text_backgrounds(dark) {
            let ratio = measured::contrast(written, background);
            assert!(
                ratio >= measured::TEXT_CONTRAST,
                "{colour:?}, dark {dark}: the title {ratio:.2}:1 on {background:?}"
            );
        }
        for background in mark_backgrounds(dark) {
            let ratio = measured::contrast(written, background);
            assert!(
                ratio >= measured::MARK_CONTRAST,
                "{colour:?}, dark {dark}: the swatch {ratio:.2}:1 on {background:?}"
            );
        }
        // The swatch is a round mark of 12 pixels, filled in the colour.
        assert!(swatch.width() >= 12 && swatch.height() >= 12);
        let (filled, alpha) =
            measured::centre(&swatch).unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(alpha, 255, "{colour:?}: the swatch's centre is filled");
        for (drawn, wanted) in filled.into_iter().zip(expected) {
            assert!(
                (drawn - wanted).abs() <= 1.0,
                "{colour:?}, dark {dark}: the swatch is {filled:?}"
            );
        }
    }
    window.destroy();
    styles.set_color_scheme(adw::ColorScheme::Default);
    drained();
    unwarned();
}

fn colours_drawn() {
    drawn_in(adw::ColorScheme::ForceLight, false);
    drawn_in(adw::ColorScheme::ForceDark, true);
}

/// The colour classes of a widget.
fn colour_classes(widget: &gtk::Widget) -> Vec<String> {
    widget
        .css_classes()
        .iter()
        .filter(|class| class.starts_with("colour-"))
        .map(ToString::to_string)
        .collect()
}

fn colours_applied() {
    let widget: gtk::Widget = gtk::Label::builder()
        .css_classes(["title"])
        .build()
        .upcast();
    colour::apply(&widget, Some(Accent::Teal));
    assert_eq!(colour_classes(&widget), ["colour-teal"]);
    colour::apply(&widget, Some(Accent::Slate));
    assert_eq!(colour_classes(&widget), ["colour-slate"]);
    colour::apply(&widget, None);
    assert_eq!(colour_classes(&widget), Vec::<String>::new());
    // The widget's own classes are left alone throughout.
    assert!(widget.has_css_class("title"));
    unwarned();
}

/// What a search and its keys did, in order.
type Log = Rc<RefCell<Vec<String>>>;

/// A search entry joined to a search, an Enter and the match keys that
/// write what they do into a log, and the count of the `search-changed`
/// signals GTK emitted, counted after the kit's own handler has run.
fn logged_search() -> (gtk::SearchEntry, Search, Log, Rc<Cell<u32>>) {
    let entry = gtk::SearchEntry::new();
    let log: Log = Rc::default();
    let written = |what: &'static str| {
        let log = Rc::clone(&log);
        move || log.borrow_mut().push(what.to_owned())
    };
    let searched = Rc::clone(&log);
    let search = Search::new(&entry, move |text| {
        searched.borrow_mut().push(format!("search {text}"));
    });
    search.on_enter(written("enter"));
    search.on_next_match(written("next"));
    search.on_previous_match(written("previous"));
    let changes: Rc<Cell<u32>> = Rc::default();
    let counted = Rc::clone(&changes);
    entry.connect_search_changed(move |_| counted.set(counted.get() + 1));
    (entry, search, log, changes)
}

/// Enter pressed in the turn a text is typed -- before GTK says the text
/// changed, a delay after the last key -- searches what is typed and then
/// acts; the change GTK says after for that text searches nothing again,
/// and an Enter after a search of what is typed acts alone. A widget
/// without a text takes no Enter.
fn search_entered() {
    let (entry, _search, log, changes) = logged_search();
    entry.set_text("bergen");
    assert_eq!(changes.get(), 0, "GTK says the change later");
    assert!(typing::enter(&entry));
    assert_eq!(changes.get(), 0, "Enter does not bring GTK's word forward");
    assert_eq!(*log.borrow(), ["search bergen", "enter"]);
    until_undrained("GTK's word of the change", || changes.get() == 1);
    assert_eq!(*log.borrow(), ["search bergen", "enter"]);

    // GTK says an emptied search at once, the next text after its delay.
    entry.set_text("");
    assert_eq!(*log.borrow(), ["search bergen", "enter", "search "]);
    entry.set_text("oslo");
    until_undrained("the next text's search", || log.borrow().len() == 4);
    assert_eq!(
        *log.borrow(),
        ["search bergen", "enter", "search ", "search oslo"]
    );
    assert!(typing::enter(&entry));
    assert_eq!(
        *log.borrow(),
        ["search bergen", "enter", "search ", "search oslo", "enter"]
    );

    assert!(!typing::enter(&gtk::Button::new()));
}

/// A match's key pressed in the turn a text is typed -- Ctrl+G, Shift+Ctrl+G
/// or a key the app binds to them -- searches what is typed and then finds;
/// a text the app sets and searches at once is searched once, and the
/// search says what it searched last.
fn search_matched() {
    let (entry, search, log, _) = logged_search();
    entry.set_text("alpha");
    entry.emit_next_match();
    assert_eq!(*log.borrow(), ["search alpha", "next"]);
    // Emptied, which GTK says at once, then typed anew.
    entry.set_text("");
    entry.set_text("beta");
    entry.emit_previous_match();
    assert_eq!(
        *log.borrow(),
        ["search alpha", "next", "search ", "search beta", "previous"]
    );
    entry.set_text("");
    entry.set_text("gamma");
    search.search_typed();
    search.search_typed();
    assert_eq!(
        *log.borrow(),
        [
            "search alpha",
            "next",
            "search ",
            "search beta",
            "previous",
            "search ",
            "search gamma"
        ]
    );
    assert!(format!("{search:?}").starts_with("Search { searched: Some(\"gamma\"), entry: "));
}
