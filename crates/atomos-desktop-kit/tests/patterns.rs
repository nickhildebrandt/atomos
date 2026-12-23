// SPDX-License-Identifier: Apache-2.0

//! The patterns an app's views are made of, on a headless display: the
//! empty state -- its icon, title and button, the action the button runs,
//! the focus it takes, its picture and its accessibility tree, and what
//! each of its kinds shows -- and the
//! label colours, drawn in libadwaita's standalone form of each accent
//! colour in the light and the dark style, a title at a contrast of 4.5:1
//! at least and a swatch at 3:1 against the backgrounds they are drawn on;
//! a search, whose Enter and match keys act on what is typed; and the
//! context menu, held where it opens and drawn whole as its content grows.

#[path = "common/app.rs"]
mod app;
#[path = "common/line.rs"]
mod line;
#[path = "common/pictures.rs"]
mod pictures;
#[path = "common/widgets.rs"]
mod widgets;

use std::cell::{Cell, RefCell};
use std::process::ExitCode;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::empty_state::{EmptyState, Kind, SEARCH_ICON};
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program, WindowState};
use atomos_desktop_kit::search::Search;
use atomos_desktop_kit::{colour, menu};
use atomos_desktop_testkit::colour as measured;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::menu::context_violations;
use atomos_desktop_testkit::wait::{drained, until_undrained};
use atomos_desktop_testkit::{accessibility, layout, picture, typing};
use atomos_error::said;
use atomos_palette::Accent;

use app::{in_window, unwarned};
use pictures::golden;
use widgets::descendants;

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
    command_line: &line::LINE,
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
            "each_kind_shows_its_own_icon_and_a_button_only_where_it_acts",
            kinds_shown,
        ),
        Test::new(
            "the_kind_and_the_hint_are_written_in_an_interface_definition",
            kinds_built,
        ),
        Test::new(
            "the_hint_is_shown_as_text_and_never_read_as_markup",
            hint_as_text,
        ),
        Test::new(
            "a_compact_state_takes_libadwaita_s_compact_style",
            compact_state,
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
        Test::new(
            "a_context_menu_points_where_it_opens_and_goes_once_closed",
            context_menu_placed,
        ),
        Test::new(
            "a_context_menu_gives_the_focus_back_as_it_closes",
            context_menu_refocused,
        ),
        // Last: GTK draws text a little differently after its text was
        // scaled, even once it is scaled back.
        Test::new(
            "a_context_menu_ends_as_far_below_its_last_item_as_above_its_first",
            context_menu_whole,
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
    let state = glib::Object::builder::<EmptyState>()
        .property("icon-name", "timer-symbolic")
        .property("title", "No Timers")
        .property("label", "_Add Timer")
        .property("action-name", "win.new")
        .build();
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

/// The kinds of R23.6 (the brief's item 1, decision 0267): an empty view
/// shows the app's icon and its add button; a search without results the
/// search's icon and never a button, whatever the app gave; a failed view
/// what failed, what to do, and the button that mends it where it has one.
/// Oracle: the rulebook's R23.6; technique: equivalence partitioning over
/// the three kinds crossed with an action given or not.
fn kinds_shown() {
    let state = glib::Object::builder::<EmptyState>()
        .property("icon-name", "folder-symbolic")
        .property("title", "No Files")
        .property("label", "_Add Files")
        .property("action-name", "win.add")
        .build();
    let page = state.status_page();
    let button = state.button();
    assert_eq!(state.kind(), Kind::Empty, "the kind an app writes least");
    assert_eq!(page.icon_name().as_deref(), Some("folder-symbolic"));
    assert!(button.is_visible());
    // An empty view a person adds nothing to: no action, no button.
    state.set_action_name(None::<&str>);
    assert!(!button.is_visible());
    state.set_action_name(Some("win.add"));
    state.set_label("");
    assert!(!button.is_visible(), "a button without words is not shown");
    state.set_label("_Add Files");
    assert!(button.is_visible());
    // A search without results: the search's icon, whatever the app's is,
    // and no button, whatever it gave.
    state.set_kind(Kind::NoResults);
    assert_eq!(page.icon_name().as_deref(), Some(SEARCH_ICON));
    assert!(!button.is_visible());
    state.set_icon_name("user-trash-symbolic");
    assert_eq!(page.icon_name().as_deref(), Some(SEARCH_ICON));
    // A failed view: the app's icon again, and its button that mends.
    state.set_kind(Kind::Failed);
    assert_eq!(page.icon_name().as_deref(), Some("user-trash-symbolic"));
    assert!(button.is_visible());
    for kind in [Kind::Empty, Kind::Failed] {
        assert!(kind.has_button(), "{kind:?}");
    }
    assert!(!Kind::NoResults.has_button());
    // The two kinds without an add button, set as the state is made.
    let none = glib::Object::builder::<EmptyState>()
        .property("kind", Kind::NoResults)
        .property("title", "No Results")
        .build();
    assert_eq!(
        (none.kind(), none.status_page().title().to_string()),
        (Kind::NoResults, "No Results".to_owned())
    );
    assert_eq!(none.status_page().icon_name().as_deref(), Some(SEARCH_ICON));
    assert!(!none.button().is_visible());
    let failed = glib::Object::builder::<EmptyState>()
        .property("kind", Kind::Failed)
        .property("icon-name", "camera-disabled-symbolic")
        .property("title", "No Camera Found")
        .property("description", "Connect a camera.")
        .build();
    let page = failed.status_page();
    assert_eq!(failed.kind(), Kind::Failed);
    assert_eq!(
        page.icon_name().as_deref(),
        Some("camera-disabled-symbolic")
    );
    assert_eq!(page.title(), "No Camera Found");
    assert_eq!(page.description().as_deref(), Some("Connect a camera."));
    assert!(!failed.button().is_visible(), "no action given");
    assert!(!failed.grab_focus(), "nothing to focus without a button");
    unwarned();
}

/// An interface definition writes the kind by its nick and the hint as a
/// property, as the apps' templates do (R23.6).
fn kinds_built() {
    EmptyState::ensure_type();
    let builder = gtk::Builder::from_string(
        r#"<interface>
             <object class="AtomosKitEmptyState" id="none">
               <property name="kind">no-results</property>
               <property name="title">No Results Found</property>
               <property name="description">Try a different search</property>
               <property name="compact">true</property>
             </object>
             <object class="AtomosKitEmptyState" id="failed">
               <property name="kind">failed</property>
               <property name="icon-name">dialog-error-symbolic</property>
               <property name="title">Unable to Access the Folder</property>
             </object>
           </interface>"#,
    );
    let none = builder
        .object::<EmptyState>("none")
        .unwrap_or_else(|| panic!("the interface makes the state"));
    assert_eq!(none.kind(), Kind::NoResults);
    assert_eq!(none.status_page().icon_name().as_deref(), Some(SEARCH_ICON));
    assert_eq!(none.description(), "Try a different search");
    assert_eq!(
        none.status_page().description().as_deref(),
        Some("Try a different search")
    );
    assert!(none.compact());
    let failed = builder
        .object::<EmptyState>("failed")
        .unwrap_or_else(|| panic!("the interface makes the state"));
    assert_eq!(failed.kind(), Kind::Failed);
    assert_eq!(
        failed.status_page().icon_name().as_deref(),
        Some("dialog-error-symbolic")
    );
    assert_eq!(failed.status_page().title(), "Unable to Access the Folder");
    unwarned();
}

/// A hint may hold a name or a reason the app did not write -- a folder's
/// name, an error's words -- and shows them as they are: Pango markup in
/// one would end the hint or change it (R13.2's "said as it is").
fn hint_as_text() {
    let state = glib::Object::builder::<EmptyState>()
        .property("kind", Kind::Failed)
        .property("icon-name", "dialog-error-symbolic")
        .property("title", "Unable to Access \u{201c}Tom & Jerry\u{201d}")
        .property(
            "description",
            "The folder <b>Tom & Jerry</b> could not be read",
        )
        .build();
    let window = in_window(&PROGRAM, &state, 360, 294);
    assert_eq!(
        state.description(),
        "The folder <b>Tom & Jerry</b> could not be read"
    );
    let shown: Vec<String> = descendants(state.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .filter(WidgetExt::is_visible)
        .map(|label| label.text().to_string())
        .collect();
    assert!(
        shown.contains(&"The folder <b>Tom & Jerry</b> could not be read".to_owned()),
        "{shown:?}"
    );
    // No hint, no line for one: the title alone is shown.
    state.set_description("");
    let shown: Vec<String> = descendants(state.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .filter(WidgetExt::is_visible)
        .map(|label| label.text().to_string())
        .collect();
    assert_eq!(shown, ["Unable to Access \u{201c}Tom & Jerry\u{201d}"]);
    window.destroy();
    unwarned();
}

/// A state in a popover, a sidebar or a dialog's list is drawn in
/// libadwaita's compact style of the status page, and in the full one
/// again once it is not.
fn compact_state() {
    let state = glib::Object::builder::<EmptyState>()
        .property("kind", Kind::NoResults)
        .property("title", "No Results")
        .build();
    assert!(!state.compact());
    assert!(!state.status_page().has_css_class("compact"));
    state.set_compact(true);
    assert!(state.status_page().has_css_class("compact"));
    state.set_compact(false);
    assert!(!state.status_page().has_css_class("compact"));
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

/// GTK's dots per inch, in 1024ths, of text scaled by one and a half, as
/// the desktop's large text sets it.
const LARGE_TEXT_DPI: i32 = 96 * 1024 * 3 / 2;

/// A context menu of four groups, as Files's menu of a selection: keys
/// beside some items, and two items shown only while their actions are
/// enabled -- one is, one is not.
#[expect(
    clippy::disallowed_methods,
    reason = "the test builds the menu its checks read, as GTK lets any app build it (ci/owners.tsv)"
)]
fn context_model() -> gio::Menu {
    let model = gio::Menu::new();
    let group = |items: &[(&str, &str, Option<&str>)]| {
        let group = gio::Menu::new();
        for &(label, action, key) in items {
            let item = gio::MenuItem::new(Some(label), Some(action));
            if let Some(key) = key {
                item.set_attribute_value("accel", Some(&key.to_variant()));
            }
            if action == "menu.disabled" || label == "Mo_ve to Trash" {
                item.set_attribute_value("hidden-when", Some(&"action-disabled".to_variant()));
            }
            group.append_item(&item);
        }
        model.append_section(None, &group);
    };
    group(&[("_Open", "menu.enabled", Some("<Control>o"))]);
    group(&[("Open in _Console", "menu.enabled", None)]);
    group(&[
        ("Cu_t", "menu.enabled", Some("<Control>x")),
        ("_Copy", "menu.enabled", Some("<Control>c")),
    ]);
    group(&[
        ("Rena_me\u{2026}", "menu.enabled", Some("F2")),
        ("Mo_ve to Trash", "menu.enabled", Some("Delete")),
        ("_Restore From Trash", "menu.disabled", None),
    ]);
    model
}

/// A window holding a list in a host, the actions of [`context_model`]
/// on it: the window, the host and the list.
fn context_window() -> (adw::ApplicationWindow, adw::Bin, gtk::ListView) {
    let rows = gtk::StringList::new(&["first", "second"]);
    let list = gtk::ListView::new(
        Some(gtk::NoSelection::new(Some(rows))),
        Some(gtk::SignalListItemFactory::new()),
    );
    list.set_margin_start(30);
    list.set_margin_top(20);
    let host = adw::Bin::builder().child(&list).build();
    let window = in_window(&PROGRAM, &host, 480, 400);
    let actions = gio::SimpleActionGroup::new();
    actions.add_action(&gio::SimpleAction::new("enabled", None));
    let disabled = gio::SimpleAction::new("disabled", None);
    disabled.set_enabled(false);
    actions.add_action(&disabled);
    window.insert_action_group("menu", Some(&actions));
    (window, host, list)
}

/// The kit's context menu points at the pixel of the point it opens at,
/// or at the whole of the widget it is for, in its host's space; a widget
/// in no window leaves it pointing at the host. It has no arrow, opens at
/// the point's start, and is taken away from its host once closed, or
/// with its host as its window goes, open or closing; one taken away
/// before it opens is not opened, and one asked for while another is open
/// is closed and taken away.
///
/// Verifies: R23.18. Technique: equivalence classes of where a menu points
/// and of how it ends. Oracle: the pointed rectangle, the host's children
/// and GTK's silence.
fn context_menu_placed() {
    let (window, host, list) = context_window();
    let model = context_model();
    let at = menu::context(&host, &list, &model, Some((5.6, 7.2)));
    assert_eq!(at.parent().as_ref(), Some(host.upcast_ref::<gtk::Widget>()));
    assert!(!at.has_arrow());
    assert_eq!(at.halign(), gtk::Align::Start);
    assert_eq!(
        at.pointing_to(),
        (true, gtk::gdk::Rectangle::new(35, 27, 1, 1))
    );
    let whole = menu::context(&host, &list, &model, None);
    assert_eq!(
        whole.pointing_to(),
        (
            true,
            gtk::gdk::Rectangle::new(30, 20, list.width(), list.height())
        )
    );
    let elsewhere = menu::context(&host, &gtk::Label::new(None), &model, Some((1.0, 1.0)));
    assert!(!elsewhere.pointing_to().0);
    // Weston grants no grab a press did not ask for; the menu is shown
    // without one.
    at.set_autohide(false);
    menu::open(&at);
    // Taken away before it opens, a menu is not opened.
    menu::open(&whole);
    whole.unparent();
    until_undrained("the menu asked first shown", || at.is_mapped());
    assert!(!whole.is_visible());
    // Asked for again before the first opened, a second menu is closed
    // and taken away; the first stays open.
    let again = menu::context(&host, &list, &model, None);
    again.set_autohide(false);
    menu::open(&again);
    until_undrained("the second menu taken away", || again.parent().is_none());
    assert!(!again.is_visible());
    assert!(at.is_mapped());
    // Never shown, the other is never closed: taken away here.
    elsewhere.unparent();
    at.popdown();
    let list: gtk::Widget = list.upcast();
    until_undrained("the closed menu taken away", || {
        host.last_child().as_ref() == Some(&list)
    });
    assert_eq!(host.first_child().as_ref(), Some(&list));
    window.destroy();
    // A menu open, or closed and not yet taken away, as its window goes
    // goes with its host, which GTK would otherwise finalize holding it.
    for closing in [false, true] {
        let (window, host, list) = context_window();
        let open = menu::context(&host, &list, &model, None);
        open.set_autohide(false);
        menu::open(&open);
        until_undrained("the menu shown", || open.is_mapped());
        if closing {
            open.popdown();
        }
        window.destroy();
        // Nothing here holds the window or the host: finalized, the host
        // took its handlers.
        drop((window, host, list));
        drained();
        assert_eq!(open.parent(), None);
    }
    unwarned();
}

/// The kit's context menu gives the focus back as it closes: to the
/// widget that had it before the menu was made, or to the widget the menu
/// is for where none had it -- not to the window's first widget, where GTK
/// puts it when no ancestor of the menu takes it. A focus moved out of the
/// open menu stays where it went. The focus going into the menu does not
/// leave the host.
///
/// Verifies: R23.18. Technique: state transition, each way the focus can
/// stand as the menu closes. Oracle: the window's focus widget.
#[expect(
    clippy::disallowed_methods,
    reason = "the test builds the buttons the focus stands on, as GTK lets any app (ci/owners.tsv)"
)]
fn context_menu_refocused() {
    let first = gtk::Button::with_label("first");
    let second = gtk::Button::with_label("second");
    let host = gtk::Box::new(gtk::Orientation::Vertical, 0);
    host.append(&first);
    host.append(&second);
    let left = Rc::new(Cell::new(0));
    let leaving = gtk::EventControllerFocus::new();
    leaving.connect_leave({
        let left = left.clone();
        move |_| left.set(left.get() + 1)
    });
    host.add_controller(leaving);
    let window = in_window(&PROGRAM, &host, 320, 240);
    let model = context_model();
    let focused = || gtk::prelude::GtkWindowExt::focus(&window);
    let closed = |before: Option<&gtk::Button>, owner: &gtk::Button, away: Option<&gtk::Button>| {
        gtk::prelude::GtkWindowExt::set_focus(&window, before);
        let leaves = left.get();
        let menu = menu::context(&host, owner, &model, None);
        menu.set_autohide(false);
        menu::open(&menu);
        until_undrained("the menu shown", || menu.is_mapped());
        assert!(menu.child_focus(gtk::DirectionType::TabForward));
        assert!(focused().is_some_and(|focus| focus.is_ancestor(&menu)));
        if let Some(away) = away {
            assert!(away.grab_focus());
        }
        menu.popdown();
        drained();
        // The focus went into the menu and back, and never left the host,
        // which holds the menu: a focus controller there is not told.
        assert_eq!(left.get(), leaves);
        focused()
    };
    let widget = |button: &gtk::Button| Some(button.clone().upcast::<gtk::Widget>());
    assert_eq!(closed(Some(&second), &first, None), widget(&second));
    assert_eq!(closed(None, &second, None), widget(&second));
    assert_eq!(closed(Some(&second), &second, Some(&first)), widget(&first));
    window.destroy();
    unwarned();
}

/// The kit's context menu, opened as soon as it is made -- GTK adds the
/// separators between its groups after it is made --, is shown once its
/// content is built, and drawn whole: as high as its content, its last item as far above its
/// lower edge as its first is below its upper one; at the text's own size
/// and at large text.
///
/// Verifies: R23.18. Technique: boundary values of the text's size, with a
/// content that grows after the menu is made. Oracle:
/// `context_violations`, the testkit's measurement of the drawn menu.
fn context_menu_whole() {
    let settings = gtk::Settings::default().unwrap_or_else(|| panic!("no GTK settings"));
    for dpi in [-1, LARGE_TEXT_DPI] {
        settings.set_gtk_xft_dpi(dpi);
        drained();
        let (window, host, list) = context_window();
        let opened = menu::context(&host, &list, &context_model(), Some((10.0, 10.0)));
        opened.set_autohide(false);
        let made = opened.measure(gtk::Orientation::Vertical, -1).1;
        let at_showing = Rc::new(Cell::new(0));
        opened.connect_map({
            let at_showing = at_showing.clone();
            move |menu| at_showing.set(menu.measure(gtk::Orientation::Vertical, -1).1)
        });
        menu::open(&opened);
        until_undrained(&format!("the menu shown at {dpi}"), || opened.is_mapped());
        until_undrained(&format!("the menu laid out whole at {dpi}"), || {
            context_violations(&opened).is_empty()
        });
        assert!(
            context_violations(&opened).is_empty(),
            "at {dpi}: {:?}",
            context_violations(&opened)
        );
        // The content grew after the menu was made -- the case --, and the
        // menu was shown with it grown.
        let content = opened.measure(gtk::Orientation::Vertical, -1).1;
        assert!(content > made, "at {dpi}");
        assert_eq!(at_showing.get(), content, "at {dpi}");
        opened.popdown();
        window.destroy();
    }
    settings.set_gtk_xft_dpi(-1);
    drained();
    unwarned();
}
