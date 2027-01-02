// SPDX-License-Identifier: GPL-3.0-or-later

//! What apps provide the shell (decision 0262), as a person meets it: the
//! providers the fixture's desktop entries declare by `Implements=` -- the
//! Clocks live items, date-menu entries and a search, the Files a search --
//! each played by a fake of the testkit's that owns the app's name on the
//! test's bus and serves the interfaces there, recording the actions the
//! shell runs. The test's bus starts no app: a provider that is not
//! played answers nothing, as a hung or missing one does. A live item's
//! label colour is drawn as the kit's swatch, held to libadwaita's
//! standalone colour and to its contrast on every fill of the bar.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use adw::prelude::*;
use atomos_dbus::value::Value;
use atomos_desktop_entry::installed::Installed as Table;
use atomos_desktop_kit::carried;
use atomos_desktop_testkit::activation::App;
use atomos_desktop_testkit::colour as measured;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal;
use atomos_desktop_testkit::{picture, typing, wait};
use atomos_journal::message::shell::SHELL_BUS_NOT_REACHED;
use atomos_journal::{Priority, Recording};
use atomos_palette::Accent;
use atomos_shell::application;
use atomos_shell::connection::Request;
use atomos_shell::date_menu::{self, DateMenu, OPEN_ENTRY};
use atomos_shell::overview::{
    DEFAULT_RESULT, LAUNCH_SEARCH, OPEN_RESULT, Overview, SEARCH_CHARACTERS, SEARCH_ENTERED,
};
use atomos_shell::panel::{self, RUN_LIVE_ACTION};
use atomos_shell::provided::Provided;
use atomos_shell::provided_item::ProvidedItem;
use atomos_shell::providers::{self, Declared};
use atomos_shell::role::Role;
use atomos_shell::search_section::SearchSection;
use atomos_shell::state::State;
use atomos_shell::wall_clock;
use atomos_shell_interface::interface::{ITEMS_CHANGED, Interface};
use atomos_shell_interface::serving::List;
use atomos_shell_model::clock::Format;
use atomos_shell_model::desktop::Client;
use atomos_shell_model::provided::{Action, Button, Item, Kind, Meta, SEARCH, Time};

use crate::launching::bus;
use crate::panel::{opened, panel};
use crate::{
    descendants, drained, looks, overview_told, registered, said, state, test, texts, told,
    until_undrained,
};

pub(crate) fn providers_tests() -> Vec<Test> {
    vec![
        test(
            "providers::the_providers_are_the_image_s_entries_that_declare_a_kind",
            the_providers_are_the_image_s_entries_that_declare_a_kind,
        ),
        test(
            "providers::a_running_provider_s_live_items_show_in_the_top_bar",
            a_running_provider_s_live_items_show_in_the_top_bar,
        ),
        test(
            "providers::a_live_item_s_colour_is_its_swatch_in_the_top_bar_on_every_fill",
            a_live_item_s_colour_is_its_swatch_in_the_top_bar_on_every_fill,
        ),
        test(
            "providers::the_date_menu_asks_its_providers_as_it_opens",
            the_date_menu_asks_its_providers_as_it_opens,
        ),
        test(
            "providers::the_overview_shows_each_provider_s_results_under_the_apps",
            the_overview_shows_each_provider_s_results_under_the_apps,
        ),
        test(
            "providers::a_section_answering_last_takes_its_provider_s_place",
            a_section_answering_last_takes_its_provider_s_place,
        ),
        test(
            "providers::a_return_before_the_answer_opens_the_folder_marked_first",
            a_return_before_the_answer_opens_the_folder_marked_first,
        ),
        test(
            "providers::return_opens_the_first_provider_result_where_no_app_is_found_else_the_app",
            return_opens_the_first_provider_result_where_no_app_is_found_else_the_app,
        ),
        test(
            "providers::a_late_or_unreadable_answer_is_passed_over",
            a_late_or_unreadable_answer_is_passed_over,
        ),
        test(
            "providers::without_a_bus_or_a_provider_nothing_is_asked",
            without_a_bus_or_a_provider_nothing_is_asked,
        ),
        test(
            "providers::each_component_reaches_the_providers_its_own_way",
            each_component_reaches_the_providers_its_own_way,
        ),
        test(
            "providers::a_stranger_s_signal_or_a_forged_owner_change_changes_no_item",
            a_stranger_s_signal_or_a_forged_owner_change_changes_no_item,
        ),
        test(
            "providers::an_answer_after_the_provider_left_brings_no_item_back",
            an_answer_after_the_provider_left_brings_no_item_back,
        ),
        test(
            "providers::a_provider_s_action_carries_the_activation_token",
            a_provider_s_action_carries_the_activation_token,
        ),
    ]
}

/// The Clocks' name on the bus, and their path.
const CLOCKS: &str = "test.atomos.Clocks";

/// The Clocks' object path.
const CLOCKS_PATH: &str = "/test/atomos/Clocks";

/// The Files' name on the bus.
const FILES: &str = "test.atomos.Files";

/// The Files' object path.
const FILES_PATH: &str = "/test/atomos/Files";

/// A second, in nanoseconds.
const SECOND: i64 = 1_000_000_000;

/// The boot clock the tests stand at: 1,000 seconds since boot.
fn boot() -> i64 {
    1_000 * SECOND
}

/// A directory that holds none of the fixture's entries, as the image's
/// `/usr` holds none.
fn elsewhere() -> &'static Path {
    Path::new("/nonexistent/atomos-usr")
}

/// Where the fixture's entries lie, as the image's lie beneath its `/usr`.
fn installed() -> PathBuf {
    crate::fixture("data")
}

/// The table of the entries in the data directory `data`, read as the
/// shell reads the image's.
fn table_of(data: &Path) -> Table {
    Table::read(&atomos_desktop_entry::installed::directories(&[data])).0
}

/// The providers the fixture declares.
fn declared() -> Vec<Declared> {
    providers::declared(&table_of(&installed()), &installed(), None)
}

/// The fake app named `name`, serving on the test's bus.
fn played(name: &str) -> App {
    App::served(name).unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// A list of items served on a connection: what the fake app's
/// `Served` was, the provider's side of the interface.
struct Served {
    /// The items and the signal their change makes.
    list: Rc<RefCell<List>>,
    /// The app's connection.
    connection: gio::DBusConnection,
    /// The object's registration, withdrawn as this is dropped.
    _registration: carried::Served,
}

impl Served {
    /// Serves `items` in place of those served, saying the change.
    fn set(&self, items: Vec<Item>) -> Result<(), carried::Error> {
        let changed = self.list.borrow_mut().set(items)?;
        changed.map_or(Ok(()), |signal| carried::send(&self.connection, &signal))
    }
}

/// `interface` served at `path` of `app`.
fn serving(app: &App, path: &str, interface: Interface, items: Vec<Item>) -> Served {
    let list = Rc::new(RefCell::new(List::new(interface, path)));
    let object = interface
        .object()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let served = Served {
        _registration: carried::serve(app.connection(), path, Rc::new(object), list.clone())
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        list,
        connection: app.connection().clone(),
    };
    served
        .set(items)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    served
}

/// The description of `interface` GDBus registers an object of.
fn interface_info(interface: Interface) -> gio::DBusInterfaceInfo {
    let object = interface
        .object()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    gio::DBusNodeInfo::for_xml(object.document())
        .ok()
        .and_then(|node| node.lookup_interface(interface.word()))
        .unwrap_or_else(|| panic!("no interface"))
}

/// A button of `label` running `name` with `target`.
fn button(label: &str, name: &str, target: &str) -> Button {
    Button {
        label: label.to_owned(),
        action: Action {
            name: name.to_owned(),
            target: Some(target.to_owned()),
        },
    }
}

/// A running timer of 90 seconds left, with its two buttons.
fn timer() -> Item {
    Item {
        id: "t1".to_owned(),
        title: "Eggs".to_owned(),
        icon: Some("alarm-symbolic".to_owned()),
        time: Some(Time::CountsDownTo(boot() + 90 * SECOND)),
        buttons: vec![
            button("Pause", "pause-timer", "t1"),
            button("Reset", "reset-timer", "t1"),
        ],
        ..Item::default()
    }
}

/// A paused timer of ten minutes left, which the person coloured teal.
fn coloured() -> Item {
    Item {
        id: "t2".to_owned(),
        title: "Bread".to_owned(),
        icon: Some("alarm-symbolic".to_owned()),
        time: Some(Time::StandsAt(600 * SECOND)),
        colour: Some(Accent::Teal),
        buttons: vec![button("Start", "start-timer", "t2")],
        ..Item::default()
    }
}

/// A ringing alarm, with neither a time nor an icon.
fn ringing() -> Item {
    Item {
        id: "a1".to_owned(),
        title: "Wake up".to_owned(),
        urgent: true,
        buttons: vec![button("Stop", "stop-alarm", "a1")],
        ..Item::default()
    }
}

/// The world clock of Berlin and the weather of Oslo.
fn entries() -> Vec<Item> {
    vec![
        Item {
            id: "berlin".to_owned(),
            title: "Berlin".to_owned(),
            subtitle: Some("Germany".to_owned()),
            time: Some(Time::Zone("Europe/Berlin".to_owned())),
            ..Item::default()
        },
        Item {
            id: "place:oslo".to_owned(),
            title: "Oslo".to_owned(),
            subtitle: Some("Clear sky, 14 \u{b0}C".to_owned()),
            icon: Some("weather-clear-symbolic".to_owned()),
            action: Some(Action {
                name: "show-place".to_owned(),
                target: Some("place:oslo".to_owned()),
            }),
            ..Item::default()
        },
        Item {
            id: "nowhere".to_owned(),
            title: "Nowhere".to_owned(),
            time: Some(Time::Zone("Nowhere/Atlantis".to_owned())),
            ..Item::default()
        },
    ]
}

/// The texts of a list's items.
fn item_texts(list: &gio::ListStore) -> Vec<(String, String)> {
    list.iter::<ProvidedItem>()
        .flatten()
        .map(|item| (item.title(), item.text()))
        .collect()
}

fn the_providers_are_the_image_s_entries_that_declare_a_kind() {
    let found: Vec<(String, String, Vec<Kind>)> = declared()
        .into_iter()
        .map(|provider| {
            (
                provider.bus_name.clone(),
                provider.path.clone(),
                provider.kinds.iter().copied().collect(),
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            (
                CLOCKS.to_owned(),
                CLOCKS_PATH.to_owned(),
                vec![Kind::Search, Kind::LiveItems, Kind::DateMenu]
            ),
            (FILES.to_owned(), FILES_PATH.to_owned(), vec![Kind::Search]),
        ]
    );
    let clocks = declared().remove(0);
    assert!(clocks.provides(Kind::DateMenu) && !clocks.provides(Kind::Media));
    assert_eq!(clocks.name, "Clocks");
    // An entry outside the installed directory declares nothing -- every
    // fixture lies beneath the fixture's data, as one in the person's own
    // directory or in one a process added to the data directories lies
    // outside the image's `/usr` -- and nor does one named through `..`,
    // which could lead out of it.
    assert_eq!(
        providers::declared(&table_of(&installed()), elsewhere(), None).len(),
        0
    );
    let around = table_of(&installed().join("../data"));
    let around = around
        .app("test.atomos.Clocks.desktop")
        .unwrap_or_else(|| panic!("no Clocks"));
    assert!(Declared::of(around, &installed(), None).is_none());
    let table = table_of(&installed());
    let clocks_entry = table
        .app("test.atomos.Clocks.desktop")
        .unwrap_or_else(|| panic!("no Clocks"));
    assert!(Declared::of(clocks_entry, &installed(), None).is_some());
    // An entry that declares no kind of the shell's is no provider.
    let music = table
        .app("test.atomos.Music.desktop")
        .unwrap_or_else(|| panic!("no Music"));
    assert!(Declared::of(music, &installed(), None).is_none());
}

fn a_running_provider_s_live_items_show_in_the_top_bar() {
    let (state, _) = state();
    let provided = state.provided();
    provided.set_boot_clock(boot);
    let clocks = played(CLOCKS);
    let live = serving(
        &clocks,
        CLOCKS_PATH,
        Interface::LiveItems,
        vec![timer(), coloured(), ringing()],
    );
    // The Clocks run before the shell follows them: their items are asked
    // as their name is found owned.
    provided.follow(&bus(), declared());
    let (panel, _, _) = panel(&state);
    until_undrained("the live items shown", || {
        provided.live_items().n_items() == 3
    });
    assert!(provided.has_live_items());
    assert_eq!(
        item_texts(&provided.live_items()),
        [
            ("Eggs".to_owned(), "1:30".to_owned()),
            ("Bread".to_owned(), "10:00".to_owned()),
            ("Wake up".to_owned(), String::new())
        ]
    );
    // The timer the person coloured is marked by its colour and a swatch,
    // the other two by neither.
    assert_eq!(
        marks(&panel),
        [
            (Vec::new(), 0),
            (vec!["colour-teal".to_owned()], 1),
            (Vec::new(), 0)
        ]
    );
    looks(&panel, "panel-live");
    // A change is said, and shown: the timer paused at 75 seconds.
    let paused = Item {
        time: Some(Time::StandsAt(75 * SECOND)),
        buttons: vec![button("Start", "start-timer", "t1")],
        ..timer()
    };
    live.set(vec![paused])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the paused timer shown", || {
        item_texts(&provided.live_items()) == [("Eggs".to_owned(), "1:15".to_owned())]
    });
    // Its button runs the Clocks' own action, with the timer's identifier.
    panel
        .activate_action(RUN_LIVE_ACTION, Some(&(0_u32, 0_u32).to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the action run", || {
        clocks.actions() == [("start-timer".to_owned(), Some("t1".to_owned()))]
    });
    // A position or a button no longer there runs nothing.
    panel::run_live_action(&provided, 7, 0);
    panel::run_live_action(&provided, 0, 7);
    // Whatever the shell asked of the Clocks has reached them by their
    // pings' answers.
    answered_through(&clocks);
    assert_eq!(clocks.actions().len(), 1);
    // A refusal is said to the journal, and changes nothing shown.
    clocks.refuse(true);
    panel::run_live_action(&provided, 0, 0);
    until_undrained("the refused action asked", || clocks.actions().len() == 2);
    answered_through(&clocks);
    assert_eq!(provided.live_items().n_items(), 1);
    // The Clocks leave the bus: their items go with them.
    drop(live);
    drop(clocks);
    until_undrained("the live items gone", || {
        provided.live_items().n_items() == 0
    });
    assert!(!provided.has_live_items());
    // Anything but an item gets an empty child.
    let widget = panel::live_item(&glib::Object::new::<glib::Object>(), 0);
    assert!(
        widget
            .downcast_ref::<gtk::FlowBoxChild>()
            .is_some_and(|child| child.child().is_none())
    );
}

/// The live items' buttons of `panel`, in the bar's order.
fn live_buttons(panel: &impl IsA<gtk::Widget>) -> Vec<gtk::Widget> {
    descendants(panel.upcast_ref())
        .into_iter()
        .filter(|widget| widget.has_css_class("live-item"))
        .collect()
}

/// The marks of each live item of `panel`: the colour classes of its
/// content and how many swatches it shows.
fn marks(panel: &impl IsA<gtk::Widget>) -> Vec<(Vec<String>, usize)> {
    live_buttons(panel)
        .iter()
        .map(|button| {
            let all = descendants(button);
            let classes = all
                .iter()
                .flat_map(WidgetExt::css_classes)
                .map(|class| class.to_string())
                .filter(|class| class.starts_with("colour-") && class != "colour-swatch")
                .collect();
            let swatches = all
                .iter()
                .filter(|widget| widget.has_css_class("colour-swatch"))
                .count();
            (classes, swatches)
        })
        .collect()
}

/// The fills a live item's button lies on, in channels of 255: the bar's
/// black and gnome-shell's white laid over it when the button is hovered,
/// pressed or open, and open and hovered (`data/style.css`, from
/// `_drawing.scss:419-421`).
fn bar_fills() -> [[f64; 3]; 4] {
    [0.0, 0.17, 0.28, 0.32].map(|white| [255.0 * white; 3])
}

/// Every colour of the palette, given a running timer by its provider,
/// is drawn as the kit's swatch in libadwaita's standalone colour of the
/// dark style, the shell's, at 3:1 at least on every fill of the bar
/// (WCAG 2.2, 1.4.11); the time beside it stays the bar's. A colour taken
/// away in the app takes the swatch with it.
fn a_live_item_s_colour_is_its_swatch_in_the_top_bar_on_every_fill() {
    let (state, _) = state();
    let provided = state.provided();
    provided.set_boot_clock(boot);
    let clocks = played(CLOCKS);
    let live = serving(&clocks, CLOCKS_PATH, Interface::LiveItems, Vec::new());
    provided.follow(&bus(), declared());
    let (panel, _, _) = panel(&state);
    for colour in Accent::ALL {
        live.set(vec![Item {
            colour: Some(colour),
            ..timer()
        }])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        until_undrained("the coloured timer shown", || {
            provided
                .live_items()
                .item(0)
                .and_downcast::<ProvidedItem>()
                .is_some_and(|item| item.item().colour == Some(colour))
        });
        picture::presented(&panel).unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(
            marks(&panel),
            [(vec![format!("colour-{}", colour.word())], 1)]
        );
        let swatch = descendants(panel.upcast_ref())
            .into_iter()
            .find(|widget| widget.has_css_class("colour-swatch"))
            .unwrap_or_else(|| panic!("{colour:?}: no swatch"));
        assert!(swatch.width() >= 12 && swatch.height() >= 12);
        let (drawn, alpha) =
            measured::centre(&swatch).unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(alpha, 255, "{colour:?}: the swatch's centre is filled");
        let wanted = measured::standalone(colour, true);
        for (channel, expected) in drawn.iter().zip(wanted) {
            assert!(
                (channel - expected).abs() <= 1.0,
                "{colour:?}: drawn {drawn:?}, libadwaita's {wanted:?}"
            );
        }
        for fill in bar_fills() {
            let ratio = measured::contrast(drawn, fill);
            assert!(
                ratio >= measured::MARK_CONTRAST,
                "{colour:?}: the swatch {ratio:.2}:1 on {fill:?}"
            );
        }
        // The time beside it is written in the bar's white, not the colour.
        let time = descendants(panel.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .find(|label| label.label() == "1:30")
            .unwrap_or_else(|| panic!("{colour:?}: no time"));
        assert_eq!(measured::channels(&time.color()), [255.0; 3], "{colour:?}");
    }
    live.set(vec![timer()])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the colour taken away", || {
        provided
            .live_items()
            .item(0)
            .and_downcast::<ProvidedItem>()
            .is_some_and(|item| item.item().colour.is_none())
    });
    assert_eq!(marks(&panel), [(Vec::new(), 0)]);
    panel.destroy();
    drop(live);
    drop(clocks);
    until_undrained("the live items gone", || {
        provided.live_items().n_items() == 0
    });
}

fn the_date_menu_asks_its_providers_as_it_opens() {
    let (state, _) = state();
    let provided = state.provided();
    provided.set_boot_clock(boot);
    let clocks = played(CLOCKS);
    let menu_items = serving(&clocks, CLOCKS_PATH, Interface::DateMenu, entries());
    // The Clocks' signal of their entries has passed the bus before the shell
    // follows them, heard by nobody: the bus routes one connection's
    // messages in order, and answers the Clocks' pings after it. Their
    // entries reach the shell only when it asks.
    wait::answered_through(clocks.connection(), wait::BUS);
    provided.follow(&bus(), declared());
    let (panel, clock, _) = panel(&state);
    // The bus's word that the Clocks run taken in, and what the shell asked
    // of them on it: their live items alone, which they do not serve.
    wait::answered_through(&bus(), wait::BUS);
    answered_through(&clocks);
    assert_eq!(
        provided.date_entries().n_items(),
        0,
        "nothing is asked before it opens"
    );
    let menu = opened(&panel);
    until_undrained("the entries shown", || {
        provided.date_entries().n_items() == 3
    });
    assert!(provided.has_date_entries());
    // A clock's time is its zone's, in the top bar's format; a zone the
    // system does not know shows none.
    assert_eq!(
        item_texts(&provided.date_entries()),
        [
            ("Berlin".to_owned(), "09\u{2236}41".to_owned()),
            ("Oslo".to_owned(), String::new()),
            ("Nowhere".to_owned(), String::new()),
        ]
    );
    let window = crate::panel::menu_window(&menu);
    looks(&window, "date-menu-entries");
    clock.set_format(Format {
        twelve_hours: true,
        ..Format::default()
    });
    assert_eq!(item_texts(&provided.date_entries())[0].1, "9\u{2236}41 AM");
    // The next alarm's moment is shown as the time of day it rings at, in
    // the person's zone and format.
    provided.set_items(
        Kind::LiveItems,
        CLOCKS,
        vec![Item {
            id: "next".to_owned(),
            title: "Alarm".to_owned(),
            time: Some(Time::At(clock.timestamp().as_second() + 19 * 60)),
            ..Item::default()
        }],
    );
    assert_eq!(
        item_texts(&provided.live_items()),
        [("Alarm".to_owned(), "10\u{2236}00 AM".to_owned())]
    );
    // The weather's row runs its own action; the clock's has none to run.
    menu.activate_action(OPEN_ENTRY, Some(&1_u32.to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the place shown", || {
        clocks.actions() == [("show-place".to_owned(), Some("place:oslo".to_owned()))]
    });
    date_menu::open_entry(&provided, 0);
    date_menu::open_entry(&provided, 9);
    answered_through(&clocks);
    assert_eq!(clocks.actions().len(), 1);
    // The Clocks leave: what they said last is kept for the next opening.
    let leaving = wait::followed(&bus(), CLOCKS);
    drop(menu_items);
    drop(clocks);
    leaving.until_gone();
    provided.refresh_date_menu();
    // Refused by the bus, in the Clocks' place.
    wait::answered_through(&bus(), wait::BUS);
    assert_eq!(provided.date_entries().n_items(), 3);
    // Told an empty list, the menu holds no entry.
    provided.set_items(Kind::DateMenu, CLOCKS, Vec::new());
    assert!(!provided.has_date_entries());
    // Anything but an item gets an empty row.
    let row = date_menu::entry(&glib::Object::new::<glib::Object>(), None);
    assert!(
        row.downcast_ref::<gtk::ListBoxRow>()
            .is_some_and(|row| row.child().is_none())
    );
    window.close();
}

/// The fake search provider's introspection: GNOME Shell's
/// `org.gnome.Shell.SearchProvider2`.
const SEARCH_XML: &str = r#"<node>
  <interface name="org.gnome.Shell.SearchProvider2">
    <method name="GetInitialResultSet">
      <arg type="as" name="terms" direction="in"/>
      <arg type="as" name="results" direction="out"/>
    </method>
    <method name="GetSubsearchResultSet">
      <arg type="as" name="previous_results" direction="in"/>
      <arg type="as" name="terms" direction="in"/>
      <arg type="as" name="results" direction="out"/>
    </method>
    <method name="GetResultMetas">
      <arg type="as" name="identifiers" direction="in"/>
      <arg type="aa{sv}" name="metas" direction="out"/>
    </method>
    <method name="ActivateResult">
      <arg type="s" name="identifier" direction="in"/>
      <arg type="as" name="terms" direction="in"/>
      <arg type="u" name="timestamp" direction="in"/>
    </method>
    <method name="LaunchSearch">
      <arg type="as" name="terms" direction="in"/>
      <arg type="u" name="timestamp" direction="in"/>
    </method>
  </interface>
</node>"#;

/// The files the fake search provider finds: each name it holds that
/// contains every term.
const FOUND: [&str; 7] = [
    "notes.txt",
    "notebook.odt",
    "north.png",
    "nothing.md",
    "nougat.txt",
    "novel.odt",
    "nowhere.txt",
];

/// Each call the fake search provider was made: its method and the first
/// argument as text.
type Calls = Rc<RefCell<Vec<(String, String)>>>;

/// A search provider at `path` of `app`, answering from [`FOUND`]; the
/// term `broken` it describes with a list of another type.
fn searching(app: &App, path: &str) -> Calls {
    let calls: Calls = Rc::default();
    let node =
        gio::DBusNodeInfo::for_xml(SEARCH_XML).unwrap_or_else(|error| panic!("{}", said(&error)));
    let interface = node
        .lookup_interface("org.gnome.Shell.SearchProvider2")
        .unwrap_or_else(|| panic!("no interface"));
    let recorded = calls.clone();
    let _registration = app
        .connection()
        .register_object(path, &interface)
        .method_call(move |_, _, _, _, method, parameters, invocation| {
            let first = parameters.child_value(0);
            recorded
                .borrow_mut()
                .push((method.to_owned(), first.print(false).to_string()));
            match method {
                "GetInitialResultSet" | "GetSubsearchResultSet" => {
                    let terms: Vec<String> = parameters
                        .child_value(parameters.n_children() - 1)
                        .get()
                        .unwrap_or_default();
                    let found: Vec<String> = FOUND
                        .iter()
                        .filter(|name| terms.iter().all(|term| name.contains(term.as_str())))
                        .map(|name| format!("file:///home/ada/{name}"))
                        .chain(
                            terms
                                .iter()
                                .filter(|term| *term == "broken")
                                .map(Clone::clone),
                        )
                        .collect();
                    invocation.return_value(Some(&(found,).to_variant()));
                }
                "GetResultMetas" => {
                    let identifiers: Vec<String> = first.get().unwrap_or_default();
                    if identifiers.iter().any(|id| id == "broken") {
                        let nameless = glib::VariantDict::new(None);
                        nameless.insert("name", "broken");
                        invocation.return_value(Some(&glib::Variant::tuple_from_iter([
                            glib::Variant::array_from_iter_with_type(
                                glib::VariantTy::VARDICT,
                                [nameless.end()],
                            ),
                        ])));
                        return;
                    }
                    let metas: Vec<glib::Variant> = identifiers
                        .iter()
                        .map(|id| {
                            let meta = glib::VariantDict::new(None);
                            meta.insert("id", id.as_str());
                            meta.insert("name", id.rsplit('/').next().unwrap_or_default());
                            meta.insert("description", "~");
                            meta.insert("gicon", ". GThemedIcon text-x-generic");
                            meta.end()
                        })
                        .collect();
                    invocation.return_value(Some(&glib::Variant::tuple_from_iter([
                        glib::Variant::array_from_iter_with_type(glib::VariantTy::VARDICT, metas),
                    ])));
                }
                _ => invocation.return_value(None),
            }
        })
        .build()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    calls
}

/// The names of the results of `provided`'s sections.
fn found(provided: &Provided) -> Vec<(String, Vec<String>)> {
    provided
        .sections()
        .iter::<SearchSection>()
        .flatten()
        .map(|section| {
            (
                section.name(),
                section
                    .results()
                    .iter::<ProvidedItem>()
                    .flatten()
                    .map(|result| result.title())
                    .collect(),
            )
        })
        .collect()
}

fn the_overview_shows_each_provider_s_results_under_the_apps() {
    let (state, asked) = state();
    let provided = state.provided();
    let files = played(FILES);
    let calls = searching(&files, FILES_PATH);
    // The Clocks declare a search, and are not there: they show nothing.
    provided.reach_on(&bus(), declared());
    let overview = Overview::new(&registered(), &state);
    overview.set_default_size(1024, 640);
    overview.present();
    // Typed into the overview's entry, so that its picture shows what was
    // searched for.
    overview.search().set_text("no");
    until_undrained("the Files' section", || provided.sections().n_items() == 1);
    assert_eq!(
        found(&provided),
        [(
            "Files".to_owned(),
            vec![
                "notes.txt".to_owned(),
                "notebook.odt".to_owned(),
                "north.png".to_owned(),
                "nothing.md".to_owned(),
                "nougat.txt".to_owned(),
            ]
        )]
    );
    assert!(!state.no_results());
    looks(&overview, "overview-providers");
    // A narrower query asks within the last results.
    state.search("not");
    until_undrained("the narrower section", || {
        found(&provided)
            .first()
            .is_some_and(|(_, names)| names.len() == 3)
    });
    let methods: Vec<String> = calls
        .borrow()
        .iter()
        .map(|(method, _)| method.clone())
        .collect();
    assert_eq!(
        methods,
        [
            "GetInitialResultSet",
            "GetResultMetas",
            "GetSubsearchResultSet",
            "GetResultMetas"
        ]
    );
    // A result is opened in its provider, and the overview left.
    overview
        .activate_action(OPEN_RESULT, Some(&(FILES, 1_u32).to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the result opened", || {
        calls
            .borrow()
            .last()
            .is_some_and(|(method, _)| method == "ActivateResult")
    });
    assert_eq!(
        calls.borrow().last().map(|(_, first)| first.clone()),
        Some("'file:///home/ada/notebook.odt'".to_owned())
    );
    assert_eq!(asked.borrow().last(), Some(&Request::SetOverview(false)));
    // The provider's heading opens its own search of the terms.
    overview
        .activate_action(LAUNCH_SEARCH, Some(&FILES.to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the search launched", || {
        calls
            .borrow()
            .last()
            .is_some_and(|(method, _)| method == "LaunchSearch")
    });
    assert_eq!(
        calls.borrow().last().map(|(_, first)| first.clone()),
        Some("['not']".to_owned())
    );
    // A section or a result no longer shown opens nothing.
    let before = calls.borrow().len();
    overview.open_result(CLOCKS, None);
    overview.open_result(FILES, Some(9));
    answered_through(&files);
    assert_eq!(calls.borrow().len(), before);
    // Nothing found anywhere: no section, and the search says so once
    // every provider answered -- the Clocks, not there, with an error.
    state.search("zzz");
    until_undrained("the search's answer", || calls.borrow().len() > before);
    until_undrained("every provider's answer", || state.no_results());
    assert_eq!(provided.sections().n_items(), 0);
    assert!(!state.answers_awaited());
    // An empty text asks nobody, and forgets the last query.
    let before = calls.borrow().len();
    state.search("");
    answered_through(&files);
    assert_eq!(calls.borrow().len(), before);
    assert_eq!(provided.sections().n_items(), 0);
    overview.close();
    drop(files);
}

/// A search provider at `path` of `app` that holds each search it is
/// asked, for the test to answer, and describes each result by its
/// identifier.
fn holding(app: &App, path: &str) -> Rc<RefCell<Vec<gio::DBusMethodInvocation>>> {
    let held: Rc<RefCell<Vec<gio::DBusMethodInvocation>>> = Rc::default();
    let node =
        gio::DBusNodeInfo::for_xml(SEARCH_XML).unwrap_or_else(|error| panic!("{}", said(&error)));
    let interface = node
        .lookup_interface("org.gnome.Shell.SearchProvider2")
        .unwrap_or_else(|| panic!("no interface"));
    let holder = held.clone();
    let _registration = app
        .connection()
        .register_object(path, &interface)
        .method_call(move |_, _, _, _, method, parameters, invocation| {
            if method == "GetResultMetas" {
                let identifiers: Vec<String> = parameters.child_value(0).get().unwrap_or_default();
                let metas = identifiers.iter().map(|id| {
                    let meta = glib::VariantDict::new(None);
                    meta.insert("id", id.as_str());
                    meta.insert("name", id.as_str());
                    meta.end()
                });
                invocation.return_value(Some(&glib::Variant::tuple_from_iter([
                    glib::Variant::array_from_iter_with_type(glib::VariantTy::VARDICT, metas),
                ])));
            } else {
                holder.borrow_mut().push(invocation);
            }
        })
        .build()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    held
}

/// A result's row as shown: its texts, and the section -- by its
/// provider -- and result its action opens.
type Shown = (Vec<String>, Option<(String, u32)>);

/// The rows of the results shown in `overview`.
fn result_rows(overview: &Overview) -> Vec<gtk::ListBoxRow> {
    descendants(overview.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::ListBoxRow>().ok())
        .filter(|row| row.action_name().as_deref() == Some(OPEN_RESULT))
        .collect()
}

/// The Clocks come before the Files in the providers' order; when the
/// Files answer first and the Clocks last, the Clocks' section goes
/// before the Files', and every row opens a result of its own section.
/// The Files' row, shown before the Clocks answered, is kept as it moves
/// down -- a press on it while the answer comes is never lost with a row
/// made again -- and still opens the Files' result, never the neighbour
/// that took its place (the brief firstoverviewclick; the coordinator,
/// 2026-12-29: a press "must hit what stood there when it was pressed or
/// nothing"); the mark of what Enter opens goes to the Clocks' first.
fn a_section_answering_last_takes_its_provider_s_place() {
    let (state, _) = state();
    let provided = state.provided();
    let files = played(FILES);
    let calls = searching(&files, FILES_PATH);
    let clocks = played(CLOCKS);
    let held = holding(&clocks, CLOCKS_PATH);
    provided.reach_on(&bus(), declared());
    let overview = Overview::new(&registered(), &state);
    overview.set_default_size(1024, 640);
    overview.present();
    state.search("north");
    until_undrained("the Files' section", || provided.sections().n_items() == 1);
    until_undrained("the Clocks asked", || !held.borrow().is_empty());
    drained();
    let pressed = result_rows(&overview);
    assert_eq!(pressed.len(), 1);
    let pressed = pressed[0].clone();
    assert!(pressed.has_css_class(DEFAULT_RESULT));
    let asked = held.borrow_mut().remove(0);
    asked.return_value(Some(&(vec!["North Pole"],).to_variant()));
    until_undrained("both sections", || provided.sections().n_items() == 2);
    assert_eq!(
        found(&provided),
        [
            ("Clocks".to_owned(), vec!["North Pole".to_owned()]),
            ("Files".to_owned(), vec!["north.png".to_owned()]),
        ]
    );
    drained();
    let shown = result_rows(&overview);
    let rows: Vec<Shown> = shown
        .iter()
        .map(|row| {
            (
                texts(row),
                row.action_target_value().and_then(|target| target.get()),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (vec!["North Pole".to_owned()], Some((CLOCKS.to_owned(), 0))),
            (
                vec!["north.png".to_owned(), "~".to_owned()],
                Some((FILES.to_owned(), 0))
            ),
        ]
    );
    assert_eq!(shown[1], pressed, "the Files' row made again");
    assert_eq!(
        shown
            .iter()
            .map(|row| row.has_css_class(DEFAULT_RESULT))
            .collect::<Vec<_>>(),
        [true, false]
    );
    // The row pressed as the Clocks answered, let go now: the Files'.
    pressed.activate();
    until_undrained("the Files' result opened", || {
        calls
            .borrow()
            .last()
            .is_some_and(|(method, _)| method == "ActivateResult")
    });
    // The Clocks refuse to open theirs: said to the journal, and nothing
    // more is asked of them.
    overview
        .activate_action(OPEN_RESULT, Some(&(CLOCKS, 0_u32).to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the Clocks asked to open", || !held.borrow().is_empty());
    let refused = held.borrow_mut().remove(0);
    assert_eq!(refused.method_name(), "ActivateResult");
    refused.return_dbus_error("org.freedesktop.DBus.Error.Failed", "not now");
    // The refusal taken in; then what the shell asked in answer to it, if
    // anything, reaches the Clocks before the second wait's pings.
    answered_through(&clocks);
    answered_through(&clocks);
    assert!(held.borrow().is_empty());
    overview.close();
    drop((files, clocks));
}

/// `letters` typed into `entry` as GTK's text takes a typed letter
/// (`gtk_text_enter_text`): what is selected replaced by it, each inserted
/// at the cursor.
fn typed_into(entry: &gtk::SearchEntry, letters: &str) {
    let text = entry
        .delegate()
        .and_downcast::<gtk::Text>()
        .unwrap_or_else(|| panic!("no text in the search entry"));
    for letter in letters.chars() {
        if text.selection_bounds().is_some() {
            text.delete_selection();
        }
        let mut at = text.position();
        text.insert_text(&letter.to_string(), &mut at);
        text.set_position(at);
    }
}

/// The calls to `method` that `held` holds, taken out of it.
fn taken_calls(
    held: &RefCell<Vec<gio::DBusMethodInvocation>>,
    method: &str,
) -> Vec<gio::DBusMethodInvocation> {
    let (taken, kept): (Vec<_>, Vec<_>) = held
        .take()
        .into_iter()
        .partition(|call| call.method_name() == method);
    held.replace(kept);
    taken
}

/// The folder the Files find for "filesgrid".
const FOLDER: &str = "file:///home/ada/filesgrid";

/// Verifies: R21.7, R23.4, M22.738. Technique: state-transition (letters
/// typed before the shell hears the overview opened, Return before the
/// provider's answer). Oracle: specification (the entry's text, the wait
/// shown, the mark, and the result the provider is asked to open).
///
/// Every letter typed after Super is the search's, in order, those typed
/// before the shell hears the overview opened -- its first frame slow --
/// too; and Return belongs to the words typed: pressed before a provider
/// answered them, it waits for the answer, which the overview shows, and
/// then opens what is marked first, of whatever kind -- here the Files'
/// folder, no app being found (the coordinator, 2026-12-29: "filesgrid"
/// typed, Return before the answer, nothing opened).
fn a_return_before_the_answer_opens_the_folder_marked_first() {
    let (state, asked) = state();
    let provided = state.provided();
    let files = played(FILES);
    let held = holding(&files, FILES_PATH);
    provided.reach_on(&bus(), declared());
    let overview = Overview::new(&registered(), &state);
    overview.set_default_size(1024, 640);
    overview.hold_ready();
    until_undrained("the overview held ready", || overview.is_mapped());
    // Typed before the shell hears the overview opened, then after.
    typed_into(&overview.search(), "files");
    let mut client = Client::new();
    told(&state, &mut client, vec![overview_told(1)]);
    typed_into(&overview.search(), "grid");
    assert_eq!(overview.search().text(), "filesgrid");
    // Return before the Files answered: nothing opens yet, and the
    // overview shows it waits.
    assert!(typing::enter(&overview.search()));
    // How much the search held as Return was pressed, a number and never
    // the text: what the hardware harness's typed-at-once reads.
    // Said as Return is pressed, read without running the main loop, which
    // would let the overview's next request come before the test reads it.
    // A debug line of no catalogue's message, its count a field (decision
    // 0352): said where the process's detail is debug, as on a machine whose
    // image raises the desktop's -- the hardware harness's typed-at-once
    // reads it there -- and nowhere at normal detail, a test's run.
    let raised = atomos_journal::detail::process() == atomos_journal::detail::Detail::Debug;
    let entered: Vec<Vec<(String, String)>> = journal::recorded()
        .entries
        .into_iter()
        .filter(|entry| {
            matches!(entry.priority, Priority::Debug(_))
                && entry.message.is_none()
                && entry.text == SEARCH_ENTERED
        })
        .map(|entry| entry.fields)
        .collect();
    let expected = if raised {
        vec![vec![(SEARCH_CHARACTERS.word().to_owned(), "9".to_owned())]]
    } else {
        Vec::new()
    };
    assert_eq!(entered, expected);
    files_asked(&held, "filesgrid");
    assert!(state.answers_awaited());
    assert!(!state.no_results());
    // Nothing opened yet: the overview, which an opened result leaves,
    // stays.
    assert!(
        !asked.borrow().contains(&Request::SetOverview(false)),
        "{:?}",
        asked.borrow()
    );
    files_answer(&held, "filesgrid", &[FOLDER]);
    // The answer came: the folder, marked first, is what opens.
    until_undrained("the folder opened", || {
        held.borrow()
            .iter()
            .any(|call| call.method_name() == "ActivateResult")
    });
    let opened = taken_calls(&held, "ActivateResult")
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no result opened"));
    let identifier: Option<String> = opened.parameters().child_value(0).get();
    assert_eq!(identifier.as_deref(), Some(FOLDER));
    opened.return_value(None);
    assert_eq!(asked.borrow().last(), Some(&Request::SetOverview(false)));
    assert!(!state.answers_awaited());
    assert_eq!(marked_rows(&overview), [Some((FILES.to_owned(), 0))]);
    overview.close();
    drop(files);
}

/// The section and result of each row of `overview` marked as what Return
/// opens.
fn marked_rows(overview: &Overview) -> Vec<Option<(String, u32)>> {
    result_rows(overview)
        .into_iter()
        .filter(|row| row.has_css_class(DEFAULT_RESULT))
        .map(|row| row.action_target_value().and_then(|target| target.get()))
        .collect()
}

/// Waits until the Files, holding each search they are asked in `held`,
/// were asked the search for `words`.
fn files_asked(held: &RefCell<Vec<gio::DBusMethodInvocation>>, words: &str) {
    let asked = format!("'{words}'");
    until_undrained("the Files asked for the words typed", || {
        held.borrow().iter().any(|call| {
            call.method_name() == "GetInitialResultSet"
                && call.parameters().print(false).contains(&asked)
        })
    });
}

/// The Files, holding each search they are asked in `held`, answer the
/// search for `words` with `found`, once they were asked it
/// ([`files_asked`]); every other search they hold is answered with
/// nothing.
fn files_answer(held: &RefCell<Vec<gio::DBusMethodInvocation>>, words: &str, found: &[&str]) {
    files_asked(held, words);
    let asked = format!("'{words}'");
    for call in taken_calls(held, "GetInitialResultSet") {
        let answer: Vec<&str> = if call.parameters().print(false).contains(&asked) {
            found.to_vec()
        } else {
            Vec::new()
        };
        call.return_value(Some(&(answer,).to_variant()));
    }
}

/// Verifies: R21.7, M22.738, M22.786. Technique: equivalence partitioning (no app
/// found and a provider's section shown; an app found beside a provider's
/// section). Oracle: specification (docs/desktop/rules.md, "Return opens
/// what is marked first, of whatever kind"; gnome-shell's
/// `_maybeSetInitialSelection`, `js/ui/search.js`, 51.2).
///
/// Return in the search entry opens the search's default result by the
/// act a click on it runs: with no app found, the first result of the
/// first provider's section, marked so, which its provider is asked to
/// open (clarity round 36: "power" typed, Settings' Power alone shown,
/// Return did nothing); with an app found, the app, its row marked and no
/// provider's result.
fn return_opens_the_first_provider_result_where_no_app_is_found_else_the_app() {
    let (state, asked) = state();
    let provided = state.provided();
    let files = played(FILES);
    let held = holding(&files, FILES_PATH);
    provided.reach_on(&bus(), declared());
    let overview = Overview::new(&registered(), &state);
    overview.set_default_size(1024, 640);
    overview.present();
    let nowhere = "file:///home/ada/nowhere.txt";
    overview.search().set_text("nowhere");
    files_answer(&held, "nowhere", &[nowhere]);
    until_undrained("every provider's answer", || {
        provided.sections().n_items() == 1 && !state.answers_awaited()
    });
    assert_eq!(state.results().n_items(), 0);
    assert_eq!(marked_rows(&overview), [Some((FILES.to_owned(), 0))]);
    asked.borrow_mut().clear();
    assert!(typing::enter(&overview.search()));
    until_undrained("the Files' result opened", || {
        held.borrow()
            .iter()
            .any(|call| call.method_name() == "ActivateResult")
    });
    let opened = taken_calls(&held, "ActivateResult");
    let identifiers: Vec<Option<String>> = opened
        .iter()
        .map(|call| call.parameters().child_value(0).get())
        .collect();
    assert_eq!(identifiers, [Some(nowhere.to_owned())]);
    for call in opened {
        call.return_value(None);
    }
    assert_eq!(asked.borrow().last(), Some(&Request::SetOverview(false)));
    // An app found beside the Files' section: Return opens the app -- the
    // Music, which does not run, activated on the bus and the overview
    // left --, and no provider is asked to open a result.
    let music = App::served("test.atomos.Music").unwrap_or_else(|error| panic!("{}", said(&error)));
    overview.search().set_text("mus");
    files_answer(&held, "mus", &["file:///home/ada/music.flac"]);
    until_undrained("the Files' section beside the app", || {
        provided.sections().n_items() == 1
            && state.results().n_items() == 1
            && !state.answers_awaited()
    });
    assert!(
        marked_rows(&overview).is_empty(),
        "a provider's result marked beside the app"
    );
    asked.borrow_mut().clear();
    assert!(typing::enter(&overview.search()));
    // The overview is left once the app's activation answered, which the
    // bus brings a turn after the app heard it.
    until_undrained("the app activated and the overview left", || {
        music.activated().len() == 1 && asked.borrow().last() == Some(&Request::SetOverview(false))
    });
    // Whatever else came ready meanwhile -- a provider asked to open a
    // result in the same turn -- is dispatched before it is looked for.
    drained();
    assert!(
        taken_calls(&held, "ActivateResult").is_empty(),
        "a provider's result opened beside the app"
    );
    overview.close();
    drop((files, music));
}

/// An introspection of the live items whose `GetItems` answers nothing,
/// as a provider of another make may describe it.
const ANSWERING_NOTHING: &str = r#"<node>
  <interface name="de.ts13.atomos.DesktopShell.LiveItems1">
    <method name="GetItems"/>
  </interface>
</node>"#;

/// An introspection of a search whose result sets answer a word where a
/// list of identifiers is asked for, as a provider of another make may
/// describe it.
const ANSWERING_A_WORD: &str = r#"<node>
  <interface name="org.gnome.Shell.SearchProvider2">
    <method name="GetInitialResultSet">
      <arg type="as" name="terms" direction="in"/>
      <arg type="s" name="results" direction="out"/>
    </method>
    <method name="GetSubsearchResultSet">
      <arg type="as" name="previous_results" direction="in"/>
      <arg type="as" name="terms" direction="in"/>
      <arg type="s" name="results" direction="out"/>
    </method>
  </interface>
</node>"#;

/// A provider at `path` of `app` whose answers do not read: its live
/// items none at all, its date menu's an entry without its identifier, its
/// search's results a word; with the result sets it was asked for, each by
/// its method and its terms, and each other interface asked, in order, as
/// it is answered.
fn unreadable(
    app: &App,
    path: &str,
) -> (Vec<gio::RegistrationId>, Calls, Rc<RefCell<Vec<Interface>>>) {
    let search = gio::DBusNodeInfo::for_xml(ANSWERING_A_WORD)
        .ok()
        .and_then(|node| node.lookup_interface(SEARCH))
        .unwrap_or_else(|| panic!("no interface"));
    let asked: Calls = Rc::default();
    let recorded = asked.clone();
    let worded = app
        .connection()
        .register_object(path, &search)
        .method_call(move |_, _, _, _, method, parameters, invocation| {
            let terms = parameters.child_value(parameters.n_children() - 1);
            recorded
                .borrow_mut()
                .push((method.to_owned(), terms.print(false).to_string()));
            invocation.return_value(Some(&("nowhere",).to_variant()));
        })
        .build()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let items_asked: Rc<RefCell<Vec<Interface>>> = Rc::default();
    let registrations = [Interface::LiveItems, Interface::DateMenu]
        .into_iter()
        .map(|interface| {
            let info = if interface == Interface::LiveItems {
                gio::DBusNodeInfo::for_xml(ANSWERING_NOTHING)
                    .ok()
                    .and_then(|node| node.lookup_interface(interface.word()))
                    .unwrap_or_else(|| panic!("no interface"))
            } else {
                interface_info(interface)
            };
            let recorded = Rc::clone(&items_asked);
            app.connection()
                .register_object(path, &info)
                .method_call(move |_, _, _, _, _, _, invocation| {
                    recorded.borrow_mut().push(interface);
                    if interface == Interface::LiveItems {
                        invocation.return_value(None);
                    } else {
                        let entry = glib::VariantDict::new(None);
                        entry.insert("title", "Nowhere");
                        invocation.return_value(Some(&glib::Variant::tuple_from_iter([
                            glib::Variant::array_from_iter_with_type(
                                glib::VariantTy::VARDICT,
                                [entry.end()],
                            ),
                        ])));
                    }
                })
                .build()
                .unwrap_or_else(|error| panic!("{}", said(&error)))
        })
        .chain([worded])
        .collect();
    (registrations, asked, items_asked)
}

/// Runs the main context until what `app` sent the shell before now has
/// been taken in ([`wait::answered_through`]).
fn answered_through(app: &App) {
    let name = app
        .connection()
        .unique_name()
        .unwrap_or_else(|| panic!("the provider's connection has no name"));
    wait::answered_through(&bus(), &name);
}

fn a_late_or_unreadable_answer_is_passed_over() {
    let (state, _) = state();
    let provided = state.provided();
    let files = played(FILES);
    let calls = searching(&files, FILES_PATH);
    let clocks = played(CLOCKS);
    let (_registrations, clocks_asked, items_asked) = unreadable(&clocks, CLOCKS_PATH);
    // Live items answered with nothing, and entries without their
    // identifiers: neither is taken, once both answers are in.
    provided.follow(&bus(), declared());
    provided.refresh_date_menu();
    until_undrained("both asked", || {
        let asked = items_asked.borrow();
        asked.contains(&Interface::LiveItems) && asked.contains(&Interface::DateMenu)
    });
    answered_through(&clocks);
    assert_eq!(provided.live_items().n_items(), 0);
    assert_eq!(provided.date_entries().n_items(), 0);
    // A query typed on before the first is answered: the first's answer
    // comes, and is passed over. The Clocks answer each with a word where
    // a list is asked for, and show no section.
    state.search("nov");
    state.search("nowh");
    until_undrained("both asked", || calls.borrow().len() >= 2);
    until_undrained("the newer section", || {
        found(&provided) == [("Files".to_owned(), vec!["nowhere.txt".to_owned()])]
    });
    // The first's answer taken in too, and what the shell would ask in
    // answer to it: it is passed over.
    answered_through(&files);
    answered_through(&files);
    assert_eq!(provided.sections().n_items(), 1);
    // Descriptions without their identifiers show nothing.
    state.search("broken");
    until_undrained("the descriptions asked", || {
        calls
            .borrow()
            .iter()
            .any(|(method, first)| method == "GetResultMetas" && first.contains("broken"))
    });
    // Their answer taken in, not only asked for: the descriptions that do
    // not read are refused, and nothing is shown.
    answered_through(&files);
    assert_eq!(provided.sections().n_items(), 0);
    // A result set that is no list is refused and kept as no answer: the
    // Clocks are asked a narrower text afresh, never within what they
    // said.
    let asked_for = |terms: &'static str| {
        let asked = clocks_asked.clone();
        move || asked.borrow().iter().any(|(_, asked)| asked == terms)
    };
    state.search("wor");
    until_undrained("the Clocks asked for wor", asked_for("['wor']"));
    answered_through(&clocks);
    state.search("word");
    until_undrained("the Clocks asked for word", asked_for("['word']"));
    assert_eq!(
        clocks_asked.borrow().last(),
        Some(&("GetInitialResultSet".to_owned(), "['word']".to_owned()))
    );
    assert_eq!(
        clocks_asked.borrow().first(),
        Some(&("GetInitialResultSet".to_owned(), "['nov']".to_owned()))
    );
    // Items that do not read are passed over, those held kept.
    provided.set_items(Kind::LiveItems, CLOCKS, vec![timer()]);
    // The same items said again -- the answer to the first ask, crossing
    // the provider's first signal -- keep the rows shown: their objects
    // stay, and no row is made again.
    let shown = provided.live_items().item(0);
    provided.set_items(Kind::LiveItems, CLOCKS, vec![timer()]);
    assert_eq!(provided.live_items().item(0), shown);
    provided.told(Kind::LiveItems, CLOCKS, &[Value::from("not a list")]);
    provided.told(Kind::LiveItems, CLOCKS, &[]);
    assert_eq!(provided.live_items().n_items(), 1);
    provided.told(
        Kind::LiveItems,
        CLOCKS,
        &[atomos_shell_interface::items::written(&[])],
    );
    assert_eq!(provided.live_items().n_items(), 0);
    drop(files);
}

fn without_a_bus_or_a_provider_nothing_is_asked() {
    let provided = Provided::new();
    provided.search("anything");
    provided.refresh_date_menu();
    drained();
    assert_eq!(provided.sections().n_items(), 0);
    assert_eq!(provided.date_entries().n_items(), 0);
    // An item of a provider not reached runs nothing, and one without an
    // action of its own neither.
    provided.set_items(Kind::DateMenu, CLOCKS, entries());
    date_menu::open_entry(&provided, 1);
    date_menu::open_entry(&provided, 0);
    let section = SearchSection::of(
        &declared().remove(1),
        &["no".to_owned()],
        &[Meta {
            id: "file:///home/ada/notes.txt".to_owned(),
            name: "notes.txt".to_owned(),
            ..Meta::default()
        }],
    );
    provided.open_result(&section, None);
    drained();
    assert_eq!(section.terms(), ["no"]);
    assert_eq!(section.results().n_items(), 1);
    // A date menu made without a panel shows the entries it is handed.
    let menu = DateMenu::new(&crate::panel::calendar(&crate::panel::clock()), &provided);
    assert_eq!(menu.provided(), provided);
    // A section of no icon is headed by its name alone.
    let bare = glib::Object::builder::<SearchSection>()
        .property("name", "Files")
        .build();
    let row = atomos_shell::overview::section(bare.upcast_ref(), false);
    assert!(
        row.downcast_ref::<gtk::ListBoxRow>()
            .is_some_and(|row| row.child().is_some())
    );
    // Anything but a section gets an empty row.
    let row = atomos_shell::overview::section(&glib::Object::new::<glib::Object>(), false);
    assert!(
        row.downcast_ref::<gtk::ListBoxRow>()
            .is_some_and(|row| row.child().is_none())
    );
    // A count running when the model goes takes its wake with it.
    let counting = Provided::new();
    counting.set_boot_clock(boot);
    counting.reach_on(&bus(), declared());
    counting.set_items(Kind::LiveItems, CLOCKS, vec![timer()]);
    assert_eq!(counting.live_items().n_items(), 1);
    drop(counting);
    drained();
}

fn each_component_reaches_the_providers_its_own_way() {
    let (state, _) = state();
    let mut journal = Recording::default();
    application::providers_on(
        &state,
        Role::Switcher,
        &installed(),
        Ok(bus()),
        &mut journal,
    );
    assert_eq!(state.provided().providers().len(), 2);
    application::providers_on(&state, Role::Panel, &installed(), Ok(bus()), &mut journal);
    assert_eq!(state.provided().providers().len(), 2);
    assert_eq!(journal, Recording::default(), "a bus reached says nothing");
    // A bus not reached is said, with why.
    application::providers_on(
        &State::new(),
        Role::Overview,
        &installed(),
        Err(glib::Error::new(gio::IOErrorEnum::NotConnected, "no bus")),
        &mut journal,
    );
    assert_eq!(journal.said(), ["shell-bus-not-reached"]);
    let unreached = &journal.of(&SHELL_BUS_NOT_REACHED)[0];
    assert_eq!(unreached.priority, Priority::Warning);
    // GLib's text withheld, its code said (REQ-SEC-250).
    assert_eq!(
        unreached.text,
        "the session bus could not be reached for the providers: G_IO_ERROR_NOT_CONNECTED \
         (its text withheld)"
    );
    // The program's own components reach the bus by themselves.
    let started = application::start(
        &registered(),
        Role::Overview,
        None,
        &installed(),
        atomos_shell::handed::Handed::HERS,
    );
    until_undrained("the overview's providers", || {
        started.provided().providers().len() == 2
    });
    let _ = wall_clock::format_of(None);
}

/// The unique name of `app`'s connection.
fn unique_of(app: &App) -> String {
    app.connection()
        .unique_name()
        .map_or_else(|| panic!("the app's connection has no name"), String::from)
}

/// A stranger on the bus -- a connection that owns none of the providers'
/// names -- says the Clocks' items changed to none, and that the Clocks'
/// name lost its owner: the shell hears neither. Breakers: subscribing to
/// `ItemsChanged` of any sender (`carried::subscribe` in `Provided::followed`
/// given `None`) shows the stranger's empty list; a watch that took a
/// `NameOwnerChanged` of any sender clears the Clocks' items.
fn a_stranger_s_signal_or_a_forged_owner_change_changes_no_item() {
    let (state, _) = state();
    let provided = state.provided();
    provided.set_boot_clock(boot);
    let clocks = played(CLOCKS);
    let live = serving(&clocks, CLOCKS_PATH, Interface::LiveItems, vec![timer()]);
    provided.follow(&bus(), declared());
    until_undrained("the live items shown", || {
        provided.live_items().n_items() == 1
    });
    let stranger = played("test.atomos.Stranger");
    let said_by_stranger = |path: &str, interface: &str, member: &str, body: glib::Variant| {
        stranger
            .connection()
            .emit_signal(None, path, interface, member, Some(&body))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        answered_through(&stranger);
    };
    said_by_stranger(
        CLOCKS_PATH,
        Interface::LiveItems.word(),
        ITEMS_CHANGED,
        carried::variant(vec![atomos_shell_interface::items::written(&[])])
            .unwrap_or_else(|error| panic!("{}", said(&error))),
    );
    assert_eq!(provided.live_items().n_items(), 1, "a stranger's list");
    said_by_stranger(
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "NameOwnerChanged",
        (CLOCKS, unique_of(&clocks), "").to_variant(),
    );
    assert_eq!(provided.live_items().n_items(), 1, "a forged departure");
    // The Clocks' own signal is heard.
    live.set(Vec::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    answered_through(&clocks);
    assert_eq!(provided.live_items().n_items(), 0);
}

/// The Clocks are asked for their items, and leave the name before they
/// answer: their answer, late, brings no item back. Breaker: taking every
/// answer (`Provided::answered_by` true) shows the timer.
fn an_answer_after_the_provider_left_brings_no_item_back() {
    let (state, _) = state();
    let provided = state.provided();
    provided.set_boot_clock(boot);
    let clocks = played(CLOCKS);
    let held: Rc<RefCell<Option<gio::DBusMethodInvocation>>> = Rc::default();
    let holding = Rc::clone(&held);
    let _registration = clocks
        .connection()
        .register_object(CLOCKS_PATH, &interface_info(Interface::LiveItems))
        .method_call(move |_, _, _, _, _, _, invocation| {
            holding.replace(Some(invocation));
        })
        .build()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    provided.follow(&bus(), declared());
    until_undrained("the items asked", || held.borrow().is_some());
    // The Clocks leave the name, their connection staying: the shell
    // hears the bus say so.
    clocks
        .connection()
        .call_sync(
            Some(wait::BUS),
            "/org/freedesktop/DBus",
            wait::BUS,
            "ReleaseName",
            Some(&(CLOCKS,).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            -1,
            gio::Cancellable::NONE,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    wait::answered_through(&bus(), wait::BUS);
    let invocation = held.take().unwrap_or_else(|| panic!("the ask held"));
    let answer = carried::variant(vec![atomos_shell_interface::items::written(&[timer()])])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    invocation.return_value(Some(&answer));
    answered_through(&clocks);
    assert_eq!(provided.live_items().n_items(), 0);
}

/// A provider's action is run with the activation token the shell holds,
/// under both keys of the platform data, so that the window it shows
/// takes the focus; without one, with none.
fn a_provider_s_action_carries_the_activation_token() {
    let clocks = played(CLOCKS);
    let application = declared().remove(0).application();
    let action = Action {
        name: "show-place".to_owned(),
        target: Some("place:oslo".to_owned()),
    };
    for (given, expected) in [(Some("token-1"), Some("token-1".to_owned())), (None, None)] {
        glib::MainContext::default()
            .block_on(providers::activate_action(
                &bus(),
                &application,
                &action,
                given,
            ))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let data = clocks
            .action_data()
            .pop()
            .unwrap_or_else(|| panic!("the action asked"));
        assert_eq!(
            atomos_desktop_testkit::activation::tokens(&data),
            (expected.clone(), expected),
            "{given:?}"
        );
    }
    assert_eq!(
        clocks.actions(),
        [
            ("show-place".to_owned(), Some("place:oslo".to_owned())),
            ("show-place".to_owned(), Some("place:oslo".to_owned()))
        ]
    );
}
