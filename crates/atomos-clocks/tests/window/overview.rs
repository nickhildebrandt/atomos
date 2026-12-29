// SPDX-License-Identifier: GPL-3.0-or-later

//! The one shape of the four lists (decision 0267), tested on each face
//! alike: every row shows its title, its time and a line under it, its
//! controls and then its delete button, in the same places; the selection
//! -- the header's toggle, Ctrl+A, the rows' checks, the count in the
//! header, Select All and Delete in the action bar, Escape -- and the
//! toast whose Undo brings back what was deleted; and the label colours of
//! the alarms, which the alarm dialog chooses and the alarm service keeps.

use adw::prelude::*;
use atomos_clocks::alarm_row::AlarmRow;
use atomos_clocks::alarm_setup::AlarmSetup;
use atomos_clocks::colour;
use atomos_clocks::panel::Panel;
use atomos_clocks::settings::keys as setting;
use atomos_clocks::stopwatch_row::StopwatchRow;
use atomos_clocks::stopwatch_setup_dialog::StopwatchSetupDialog;
use atomos_clocks::timer_row::TimerRow;
use atomos_clocks::window::Window;
use atomos_clocks::world_row::WorldRow;
use atomos_clocks_interface::interface::Call;
use atomos_clocks_model::alarm::Alarm;
use atomos_clocks_model::record;
use atomos_clocks_model::stopwatch::LIMIT;
use atomos_clocks_model::timer::Timer;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::picture;
use atomos_layout::MINIMUM_SIZE;
use atomos_palette::Accent;

use crate::stopwatch::pictured;
use crate::{
    act, bus_drained, clock, dialog, engine, fresh_settings, key_pressed, narrowest, of_type, part,
    routed, said, test, toasted, undo, until_undrained, window_with,
};

/// The places of the world clocks the tests show.
const PLACES: [&str; 3] = ["DE/Berlin/Berlin", "JP/Tokyo", "IS/Reykjav\u{ed}k"];

/// The tests of the four lists.
pub(crate) fn overview_tests() -> Vec<Test> {
    vec![
        test(
            "every_list_s_rows_have_one_shape_with_their_controls_beside_them",
            one_shape,
        ),
        test(
            "the_header_s_toggle_selects_items_and_the_action_bar_deletes_them",
            selected_and_deleted,
        ),
        test(
            "select_all_selects_every_item_and_escape_ends_the_selection",
            selected_by_keys,
        ),
        test(
            "a_row_s_delete_button_deletes_its_item_until_its_toast_ends",
            deleted_by_rows,
        ),
        test(
            "ctrl_a_and_delete_reach_the_lists_from_a_focused_row_and_pass_an_entry_by",
            keys_routed,
        ),
        test(
            "the_select_toggle_is_insensitive_on_a_face_without_items",
            nothing_to_select,
        ),
        test(
            "a_dialog_over_the_lists_takes_their_keys_from_them",
            dialog_over_lists,
        ),
        test(
            "undo_brings_back_no_place_twice_and_no_stopwatch_beyond_the_limit",
            undo_within_bounds,
        ),
        test("enter_in_a_name_accepts_its_dialog", enter_accepts),
        test(
            "an_alarm_s_colour_is_chosen_in_its_dialog_and_kept_by_the_service",
            alarm_coloured,
        ),
    ]
}

/// A window with three items on every face, showing `face`.
fn filled(face: Panel) -> Window {
    let settings = fresh_settings();
    settings
        .set_strv(setting::WORLD_CLOCKS, PLACES)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settings
        .set_string(setting::PANEL, face.word())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let clock = clock();
    let window = window_with(&clock, &settings);
    // Set as another client sets them: the face's own toast "Alarm set
    // for ..." would hold back the toasts tested.
    let engine = engine();
    for (hour, name, colour) in [
        (7, "Work", Some(Accent::Blue)),
        (9, "", None),
        (11, "Lunch", Some(Accent::Yellow)),
    ] {
        let mut alarm = Alarm::new(crate::new_id(), hour, 0);
        name.clone_into(&mut alarm.name);
        alarm.colour = colour;
        alarm.reset(&clock.now());
        let _ = engine.call(Call::SetAlarm(record::alarm_record(&alarm)));
    }
    let stopwatches = window.stopwatch();
    for (name, colour) in [("Run", "orange"), ("Swim", "")] {
        let item = stopwatches
            .add()
            .unwrap_or_else(|| panic!("no stopwatch added"));
        item.set_name(name);
        item.set_colour(colour);
    }
    for (seconds, name, colour) in [
        (60, "Tea", Some(Accent::Green)),
        (300, "", None),
        (600, "Bread", Some(Accent::Purple)),
    ] {
        let mut timer = Timer::new(crate::new_id(), seconds, name.to_owned());
        timer.colour = colour;
        window.timer().start(&timer);
    }
    bus_drained();
    window
}

/// The window given `width` by `height` pixels, laid out and drawn: the
/// breakpoints applied as that width asks.
fn sized(window: &Window, width: i32, height: i32) {
    window.set_default_size(width, height);
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    bus_drained();
}

/// Whether the action bar's Delete deletes: its action is enabled only
/// with something selected.
fn deletes(window: &Window) -> bool {
    let bar: gtk::ActionBar = part(window, "selection_bar");
    of_type::<gtk::Button>(&bar)
        .into_iter()
        .find(|button| button.action_name().as_deref() == Some("win.delete-selected"))
        .is_some_and(|button| button.is_sensitive())
}

/// Deletes the first item of the face `panel` shows, or none: the toast
/// offering Undo, where there is one.
fn delete_first(window: &Window, panel: Panel, any: bool) -> Option<adw::Toast> {
    let taken = usize::from(any);
    match panel {
        Panel::World => window.world().delete(&window.world().clocks()[..taken]),
        Panel::Alarm => window.alarm().delete(&window.alarm().alarms()[..taken]),
        Panel::Stopwatch => window
            .stopwatch()
            .delete(&window.stopwatch().stopwatches()[..taken]),
        Panel::Timer => window.timer().delete(&window.timer().timers()[..taken]),
    }
}

/// The rows of the face `panel` shows.
fn listed_rows(window: &Window, panel: Panel) -> Vec<gtk::ListBoxRow> {
    match panel {
        Panel::World => upcast(of_type::<WorldRow>(&window.world())),
        Panel::Alarm => upcast(of_type::<AlarmRow>(&window.alarm())),
        Panel::Stopwatch => upcast(of_type::<StopwatchRow>(&window.stopwatch())),
        Panel::Timer => upcast(of_type::<TimerRow>(&window.timer())),
    }
}

/// Rows as list rows.
fn upcast<T: IsA<gtk::ListBoxRow>>(rows: Vec<T>) -> Vec<gtk::ListBoxRow> {
    rows.into_iter().map(Cast::upcast).collect()
}

/// The children of a row's box, in their order.
fn children(row: &gtk::ListBoxRow) -> Vec<gtk::Widget> {
    let mut found = Vec::new();
    let mut child = row.child().and_then(|content| content.first_child());
    while let Some(widget) = child {
        child = widget.next_sibling();
        found.push(widget);
    }
    found
}

/// On every face, a row's box holds the selection's check first, the
/// texts second -- a title, the time and a line -- then the face's own
/// controls, and its delete button last, a small round flat one with the
/// same icon and name; each list at 360x294 fits; and the header's title
/// follows the width and the selection, whichever changes first.
fn one_shape() {
    for panel in Panel::ALL {
        let window = filled(panel);
        let rows = listed_rows(&window, panel);
        assert!(rows.len() >= 2, "{panel:?}: rows");
        for row in &rows {
            let children = children(row);
            let check = children[0]
                .downcast_ref::<gtk::CheckButton>()
                .unwrap_or_else(|| panic!("{panel:?}: the check comes first"));
            assert!(!check.is_visible(), "{panel:?}: no check unless selecting");
            let texts = &children[1];
            assert!(texts.hexpands(), "{panel:?}: the texts take the width");
            let lines: Vec<gtk::Label> = of_type(texts);
            assert!(lines.len() >= 3, "{panel:?}: title, time, line");
            assert!(lines[1].has_css_class("overview-time"), "{panel:?}");
            let delete = children
                .last()
                .and_then(|widget| widget.downcast_ref::<gtk::Button>())
                .unwrap_or_else(|| panic!("{panel:?}: the delete button comes last"));
            assert_eq!(
                (
                    delete.icon_name().as_deref(),
                    delete.tooltip_text().as_deref()
                ),
                (Some("edit-delete-symbolic"), Some("Delete")),
                "{panel:?}"
            );
            assert!(
                delete.has_css_class("circular") && delete.has_css_class("flat"),
                "{panel:?}: the small round button"
            );
            assert!(delete.is_visible());
        }
        narrowest(&window, &format!("{}-overview", panel.word()));
        // Narrow, the view switcher is the bottom bar's: the header shows
        // the count while the face selects, and the window's title after.
        let header: adw::HeaderBar = part(&window, "header_bar");
        let select: gtk::ToggleButton = part(&window, "select_button");
        select.emit_clicked();
        bus_drained();
        assert!(
            header
                .title_widget()
                .is_some_and(|title| title.is::<adw::WindowTitle>())
        );
        select.emit_clicked();
        bus_drained();
        assert!(header.title_widget().is_none(), "{panel:?}: narrow");
        // A selection begun narrow keeps its count as the window widens,
        // and ended there leaves the view switcher.
        select.emit_clicked();
        bus_drained();
        sized(&window, 870, 690);
        assert!(
            header
                .title_widget()
                .is_some_and(|title| title.is::<adw::WindowTitle>())
        );
        select.emit_clicked();
        bus_drained();
        assert!(
            header
                .title_widget()
                .is_some_and(|title| title.is::<adw::ViewSwitcher>())
        );
        // And begun wide, it keeps it as the window narrows.
        select.emit_clicked();
        bus_drained();
        sized(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height);
        assert!(
            header
                .title_widget()
                .is_some_and(|title| title.is::<adw::WindowTitle>())
        );
        window.destroy();
    }
}

/// The header's toggle starts the selection of the face shown: every row
/// shows its check in place of its delete button, the header says how
/// many are selected in place of the view switcher, "+" hides, and the
/// action bar offers Select All and Delete, which deletes the items
/// selected in one toast; its Undo brings them back, and the selection
/// ends.
fn selected_and_deleted() {
    for panel in Panel::ALL {
        let window = filled(panel);
        let select: gtk::ToggleButton = part(&window, "select_button");
        let bar: gtk::ActionBar = part(&window, "selection_bar");
        let header: adw::HeaderBar = part(&window, "header_bar");
        let new_button: gtk::Button = part(&window, "new_button");
        let before = listed_rows(&window, panel).len();
        assert!(!bar.is_revealed());
        select.emit_clicked();
        bus_drained();
        assert!(window.is_selecting(), "{panel:?}");
        assert!(bar.is_revealed());
        assert!(!new_button.is_visible(), "no adding while selecting");
        let title = header
            .title_widget()
            .and_downcast::<adw::WindowTitle>()
            .unwrap_or_else(|| panic!("{panel:?}: the count is the title"));
        assert_eq!(title.title(), "0 Selected");
        assert!(!deletes(&window));
        let shown = listed_rows(&window, panel);
        for row in &shown {
            let children = children(row);
            assert!(children[0].is_visible(), "{panel:?}: the check shows");
            assert!(
                !children.last().is_some_and(WidgetExt::is_visible),
                "{panel:?}: the delete button hides"
            );
        }
        // Activating a row selects it, again unselects it.
        shown[0].emit_activate();
        shown[1].emit_activate();
        bus_drained();
        assert_eq!(title.title(), "2 Selected");
        shown[1].emit_activate();
        bus_drained();
        assert_eq!(title.title(), "1 Selected");
        assert!(window.visible_dialog().is_none(), "selecting opens nothing");
        assert_eq!(window.page(), "main", "selecting opens no page");
        if panel == Panel::Alarm {
            pictured(&window, "selection");
        }
        assert!(deletes(&window));
        act(&window, "win.delete-selected", None);
        assert!(!window.is_selecting(), "{panel:?}: deleting ends it");
        assert!(!bar.is_revealed());
        assert!(new_button.is_visible());
        until_undrained("one deleted", || {
            listed_rows(&window, panel).len() == before - 1
        });
        toasted(&window, " deleted");
        undo(&window);
        until_undrained("the item back", || {
            listed_rows(&window, panel).len() == before
        });
        assert!(
            header
                .title_widget()
                .is_some_and(|widget| widget.is::<adw::ViewSwitcher>()),
            "{panel:?}: the switcher is back"
        );
        // The toggle again ends a selection, nothing selected.
        select.emit_clicked();
        bus_drained();
        listed_rows(&window, panel)[0].emit_activate();
        select.emit_clicked();
        bus_drained();
        assert!(!window.is_selecting());
        select.emit_clicked();
        bus_drained();
        assert_eq!(title.title(), "0 Selected", "{panel:?}: none kept");
        window.destroy();
    }
}

/// Each face's row deletes its item by its delete button, in a toast
/// whose Undo brings it back; deleted while another toast shows, the
/// toast that ends without Undo leaves it deleted; and nothing deleted
/// offers no toast.
fn deleted_by_rows() {
    for panel in Panel::ALL {
        let window = filled(panel);
        let before = listed_rows(&window, panel).len();
        let delete = children(&listed_rows(&window, panel)[0])
            .pop()
            .and_downcast::<gtk::Button>()
            .unwrap_or_else(|| panic!("{panel:?}: no delete button"));
        delete.emit_clicked();
        until_undrained("one deleted", || {
            listed_rows(&window, panel).len() == before - 1
        });
        toasted(&window, "1 ");
        undo(&window);
        until_undrained("the item back", || {
            listed_rows(&window, panel).len() == before
        });
        assert!(delete_first(&window, panel, false).is_none(), "{panel:?}");
        let toast =
            delete_first(&window, panel, true).unwrap_or_else(|| panic!("{panel:?}: no toast"));
        until_undrained("one deleted", || {
            listed_rows(&window, panel).len() == before - 1
        });
        toast.dismiss();
        bus_drained();
        assert_eq!(
            listed_rows(&window, panel).len(),
            before - 1,
            "{panel:?}: final"
        );
        window.destroy();
    }
}

/// Select All (`win.select-all`, Ctrl+A) starts the selection with every
/// item selected, and does the same within it; Escape ends it, and so does
/// another face, back from which nothing is selected; Delete
/// (`win.delete-selected`) deletes them all, Undo brings them all back,
/// and it deletes nothing outside a selection.
fn selected_by_keys() {
    for panel in Panel::ALL {
        let window = filled(panel);
        let header: adw::HeaderBar = part(&window, "header_bar");
        let before = listed_rows(&window, panel).len();
        act(&window, "win.select-all", None);
        assert!(window.is_selecting(), "{panel:?}: Ctrl+A selects");
        let title = header
            .title_widget()
            .and_downcast::<adw::WindowTitle>()
            .unwrap_or_else(|| panic!("{panel:?}: the count is the title"));
        assert_eq!(title.title(), format!("{before} Selected"));
        assert!(key_pressed(
            &window,
            gtk::gdk::Key::Escape,
            gtk::gdk::ModifierType::empty()
        ));
        assert!(!window.is_selecting(), "{panel:?}: Escape ends it");
        let select: gtk::ToggleButton = part(&window, "select_button");
        select.emit_clicked();
        bus_drained();
        assert!(window.is_selecting());
        act(&window, "win.select-all", None);
        assert_eq!(title.title(), format!("{before} Selected"));
        let other = panel.next();
        act(&window, "win.set-page", Some(&other.word().to_variant()));
        assert!(!window.is_selecting(), "{panel:?}: another face ends it");
        act(&window, "win.set-page", Some(&panel.word().to_variant()));
        // Back, the items selected before are selected no more.
        select.emit_clicked();
        bus_drained();
        assert_eq!(title.title(), "0 Selected", "{panel:?}: none kept");
        assert!(!deletes(&window));
        act(&window, "win.select-all", None);
        act(&window, "win.delete-selected", None);
        until_undrained("all deleted", || listed_rows(&window, panel).is_empty());
        toasted(&window, " deleted");
        assert!(!window.is_selecting());
        undo(&window);
        until_undrained("the items back", || {
            listed_rows(&window, panel).len() == before
        });
        // Without a selection, Delete deletes nothing, even an item
        // selected otherwise: its check holds its selection, shown or not.
        children(&listed_rows(&window, panel)[0])[0]
            .downcast_ref::<gtk::CheckButton>()
            .unwrap_or_else(|| panic!("{panel:?}: no check"))
            .set_active(true);
        window.delete_selected();
        bus_drained();
        assert_eq!(listed_rows(&window, panel).len(), before);
        window.destroy();
    }
}

/// Ctrl+A and Delete, routed as GTK routes a key: from a focused row,
/// whose list has a Ctrl+A of its own, Delete with nothing selected is
/// left to the row, Ctrl+A selects every item of the face, and Delete then
/// deletes them; from a dialog's entry, both keys are the entry's, and the
/// lists behind keep their items unselected.
fn keys_routed() {
    let control = gtk::gdk::ModifierType::CONTROL_MASK;
    let none = gtk::gdk::ModifierType::empty();
    for panel in Panel::ALL {
        let window = filled(panel);
        let before = listed_rows(&window, panel).len();
        assert!(
            listed_rows(&window, panel)[0].grab_focus(),
            "{panel:?}: a row takes the focus"
        );
        bus_drained();
        routed(&window, gtk::gdk::Key::Delete, none);
        assert_eq!(listed_rows(&window, panel).len(), before, "{panel:?}");
        assert!(routed(&window, gtk::gdk::Key::a, control), "{panel:?}");
        assert!(
            window.is_selecting(),
            "{panel:?}: Ctrl+A from a row selects"
        );
        let checked = listed_rows(&window, panel)
            .iter()
            .filter(|row| {
                children(row)[0]
                    .downcast_ref::<gtk::CheckButton>()
                    .is_some_and(gtk::CheckButton::is_active)
            })
            .count();
        assert_eq!(checked, before, "{panel:?}: every item selected");
        assert!(routed(&window, gtk::gdk::Key::Delete, none), "{panel:?}");
        until_undrained("all deleted", || listed_rows(&window, panel).is_empty());
        toasted(&window, " deleted");
        window.destroy();
    }
    let window = filled(Panel::Stopwatch);
    let before = listed_rows(&window, Panel::Stopwatch).len();
    act(&window, "win.new", None);
    let setup: StopwatchSetupDialog = dialog(&window);
    let name: adw::EntryRow = part(&setup, "name_entry");
    name.set_text("Run");
    assert!(name.grab_focus(), "the name takes the focus");
    bus_drained();
    assert!(
        routed(&window, gtk::gdk::Key::a, control),
        "the entry's Ctrl+A"
    );
    assert!(
        routed(&window, gtk::gdk::Key::Delete, none),
        "the entry's Delete"
    );
    assert!(!window.is_selecting(), "nothing selected behind the dialog");
    assert_eq!(listed_rows(&window, Panel::Stopwatch).len(), before);
    window.destroy();
}

/// The select toggle is insensitive on a face without items, as GNOME's
/// apps make it, sensitive once the face has one and insensitive again
/// once the last is deleted; Ctrl+A starts no selection on an empty face,
/// and a page other than the list takes no Ctrl+A.
fn nothing_to_select() {
    let settings = fresh_settings();
    settings
        .set_string(setting::PANEL, "timer")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_with(&clock(), &settings);
    let select: gtk::ToggleButton = part(&window, "select_button");
    assert!(!select.is_sensitive(), "nothing to select");
    act(&window, "win.select-all", None);
    assert!(!window.is_selecting());
    act(&window, "win.set-page", Some(&"stopwatch".to_variant()));
    assert!(window.stopwatch().add().is_some());
    bus_drained();
    assert!(select.is_sensitive(), "a stopwatch to select");
    act(&window, "win.select-all", None);
    act(&window, "win.delete-selected", None);
    assert!(!select.is_sensitive(), "the last stopwatch deleted");
    assert!(window.stopwatch().add().is_some());
    bus_drained();
    // On a stopwatch's page, Ctrl+A is not the list's.
    let rows: Vec<StopwatchRow> = of_type(&window.stopwatch());
    rows[0].emit_activate();
    bus_drained();
    assert_eq!(window.page(), "stopwatch");
    act(&window, "win.select-all", None);
    assert!(!window.is_selecting());
    window.destroy();
}

/// The alarm dialog's colour row offers none and the nine colours, each
/// named; the colour chosen is the alarm's, kept by the service, and drawn
/// as the row's title and swatch; the edit dialog shows it, and none again
/// takes it away.
fn alarm_coloured() {
    let settings = fresh_settings();
    settings
        .set_string(setting::PANEL, "alarm")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_with(&clock(), &settings);
    act(&window, "win.new", None);
    let setup: AlarmSetup = dialog(&window);
    let row: adw::ComboRow = part(&setup, "colour_row");
    assert_eq!(row.title(), "Colour");
    let model = row
        .model()
        .unwrap_or_else(|| panic!("the colour row offers nothing"));
    assert_eq!(model.n_items(), 10, "none and the nine colours");
    assert_eq!(colour::chosen(&row), None, "a new alarm has none");
    // Its factory makes a choice's widgets for a list item alone: handed
    // another object, as its signal's type allows, it leaves it alone.
    let factory = row
        .factory()
        .and_downcast::<gtk::SignalListItemFactory>()
        .unwrap_or_else(|| panic!("the colour row draws its choices by default"));
    let stranger = gtk::StringObject::new("blue");
    factory.emit_by_name::<()>("setup", &[&stranger]);
    assert_eq!(stranger.string(), "blue");
    colour::choose(&row, Some(Accent::Pink));
    pictured(&window, "alarm-colour");
    act(&setup, "setup.add", None);
    let item = window.alarm().alarms()[0].clone();
    assert_eq!(item.colour(), "pink");
    let held = engine().schedule().alarms()[0].clone();
    assert_eq!(held.colour, Some(Accent::Pink));
    let alarm_row = of_type::<AlarmRow>(&window.alarm())[0].clone();
    let content: gtk::Box = part(&alarm_row, "content");
    let swatch: gtk::Box = part(&alarm_row, "swatch");
    let title: gtk::Label = part(&alarm_row, "title");
    assert!(content.has_css_class("colour-pink"));
    assert!(swatch.is_visible());
    assert!(title.has_css_class("coloured"));
    assert_eq!(title.label(), "Alarm", "an alarm without a name");
    alarm_row.emit_activate();
    bus_drained();
    let edit: AlarmSetup = dialog(&window);
    let row: adw::ComboRow = part(&edit, "colour_row");
    assert_eq!(colour::chosen(&row), Some(Accent::Pink));
    colour::choose(&row, None);
    act(&edit, "setup.add", None);
    bus_drained();
    assert_eq!(engine().schedule().alarms()[0].colour, None);
    assert!(!content.has_css_class("colour-pink"));
    assert!(!swatch.is_visible());
    window.destroy();
}

/// With a dialog over the lists, Select All (Ctrl+A) and Delete are the
/// dialog's keys, not the lists': nothing behind it is selected or
/// deleted. While a face selects, "+" (Ctrl+N) opens no dialog.
fn dialog_over_lists() {
    let window = filled(Panel::Alarm);
    let before = listed_rows(&window, Panel::Alarm).len();
    act(&window, "win.new", None);
    let setup: AlarmSetup = dialog(&window);
    act(&window, "win.select-all", None);
    assert!(!window.is_selecting(), "nothing selected behind a dialog");
    act(&setup, "setup.cancel", None);
    assert!(window.visible_dialog().is_none());
    act(&window, "win.select-all", None);
    assert!(window.is_selecting());
    act(&window, "win.new", None);
    assert!(
        window.visible_dialog().is_none(),
        "no adding while selecting"
    );
    assert_eq!(listed_rows(&window, Panel::Alarm).len(), before);
    window.destroy();
}

/// Undo brings back what was deleted but a place added again since, which
/// a place is not twice, and no stopwatch beyond the list's limit, whose
/// place one added since took.
fn undo_within_bounds() {
    let window = filled(Panel::World);
    let world = window.world();
    let berlin = world
        .item(PLACES[0])
        .unwrap_or_else(|| panic!("no clock of {}", PLACES[0]));
    let toast = world
        .delete(std::slice::from_ref(&berlin))
        .unwrap_or_else(|| panic!("no toast"));
    world.add(PLACES[0]);
    until_undrained("Berlin added again", || world.item(PLACES[0]).is_some());
    // Its Undo, as the toast's button gives it.
    toast.emit_by_name::<()>("button-clicked", &[]);
    bus_drained();
    let berlins = world
        .clocks()
        .iter()
        .filter(|clock| clock.identifier() == PLACES[0])
        .count();
    assert_eq!(berlins, 1, "a place once");
    assert_eq!(world.clocks().len(), PLACES.len());
    act(&window, "win.set-page", Some(&"stopwatch".to_variant()));
    let stopwatches = window.stopwatch();
    while stopwatches.add().is_some() {}
    assert_eq!(stopwatches.stopwatches().len(), LIMIT);
    let gone = stopwatches.stopwatches()[1].clone();
    let toast = stopwatches
        .delete(std::slice::from_ref(&gone))
        .unwrap_or_else(|| panic!("no toast"));
    assert!(stopwatches.add().is_some(), "its place taken");
    toast.emit_by_name::<()>("button-clicked", &[]);
    bus_drained();
    assert_eq!(stopwatches.stopwatches().len(), LIMIT, "none beyond it");
    assert!(!stopwatches.stopwatches().contains(&gone));
    window.destroy();
}

/// Enter in a dialog's name accepts the dialog, as its Add, Start or Done
/// would: the stopwatch's dialog adds a stopwatch of that name, and a
/// timer's edit renames it.
fn enter_accepts() {
    let window = filled(Panel::Stopwatch);
    let stopwatches = window.stopwatch();
    let before = stopwatches.stopwatches().len();
    act(&window, "win.new", None);
    let added: StopwatchSetupDialog = dialog(&window);
    let entry = added.name_entry();
    entry.set_text("Laps");
    entry.emit_by_name::<()>("entry-activated", &[]);
    assert!(window.visible_dialog().is_none(), "accepted");
    assert_eq!(stopwatches.stopwatches().len(), before + 1);
    assert!(
        stopwatches
            .stopwatches()
            .iter()
            .any(|item| item.name() == "Laps")
    );
    act(&window, "win.set-page", Some(&"timer".to_variant()));
    let tea = window.timer().timers()[0].clone();
    let edit = window
        .timer()
        .edit(&tea)
        .unwrap_or_else(|| panic!("no timer's dialog"));
    let entry = edit.name_entry();
    entry.set_text("Green Tea");
    entry.emit_by_name::<()>("entry-activated", &[]);
    until_undrained("the timer renamed", || tea.name() == "Green Tea");
    window.destroy();
}
