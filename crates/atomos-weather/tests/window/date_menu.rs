// SPDX-License-Identifier: GPL-3.0-or-later

//! The date menu's entry as the shell reads it (decision 0262): over the
//! private bus, from a connection of the test's own,
//! `de.ts13.atomos.DesktopShell.DateMenu1.GetItems` at the application's path --
//! the place shown, named as the search names it, described by the
//! forecast held, asked with `Held` and never `Forecast` -- and
//! `ItemsChanged` after a change of what it is worked out from.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_json::json;
use atomos_shell_interface::interface::{GET_ITEMS, ITEMS_CHANGED};
use atomos_shell_interface::items;
use atomos_shell_model::provided::{DATE_MENU, Item};
use atomos_weather::date_menu::{DateMenu, SHOW_PLACE, registered};
use atomos_weather::search_provider::{OBJECT, Places};
use atomos_weather::settings::{SCHEMA, keys};

use crate::provider::shell;
use crate::service::{self, Answer, fake};
use crate::{OSLO, drained, in_oslo, said, test, until_undrained};

/// The tests of the date menu's entry.
pub(crate) fn date_menu_tests() -> Vec<Test> {
    vec![
        test(
            "the_date_menu_shows_the_place_shown_with_its_held_forecast",
            place_shown,
        ),
        test("the_date_menu_says_a_change_whole", changed),
        test(
            "the_date_menu_falls_back_to_the_first_place_kept_and_to_none",
            fallen_back,
        ),
        test(
            "the_date_menu_shows_the_current_location_while_it_is_known",
            current,
        ),
        test(
            "an_overtaken_answer_and_an_unreadable_source_serve_nothing",
            overtaken,
        ),
    ]
}

/// What the date menu's entries were last said to be: read, or why not.
type Said = Option<Result<Vec<Item>, String>>;

/// The application's entries once `done` holds of them ([`served_by`]).
fn served_when(
    shell: &gio::DBusConnection,
    what: &str,
    done: impl Fn(&[Item]) -> bool,
) -> Vec<Item> {
    served_by(shell, SCHEMA.word(), what, done)
}

/// The items of the list GDBus hands over as `list`, read by the shell's
/// reader as the wire carries them; what keeps them from reading, said.
fn listed(list: &glib::Variant) -> Result<Vec<Item>, String> {
    let value = atomos_desktop_kit::carried::value(list).map_err(|error| said(&error))?;
    items::read(&value).map_err(|error| said(&error))
}

/// The entries the connection `serving` names serves once `done` holds of
/// them: those `GetItems` answers, and then those each `ItemsChanged`
/// says, the latest kept. Each arrives as a dispatch of the main context,
/// which wakes the wait; the wait nests no other, which would take a
/// change's dispatch from it.
fn served_by(
    shell: &gio::DBusConnection,
    serving: &str,
    what: &str,
    done: impl Fn(&[Item]) -> bool,
) -> Vec<Item> {
    let last: Rc<RefCell<Said>> = Rc::new(RefCell::new(None));
    // Subscribed before the call: the bus adds the match before it
    // answers, so that no change after the answer is missed, and both come
    // from the application in the order it sent them.
    let kept = last.clone();
    let subscription = shell.subscribe_to_signal(
        Some(serving),
        Some(DATE_MENU.word()),
        Some(ITEMS_CHANGED),
        Some(OBJECT),
        None,
        gio::DBusSignalFlags::NONE,
        move |signal| {
            kept.replace(Some(listed(&signal.parameters.child_value(0))));
        },
    );
    let kept = last.clone();
    shell.call(
        Some(serving),
        OBJECT,
        DATE_MENU.word(),
        GET_ITEMS,
        None,
        None,
        gio::DBusCallFlags::NONE,
        5000,
        gio::Cancellable::NONE,
        move |answer| {
            kept.replace(Some(
                answer
                    .map_err(|error| said(&error))
                    .and_then(|answer| listed(&answer.child_value(0))),
            ));
        },
    );
    until_undrained(what, || match &*last.borrow() {
        None => false,
        Some(Ok(entries)) => done(entries),
        Some(Err(why)) => panic!("the date menu's entries: {why}"),
    });
    drop(subscription);
    match last.take() {
        Some(Ok(entries)) => entries,
        _ => unreachable!("the wait ended on entries"),
    }
}

/// Sets the string `key` of `settings`.
fn set(settings: &gio::Settings, key: &str, value: &str) {
    settings
        .set_string(key, value)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The place shown: one entry, Oslo, described by its held forecast with
/// its condition's picture, a click showing it; asked with `Held` alone.
/// Nothing held: the name alone, and the Weather's own picture. The entry
/// is the application's as the shell reads it, served on a connection of
/// the test's own and asking a fake service of its own, which no other
/// party's asking reaches (the service's module says why).
fn place_shown() {
    let own = service::own();
    let settings = in_oslo("hourly");
    let serving = shell();
    let _menu = DateMenu::on(
        &serving,
        &crate::registered(),
        &crate::sources_of(&own),
        Places::of(&crate::launched()),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let menu = serving
        .unique_name()
        .unwrap_or_else(|| panic!("a connection to the bus has a name"));
    let shell = shell();
    let word = format!("place:{OSLO}");
    let entries = served_by(&shell, &menu, "Oslo described", |entries| {
        entries.len() == 1 && entries[0].id == word && entries[0].subtitle.is_some()
    });
    let entry = &entries[0];
    assert_eq!(entry.title, "Oslo");
    let subtitle = entry.subtitle.clone().unwrap_or_default();
    assert!(subtitle.contains("\u{b0}C"), "{subtitle}");
    assert!(
        entry
            .icon
            .as_deref()
            .is_some_and(|icon| icon != SCHEMA.word()),
        "the condition's picture: {:?}",
        entry.icon
    );
    let action = entry.action.clone().unwrap_or_else(|| panic!("no action"));
    assert_eq!(action.name, SHOW_PLACE);
    assert_eq!(action.target.as_deref(), Some(word.as_str()));
    let seen = own.seen();
    assert!(
        !seen.is_empty()
            && seen
                .iter()
                .all(|method| method == "de.ts13.atomos.Forecasts.Held"),
        "the date menu asks the service with Held alone: {seen:?}"
    );
    own.answer(Answer::CURRENT, Answer::Error("NotHeld", json!({})));
    set(&settings, keys::SHOWN, "NO/Bergen");
    let entries = served_by(&shell, &menu, "Bergen named", |entries| {
        entries.len() == 1 && entries[0].id == "place:NO/Bergen"
    });
    assert_eq!(entries[0].subtitle, None);
    assert_eq!(entries[0].icon.as_deref(), Some(SCHEMA.word()));
    // A window of another kind, come and gone, shows no place: the entry
    // stays the place shown's.
    let other = gtk::Window::builder()
        .application(&crate::registered())
        .build();
    other.destroy();
    let entries = served_by(&shell, &menu, "Bergen kept", |entries| {
        entries.len() == 1 && entries[0].id == "place:NO/Bergen"
    });
    assert_eq!(entries[0].title, "Bergen");
    let _ = shell.close_sync(gio::Cancellable::NONE);
    let _ = serving.close_sync(gio::Cancellable::NONE);
}

/// A change of the place shown is said by `ItemsChanged`, whole.
fn changed() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let settings = in_oslo("hourly");
    crate::registered();
    let shell = shell();
    let _ = served_when(&shell, "Oslo", |entries| {
        entries.first().is_some_and(|entry| entry.title == "Oslo")
    });
    let heard = Rc::new(RefCell::new(Vec::new()));
    let kept = heard.clone();
    let subscription = shell.subscribe_to_signal(
        Some(SCHEMA.word()),
        Some(DATE_MENU.word()),
        Some(ITEMS_CHANGED),
        Some(OBJECT),
        None,
        gio::DBusSignalFlags::NONE,
        move |signal| {
            if let Ok(entries) = listed(&signal.parameters.child_value(0)) {
                kept.borrow_mut().push(entries);
            }
        },
    );
    set(&settings, keys::SHOWN, "NO/Bergen");
    until_undrained("the change said", || {
        heard
            .borrow()
            .iter()
            .any(|entries| entries.len() == 1 && entries[0].id == "place:NO/Bergen")
    });
    drop(subscription);
    let _ = shell.close_sync(gio::Cancellable::NONE);
}

/// With no place shown, the entry is the first place kept; with none kept
/// either, there is none.
fn fallen_back() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let settings = in_oslo("hourly");
    for window in crate::registered().windows() {
        window.destroy();
    }
    drained();
    settings
        .set_strv(keys::PLACES, ["NO/Bergen", OSLO])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    set(&settings, keys::SHOWN, "");
    let shell = shell();
    let _ = served_when(&shell, "the first place kept", |entries| {
        entries.len() == 1 && entries[0].id == "place:NO/Bergen"
    });
    settings
        .set_strv(keys::PLACES, Vec::<&str>::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let _ = served_when(&shell, "no entry", <[Item]>::is_empty);
    let _ = shell.close_sync(gio::Cancellable::NONE);
}

/// The current location, while the window knows it, is the entry where no
/// place is shown: not before the window has found it.
fn current() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let settings = in_oslo("hourly");
    let application = crate::registered();
    for window in application.windows() {
        window.destroy();
    }
    drained();
    let window = crate::window_with(&settings);
    set(&settings, keys::SHOWN, "");
    let shell = shell();
    // The window has not found the current location: the first place kept.
    let _ = served_when(&shell, "the first place kept", |entries| {
        entries.len() == 1 && entries[0].id == format!("place:{OSLO}")
    });
    window.located(Ok(atomos_places::Coordinates {
        latitude: 59.95,
        longitude: 10.8,
    }));
    let entries = served_when(&shell, "the current location", |entries| {
        entries.len() == 1 && entries[0].id == "current"
    });
    assert_eq!(entries[0].title, "Oslo");
    window.destroy();
    let _ = served_when(&shell, "the first place kept again", |entries| {
        entries.len() == 1 && entries[0].id == format!("place:{OSLO}")
    });
    let _ = shell.close_sync(gio::Cancellable::NONE);
}

/// An answer overtaken by a later asking is dropped, the later one
/// served; a table that does not read serves no entry; an entry served once is refused a second time on its
/// connection, and an application on no bus serves none; a list the shell
/// could not be told of is served all the same.
fn overtaken() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    in_oslo("hourly");
    let application = crate::registered();
    let own = shell();
    let menu = DateMenu::on(
        &own,
        &application,
        &crate::sources(),
        Places::of(&crate::launched()),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    menu.refresh();
    menu.refresh();
    until_undrained("the later answer", || {
        menu.items()
            .first()
            .is_some_and(|entry| entry.subtitle.is_some())
    });
    assert_eq!(menu.items().len(), 1);
    let connection = application
        .dbus_connection()
        .unwrap_or_else(|| panic!("no bus"));
    assert!(
        registered(
            Some(&connection),
            &application,
            &crate::sources(),
            Places::of(&crate::launched())
        )
        .is_none(),
        "the entry is served already"
    );
    assert!(
        registered(
            None,
            &application,
            &crate::sources(),
            Places::of(&crate::launched())
        )
        .is_none(),
        "no bus, no entry"
    );
    // The shell is not told once the connection is closed; the entry is
    // worked out and held all the same.
    let _ = own.close_sync(gio::Cancellable::NONE);
    fake().answer(Answer::CURRENT, Answer::Error("NotHeld", json!({})));
    menu.refresh();
    until_undrained("the entry without a forecast", || {
        menu.items()
            .first()
            .is_some_and(|entry| entry.subtitle.is_none())
    });
    drop(menu);
    // A table that does not read serves no entry.
    let own = shell();
    let menu = DateMenu::on(
        &own,
        &application,
        &crate::sources(),
        Places {
            settings: crate::launched(),
            table: || None,
        },
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(menu.items(), Vec::new());
    drop(menu);
    let _ = own.close_sync(gio::Cancellable::NONE);
    fake().answer(Answer::CURRENT, Answer::CURRENT);
}
