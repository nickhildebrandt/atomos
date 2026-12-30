// SPDX-License-Identifier: GPL-3.0-or-later

//! The window switcher: shown while the compositor's switcher has entries,
//! each an app's icon and name, the chosen one highlighted; hidden again
//! when it has none.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_shell::app_item::AppItem;
use atomos_shell::role::Role;
use atomos_shell::switcher::Switcher;
use atomos_shell_model::desktop::Client;

use crate::{looks, registered, state, switcher_of, test, told, window};

pub(crate) fn switcher_tests() -> Vec<Test> {
    vec![
        test(
            "switcher::three_apps_the_second_chosen",
            three_apps_the_second_chosen,
        ),
        test("switcher::started_hidden", switcher_started_hidden),
    ]
}

fn three_apps_the_second_chosen() {
    let application = registered();
    let (state, _) = state();
    let switcher = Switcher::new(&application, &state);
    assert!(!switcher.is_visible(), "no entries, no switcher");
    let mut client = Client::new();
    told(
        &state,
        &mut client,
        vec![
            window(1, "test.atomos.Files", "Home", 0),
            window(2, "test.atomos.Clocks", "World", 0),
            window(3, "test.atomos.Music", "Albums", 0),
            switcher_of(&[3, 2, 1], 1),
        ],
    );
    assert!(switcher.is_visible());
    assert_eq!(state.chosen(), 1);
    assert_eq!(state.chosen_name(), "Clocks");
    assert_eq!(switcher.title().as_deref(), Some("Clocks"));
    looks(&switcher, "switcher");
    // The choice moves without the entries changing.
    told(&state, &mut client, vec![switcher_of(&[3, 2, 1], 2)]);
    assert_eq!(state.chosen_name(), "Files");
    // An entry of an app without a desktop entry is named by its
    // identifier, with the fallback icon.
    told(
        &state,
        &mut client,
        vec![window(4, "xterm", "", 0), switcher_of(&[4], 0)],
    );
    assert_eq!(state.chosen_name(), "xterm");
    // A program's -- a window of no app, as one started from a terminal --
    // by its window's own title, never an installed app's name, whatever
    // the title says (the rulebook's R22.88).
    told(
        &state,
        &mut client,
        vec![window(5, "", "Clocks", 0), switcher_of(&[5, 2], 0)],
    );
    assert_eq!(state.chosen_name(), "Clocks");
    assert_eq!(
        state
            .switcher()
            .item(0)
            .and_downcast::<AppItem>()
            .map(|item| item.id()),
        Some("window:5".into())
    );
    told(&state, &mut client, vec![switcher_of(&[], 0)]);
    assert!(!switcher.is_visible());
    assert_eq!(state.chosen(), gtk::INVALID_LIST_POSITION);
    switcher.destroy();
}

fn switcher_started_hidden() {
    let application = registered();
    let _state = atomos_shell::application::start(
        &application,
        Role::Switcher,
        None,
        &crate::fixture("data"),
        atomos_shell::handed::Handed::HERS,
    );
    let shown: Vec<Switcher> = application
        .windows()
        .into_iter()
        .filter_map(|window| window.downcast::<Switcher>().ok())
        .collect();
    assert_eq!(shown.len(), 1);
    assert!(!shown[0].is_visible());
    for window in shown {
        window.destroy();
    }
}
