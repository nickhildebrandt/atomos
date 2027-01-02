// SPDX-License-Identifier: GPL-3.0-or-later

//! The three pages as a person and a screen reader meet them: drawn at
//! the window's own size and at the smallest, in English, in German and in
//! the dark style; every graph in a tall window, the search with its
//! matches and the question before ending a process; each named for a
//! screen reader and reached by keyboard; the pages crossfading as the
//! switcher's choice changes; and the window held to the rulebook's
//! interaction patterns (§23).

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use std::cell::Cell;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::motion::Transition;
use atomos_desktop_kit::translation::Domain;
use atomos_desktop_kit::{help, program};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, conformance, layout, picture, translations};
use atomos_layout::MINIMUM_SIZE;
use atomos_quantity_notation::{Notation, Numbers};
use atomos_system_monitor::application::PROGRAM;
use atomos_system_monitor::messages;
use atomos_system_monitor::settings::keys::CURRENT_TAB;
use atomos_system_monitor::window::Window;
use atomos_system_monitor_model::processes::Column;
use atomos_system_monitor_model::resources::Usage;

use super::{
    descendants, drained, golden, labels, registered, said, scripted, scripted_half_minute, until,
    window,
};

/// The tests of this module.
pub(crate) fn pages_tests() -> Vec<Test> {
    vec![
        Test::new("every_page_is_drawn_and_named", every_page),
        Test::new("every_page_fits_the_smallest_window", smallest),
        Test::new(
            "every_page_fits_the_smallest_window_in_every_shipped_language",
            every_language,
        ),
        Test::new("switching_pages_crossfades", crossfaded),
        Test::new("the_window_speaks_german", german),
        Test::new(
            "a_window_in_german_writes_its_quantities_in_german",
            german_quantities,
        ),
        Test::new("the_dark_style_is_drawn", dark),
        Test::new("the_window_keeps_the_interaction_patterns", conforms),
        Test::new("the_primary_menu_chooses_whose_processes", primary_menu),
        Test::new("a_window_without_a_source_stays_empty", sourceless),
        Test::new(
            "a_page_kept_elsewhere_is_shown_and_not_written_again",
            kept_elsewhere,
        ),
        Test::new("a_tall_window_draws_all_four_graphs", tall),
        Test::new("the_search_is_drawn_with_the_processes_it_found", searched),
        Test::new("the_question_before_ending_is_drawn", question),
    ]
}

/// The pages, in the order of the switcher.
const PAGES: [&str; 3] = ["resources", "processes", "disks"];

/// `window` on `page`, drawn and named, compared with the goldens of
/// `topic`.
pub(crate) fn compared(window: &Window, page: &str, topic: &str) {
    WidgetExt::activate_action(window, "win.show-page", Some(&page.to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, &format!("{page}.png")))
        .unwrap_or_else(|error| panic!("{topic} {page}: {}", said(&error)));
    let tree = accessibility::tree(window);
    accessibility::compare(&tree, &golden(topic, &format!("{page}.txt")))
        .unwrap_or_else(|error| panic!("{topic} {page}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(window),
        Vec::<String>::new(),
        "{topic} {page}"
    );
}

/// Every page, at the window's own size.
fn every_page() {
    let window = scripted_half_minute();
    for page in PAGES {
        compared(&window, page, "pages");
        assert_eq!(window.page(), page);
    }
    window.destroy();
}

/// Verifies: R23.7. Technique: partition. Oracle: specification.
/// Every page at 360 by 294 in every language the System Monitor ships
/// fits and draws nothing GTK or libadwaita warns of (the test kit's
/// `conformance::every_language`).
fn every_language() {
    let found = conformance::every_language(
        &PROGRAM,
        Path::new(env!("CARGO_MANIFEST_DIR")),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &PAGES.map(|page| {
            (page, move || {
                let window = scripted();
                WidgetExt::activate_action(&window, "win.show-page", Some(&page.to_variant()))
                    .unwrap_or_else(|error| panic!("{}", said(&error)));
                window
            })
        }),
    );
    assert_eq!(found, Vec::<String>::new());
}

/// Every page works at the desktop's smallest size: nothing drawn beyond it,
/// nothing warned of, and the switcher at the bottom.
fn smallest() {
    let window = scripted_half_minute();
    for page in PAGES {
        WidgetExt::activate_action(&window, "win.show-page", Some(&page.to_variant()))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(
            layout::fits(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height),
            Vec::<String>::new(),
            "{page}"
        );
        compared(&window, page, "narrow");
    }
    assert!(
        window.processes_page().narrow(),
        "the narrow window hides the disk columns"
    );
    window.destroy();
}

/// Switching pages crossfades: the pages' stack is the kit's content
/// stack, and each page chosen is the one it shows.
fn crossfaded() {
    let window = scripted();
    let stack = descendants(window.upcast_ref())
        .into_iter()
        .filter(|widget| widget.buildable_id().as_deref() == Some("stack"))
        // A view switcher's buttons have stacks of that name of their own.
        .find_map(|widget| widget.downcast::<adw::ViewStack>().ok())
        .unwrap_or_else(|| panic!("no stack of the pages"));
    assert_eq!(
        Transition::of(stack.upcast_ref()),
        Some(Transition::Content)
    );
    for page in PAGES.into_iter().rev() {
        WidgetExt::activate_action(&window, "win.show-page", Some(&page.to_variant()))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        drained();
        assert_eq!(stack.visible_child_name().as_deref(), Some(page));
        assert_eq!(window.page(), page);
    }
    window.destroy();
}

/// The Processes page and the Resources page in German.
fn german() {
    in_german(|| {
        let window = scripted_half_minute();
        compared(&window, "processes", "german");
        compared(&window, "resources", "german");
        window.destroy();
    });
}

/// One window's processor shares and memory legend in German: the
/// window's own, in the tests' C numbers, its shares in German's percent
/// pattern with a no-break space; and the same writers in German's numbers
/// -- the comma for a radix -- memory in "GiB" and the share "35,0 %"
/// (§5d rule 55; clarity round 1's finding: "35.0 %" beside "(37.5%)" in
/// one window). The legends' patterns are the app's own, German's "von"
/// its catalogue carries over from upstream's; their shares are the one
/// writer's, in German's percent pattern as every other share of the
/// window (R9.9). The memory's legend is the test laptop's (roadmap
/// M22.828): installed and usable apart, and its parts adding up.
fn german_quantities() {
    in_german(|| {
        let window = scripted_half_minute();
        let shown = labels(&window.resources_page());
        for share in ["35.0\u{a0}%", "50.0\u{a0}%", "65.0\u{a0}%", "80.0\u{a0}%"] {
            assert!(
                shown.iter().any(|text| text == share),
                "{share:?} in {shown:?}"
            );
        }
        // The laptop's memory: installed and usable, and the parts in use
        // set in under it.
        assert!(
            shown.iter().any(|text| text
                == "32\u{a0}GiB eingebaut, 31.0\u{a0}GiB nutzbar\n\
                    1.0\u{a0}GiB beim Start von Firmware, Grafik und Kernel reserviert\n\
                    Belegt 1.8\u{a0}GiB (5.9\u{a0}%)\n\
                    \u{a0}\u{a0}\u{a0}\u{a0}Programme 0.9\u{a0}GiB\n\
                    \u{a0}\u{a0}\u{a0}\u{a0}System 0.3\u{a0}GiB\n\
                    \u{a0}\u{a0}\u{a0}\u{a0}Vom System freigehalten 0.4\u{a0}GiB\n\
                    \u{a0}\u{a0}\u{a0}\u{a0}Vom System nicht benannt 0.2\u{a0}GiB\n\
                    Zwischenspeicher 0.4\u{a0}GiB\n\
                    Frei 28.8\u{a0}GiB"),
            "{shown:?}"
        );
        window.destroy();
        let german = Notation {
            translation: &Domain(atomos_quantity_notation::DOMAIN),
            numbers: Numbers {
                radix: ',',
                group_separator: Some('.'),
            },
        };
        let memory = Usage {
            used: 6 << 30,
            total: 16 << 30,
        };
        assert_eq!(messages::share(35.0, &german), "35,0\u{a0}%");
        assert_eq!(
            messages::used_of(Some(memory), &german),
            "6\u{a0}GiB (37,5\u{a0}%) von 16\u{a0}GiB"
        );
        assert_eq!(messages::memory(9 << 29, &german), "4,5\u{a0}GiB");
    });
}

/// Runs `shown` with the messages in German, from the catalogue as it is
/// compiled; the messages go back to English whatever it finds.
pub(crate) fn in_german(shown: impl FnOnce()) {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_system_monitor::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    PROGRAM.translate_from(compiled.path());
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(shown));
    PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

/// The dark style.
fn dark() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    drained();
    assert!(styles.is_dark());
    let window = scripted_half_minute();
    compared(&window, "resources", "dark");
    window.destroy();
    styles.set_color_scheme(adw::ColorScheme::Default);
    drained();
}

/// The System Monitor keeps every rule the test kit checks: its menu, its
/// key table with every common key and F10, its widths, its page of the
/// manual.
fn conforms() {
    let application = registered();
    let (window, found) = conformance::violations(
        &PROGRAM,
        &application,
        &scripted_half_minute,
        Path::new(env!("CARGO_MANIFEST_DIR")),
    );
    assert_eq!(found, Vec::<String>::new());
    assert_eq!(
        help::page(Path::new(help::DIRECTORY), &PROGRAM),
        Path::new("/usr/share/doc/atomos/html/desktop/system-monitor.html")
    );
    window.destroy();
}

/// The actions of each group of a menu.
fn groups(menu: &gio::MenuModel) -> Vec<Vec<String>> {
    (0..menu.n_items())
        .filter_map(|index| menu.item_link(index, gio::MENU_LINK_SECTION))
        .map(|group| {
            (0..group.n_items())
                .filter_map(|index| {
                    group.item_attribute_value(index, gio::MENU_ATTRIBUTE_ACTION, None)
                })
                .filter_map(|action| action.get::<String>())
                .collect()
        })
        .collect()
}

/// The primary menu is Refresh and the kit's standard group; whose
/// processes are shown is a view option beside the content, the
/// setting's, both ways.
fn primary_menu() {
    let window = scripted_half_minute();
    let model = atomos_desktop_kit::menu::primary(&window)
        .and_then(|button| button.menu_model())
        .unwrap_or_else(|| panic!("no primary menu"));
    assert_eq!(
        groups(&model),
        [
            vec!["win.refresh"],
            vec!["app.preferences", "app.shortcuts", "app.help", "app.about"],
        ]
    );
    let state = || {
        window
            .action_state("show-whose-processes")
            .and_then(|state| state.get::<String>())
    };
    assert_eq!(state().as_deref(), Some("user"));
    WidgetExt::activate_action(
        &window,
        "win.show-whose-processes",
        Some(&"all".to_variant()),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(window.settings().string("show-whose-processes"), "all");
    window
        .settings()
        .set_string("show-whose-processes", "active")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(state().as_deref(), Some("active"));
    window.destroy();
}

/// A window whose source could not be opened shows its pages empty, and
/// a refresh reads nothing.
fn sourceless() {
    let window = window(None);
    assert!(!window.is_reading());
    assert_eq!(window.processes_page().rows().len(), 0);
    assert_eq!(window.file_systems_page().rows().len(), 0);
    window.destroy();
}

/// The page to open at next, written elsewhere -- by another window, or
/// by `gsettings` -- is shown at once, and the window writes it no second
/// time.
fn kept_elsewhere() {
    let window = window(None);
    let settings = window.settings();
    let writes = Rc::new(Cell::new(0_u32));
    let handler = settings.connect_changed(Some(CURRENT_TAB), {
        let writes = Rc::clone(&writes);
        move |_, _| writes.set(writes.get() + 1)
    });
    assert_ne!(window.page(), "disks");
    settings
        .set_string(CURRENT_TAB, "disks")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(window.page(), "disks");
    assert_eq!(settings.string(CURRENT_TAB), "disks");
    assert_eq!(writes.get(), 1);
    settings.disconnect(handler);
    window.destroy();
}

/// The Resources page in a window tall enough for every graph: the disks'
/// below the network's, with its legend.
fn tall() {
    let window = scripted_half_minute();
    window.set_default_size(800, 1000);
    compared(&window, "resources", "tall");
    window.destroy();
}

/// The Processes page searched for "fire": the search open over the list,
/// and the one process it matches listed.
fn searched() {
    let window = scripted_half_minute();
    WidgetExt::activate_action(&window, "win.search", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let page = window.processes_page();
    page.search_entry().set_text("fire");
    until("the search is applied", || {
        page.rows()
            .iter()
            .map(|row| row.text(Column::Name))
            .collect::<Vec<_>>()
            == ["firefox"]
    });
    compared(&window, "processes", "search");
    window.destroy();
}

/// Ending Firefox asks first: the question names the process, over the
/// list with Firefox selected and the bar of its actions under it.
fn question() {
    let window = scripted_half_minute();
    WidgetExt::activate_action(&window, "win.show-page", Some(&"processes".to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.processes_page().select(0, true);
    drained();
    WidgetExt::activate_action(&window, "win.send-signal", Some(&"end".to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let heading = window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .and_then(|dialog| dialog.heading());
    assert_eq!(heading.as_deref(), Some("End firefox?"));
    compared(&window, "processes", "ending");
    window.destroy();
}
