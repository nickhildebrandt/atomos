// SPDX-License-Identifier: Apache-2.0

//! The row that offers choices and explains each, on a headless display
//! (roadmap M22.213; the owner, D-20261224-0145-3: beside each choice one
//! plain sentence on its effect, with the size it takes and who does the
//! work). Each test is an example-based check of one requirement, its
//! oracle the texts handed in: the row's subtitle and accessible
//! description follow the choice chosen; the list shows every choice's
//! label, sentence and facts, the chosen one marked as it changes, each
//! item named; an interface definition makes the row by its type's name;
//! and the row is drawn and named in the smallest window, 360 by 294,
//! against its goldens (`ATOMOS_BLESS=1` writes them anew).

#[path = "common/app.rs"]
mod app;
#[path = "common/line.rs"]
mod line;
#[path = "common/pictures.rs"]
mod pictures;

use std::process::ExitCode;

use adw::prelude::*;
use atomos_desktop_kit::choice_row::{Choice, ChoiceRow};
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program, WindowState};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::wait::{drained, until_undrained};
use atomos_desktop_testkit::{accessibility, layout, picture};
use atomos_error::said;
use atomos_layout::MINIMUM_SIZE;

use app::{in_window, unwarned};
use pictures::golden;

/// The program the tests make an app of, whose start puts the kit's
/// stylesheet on the display.
static PROGRAM: Program = Program {
    identifier: atomos_namespace::name!("ChoiceRowTest"),
    name: "Choice Row Test",
    summary: "Tests the kit's choice row",
    about: Label::new("_About Choice Row Test"),
    domain: "atomos-choice-row-test",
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
    manual: "desktop/choice-row-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
    command_line: &line::LINE,
};

/// The icon libadwaita's own list marks the chosen item by.
const MARK: &str = "object-select-symbolic";

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "the_row_shows_the_chosen_choice_s_sentence_and_facts",
            explanation_followed,
        ),
        Test::new(
            "the_list_shows_every_choice_explained_and_marks_the_chosen_one_as_it_changes",
            list_shown,
        ),
        Test::new(
            "an_interface_definition_makes_the_row_by_its_name",
            row_built,
        ),
        Test::new(
            "the_row_is_drawn_and_named_in_the_smallest_window",
            row_drawn,
        ),
    ];
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// Three choices of a quality, as an app hands them: the first without
/// facts, as "Automatic" may be.
fn qualities() -> [Choice; 3] {
    [
        Choice::new(
            "Automatic (recommended)",
            "Good quality at a moderate size.",
            None,
        ),
        Choice::new(
            "Smallest",
            "The smallest files; fine detail is lost.",
            Some("About 20 MB a minute"),
        ),
        Choice::new(
            "Best",
            "The finest detail; the largest files.",
            Some("About 110 MB a minute · The graphics card does the work"),
        ),
    ]
}

fn explanation_followed() {
    let row = ChoiceRow::new("_Quality");
    assert_eq!(row.title(), "_Quality");
    assert!(row.uses_underline());
    assert_eq!((row.chosen(), row.subtitle().as_deref()), (None, Some("")));
    let choices = qualities();
    row.set_choices(&choices, 2);
    assert_eq!(row.choices(), choices.to_vec());
    assert_eq!(row.chosen().as_ref(), Some(&choices[2]));
    assert_eq!(
        row.subtitle().as_deref(),
        Some(
            "The finest detail; the largest files.\nAbout 110 MB a minute · The graphics card does the work"
        )
    );
    // A person's choice: the subtitle follows, and a choice without facts
    // shows its sentence alone.
    row.set_selected(0);
    assert_eq!(
        row.subtitle().as_deref(),
        Some("Good quality at a moderate size.")
    );
    // The row shows the label, in the model the combo row draws.
    let labels = row
        .model()
        .and_then(|model| model.downcast::<gtk::StringList>().ok())
        .map(|list| {
            (0..list.n_items())
                .filter_map(|place| list.string(place))
                .map(String::from)
                .collect::<Vec<_>>()
        });
    assert_eq!(
        labels,
        Some(vec![
            "Automatic (recommended)".to_owned(),
            "Smallest".to_owned(),
            "Best".to_owned()
        ])
    );
    // A place past the last chooses the first; choices handed anew
    // replace the old ones.
    row.set_choices(&choices[1..], 7);
    assert_eq!(row.chosen().as_ref(), Some(&choices[1]));
    assert_eq!(row.choices(), choices[1..].to_vec());
    unwarned();
}

fn list_shown() {
    let row = ChoiceRow::new("_Quality");
    let choices = qualities();
    row.set_choices(&choices, 1);
    // The list the row's popover shows, made by the row's own factory over
    // its own model.
    let list = gtk::ListView::new(Some(gtk::NoSelection::new(row.model())), row.list_factory());
    let window = in_window(&PROGRAM, &list, MINIMUM_SIZE.width, MINIMUM_SIZE.height);
    // The list makes its items as it is laid out.
    until_undrained("three items", || items(&list).len() == 3);
    let items = items(&list);
    assert_eq!(
        items.iter().map(texts).collect::<Vec<_>>(),
        vec![
            vec![
                "Automatic (recommended)".to_owned(),
                "Good quality at a moderate size.".to_owned()
            ],
            vec![
                "Smallest".to_owned(),
                "The smallest files; fine detail is lost.".to_owned(),
                "About 20 MB a minute".to_owned()
            ],
            vec![
                "Best".to_owned(),
                "The finest detail; the largest files.".to_owned(),
                "About 110 MB a minute · The graphics card does the work".to_owned()
            ],
        ]
    );
    assert_eq!(
        items.iter().map(marked).collect::<Vec<_>>(),
        vec![false, true, false]
    );
    // Another choice chosen, the mark follows it in the items shown.
    row.set_selected(2);
    drained();
    assert_eq!(
        items.iter().map(marked).collect::<Vec<_>>(),
        vec![false, false, true]
    );
    assert_eq!(accessibility::unnamed(&window), Vec::<String>::new());
    let tree = accessibility::tree(&window);
    for choice in &choices {
        assert!(tree.contains(&format!("\"{}\"", choice.label)), "{tree}");
    }
    window.destroy();
    unwarned();
}

fn row_built() {
    ChoiceRow::ensure_type();
    let builder = gtk::Builder::from_string(
        r#"<interface>
             <object class="AtomosKitChoiceRow" id="row">
               <property name="title" translatable="yes">Picture _Format</property>
               <property name="use-underline">True</property>
             </object>
           </interface>"#,
    );
    let row = builder
        .object::<ChoiceRow>("row")
        .unwrap_or_else(|| panic!("the interface makes the row"));
    assert_eq!(row.title(), "Picture _Format");
    // Its own model and factory, set when it is made, whoever makes it.
    assert!(
        row.model()
            .is_some_and(|model| model.is::<gtk::StringList>())
    );
    assert!(row.list_factory().is_some());
    assert!(!row.uses_markup());
    row.set_choices(&qualities(), 1);
    assert_eq!(
        row.chosen().map(|choice| choice.label),
        Some("Smallest".to_owned())
    );
    unwarned();
}

fn row_drawn() {
    let row = ChoiceRow::new("_Quality");
    row.set_choices(&qualities(), 2);
    let group = adw::PreferencesGroup::new();
    group.add(&row);
    let page = adw::PreferencesPage::new();
    page.add(&group);
    let window = in_window(&PROGRAM, &page, MINIMUM_SIZE.width, MINIMUM_SIZE.height);
    drained();
    assert_eq!(
        layout::fits(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height),
        Vec::<String>::new()
    );
    let tree = accessibility::tree(&window);
    accessibility::compare(&tree, &golden("choice-row", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(accessibility::unnamed(&window), Vec::<String>::new());
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("choice-row", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    unwarned();
}

/// The children `widget` holds, in order.
fn children(widget: &gtk::Widget) -> Vec<gtk::Widget> {
    std::iter::successors(widget.first_child(), gtk::Widget::next_sibling).collect()
}

/// The list's items, each the child the factory made, in order.
fn items(list: &gtk::ListView) -> Vec<gtk::Widget> {
    children(list.upcast_ref())
        .iter()
        .filter_map(gtk::Widget::first_child)
        .collect()
}

/// The texts of the visible labels under `widget`, in order.
fn texts(widget: &gtk::Widget) -> Vec<String> {
    let mut found = Vec::new();
    if let Some(label) = widget.downcast_ref::<gtk::Label>()
        && label.is_visible()
    {
        found.push(label.label().to_string());
    }
    for child in children(widget) {
        found.extend(texts(&child));
    }
    found
}

/// Whether the item `widget` shows the mark of the chosen one.
fn marked(widget: &gtk::Widget) -> bool {
    children(widget).iter().any(|child| {
        child.downcast_ref::<gtk::Image>().is_some_and(|image| {
            image.icon_name().as_deref() == Some(MARK) && image.opacity() > 0.5
        })
    })
}
