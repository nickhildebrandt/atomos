// SPDX-License-Identifier: GPL-3.0-or-later

//! The window as it is drawn and read: a folder in the grid and in the
//! list, an empty folder, its dark, high-contrast and German pictures, its
//! narrowest and widest sizes, the accessibility trees, the keyboard's walk
//! through it, the shortcuts and about dialogs, a folder of pictures drawn
//! as their thumbnails, the desktop's interaction
//! patterns, the schema's enumerations, the templates' and documentation's
//! form, and the command line.

use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, conformance, layout, picture, translations};
use atomos_files::application::{self, PROGRAM};
use atomos_files::keys;
use atomos_files::settings::{self, SortColumn, View, keys as setting};
use atomos_files::window::Window;
use atomos_files_model::location::Location;
use glib::translate::IntoGlib;

use super::{
    AtHome, compared, dialog, dismissed, fixture, golden, image, launched, names, registered, said,
    scratch, settled, unoccupied, until, window_at,
};

/// The tests of this module.
pub(crate) fn drawn_tests() -> Vec<Test> {
    vec![
        Test::new("a_folder_is_drawn_and_named_in_the_grid", grid),
        Test::new("a_folder_is_drawn_and_named_in_the_list", list),
        Test::new("an_empty_folder_says_so", empty),
        Test::new(
            "the_keyboard_reaches_every_control_of_the_window",
            keyboard_walk,
        ),
        Test::new("the_shortcuts_dialog_lists_every_key_set", shortcuts),
        Test::new(
            "the_shortcuts_dialog_is_drawn_over_the_window",
            shortcuts_drawn,
        ),
        Test::new("pictures_are_drawn_as_their_thumbnails", thumbnails_drawn),
        Test::new("the_window_speaks_german", german),
        Test::new("the_dark_style_is_drawn", dark),
        Test::new("the_high_contrast_style_is_drawn", high_contrast),
        Test::new("the_window_keeps_every_pattern_of_the_desktop", conforms),
        Test::new(
            "the_window_at_its_narrowest_fits_in_every_shipped_language",
            every_language,
        ),
        Test::new(
            "the_window_at_its_narrowest_and_widest_fits_and_is_drawn",
            narrowest,
        ),
        Test::new(
            "the_primary_menu_is_the_template_s_groups_then_the_kit_s",
            primary_menu,
        ),
        Test::new("the_about_dialog_names_files", about),
        Test::new("the_mirrored_enumerations_are_the_schema_s", enumerations),
        Test::new("every_template_is_indented_by_its_depth", indented),
        Test::new(
            "the_documentation_is_wrapped_at_80_columns",
            documentation_wrapped,
        ),
        Test::new("the_command_line_answers_alone", command_line),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
    ]
}

/// A window over the project at home, laid out for its pictures: the
/// sidebar shown, and `view`; the project holds a picture, whose
/// thumbnail is drawn; no earlier test's operation is in it.
fn pictured(view: View) -> (AtHome, Window) {
    unoccupied();
    let project = AtHome::project();
    image(&project.path().join("diagonal.png"), 64, 48);
    let window = window_at(Location::Folder(project.path().to_path_buf()), |settings| {
        let _ = settings.set_boolean(setting::SIDEBAR, true);
        let _ = settings.set_enum(setting::VIEW, view.into_glib());
    });
    thumbnailed(&window);
    (project, window)
}

/// Runs the main context until every picture the window shows has its
/// thumbnail.
#[track_caller]
fn thumbnailed(window: &Window) {
    let items = window.browser().items();
    until("the thumbnails are made", || {
        (0..items.n_items())
            .filter_map(|position| {
                items
                    .item(position)
                    .and_downcast::<atomos_files::item::Item>()
            })
            .filter(|item| item.content_type() == "image/png")
            .all(|item| item.thumbnail().is_some())
    });
}

/// A folder in the grid: folders first, then the files by name, the
/// picture as its thumbnail.
fn grid() {
    let (project, window) = pictured(View::Grid);
    assert_eq!(window.title().as_deref(), Some("project"));
    assert_eq!(
        names(&window),
        [
            "docs",
            "src",
            "data.bin",
            "diagonal.png",
            "notes.txt",
            "Zebra.txt"
        ]
        .map(String::from)
    );
    compared(&window, "grid", project.path());
    window.destroy();
}

/// A folder in the list, its columns shown.
fn list() {
    let (project, window) = pictured(View::List);
    compared(&window, "list", project.path());
    window.destroy();
}

/// An empty folder shows the page that says so.
fn empty() {
    let home = glib::home_dir();
    let folder = home.join("Empty");
    std::fs::create_dir_all(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window_at(Location::Folder(folder.clone()), |settings| {
        let _ = settings.set_boolean(setting::SIDEBAR, true);
    });
    let page: adw::StatusPage = super::part(&window, "empty_page");
    assert_eq!(page.title(), "Folder is Empty");
    compared(&window, "empty", &folder);
    window.destroy();
    let _ = std::fs::remove_dir(&folder);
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

/// The widgets directly under `parent`.
fn children(parent: &gtk::Widget) -> Vec<gtk::Widget> {
    std::iter::successors(parent.first_child(), gtk::Widget::next_sibling).collect()
}

/// Tabs around `window` once: every control is reached.
fn walked(window: &Window, what: &str) {
    let mut wanted = Vec::new();
    controls(window.upcast_ref(), &mut wanted);
    let mut reached: Vec<gtk::Widget> = Vec::new();
    // A list box's row Tab leaves in an active window, but a test's window
    // has no seat's focus, and GTK's row, asking whether it has the focus,
    // takes it again: once Tab stays on a row, its list's rows are left out
    // of the walk, as Tab leaves them, until the walk ends.
    let mut passed: Vec<gtk::Widget> = Vec::new();
    let mut before: Option<gtk::Widget> = None;
    for _ in 0..2000 {
        if !window.child_focus(gtk::DirectionType::TabForward) {
            GtkWindowExt::set_focus(window, None::<&gtk::Widget>);
            continue;
        }
        settled();
        let Some(focused) = GtkWindowExt::focus(window) else {
            continue;
        };
        if before.as_ref() == Some(&focused) && focused.is::<gtk::ListBoxRow>() {
            let rows = focused
                .parent()
                .map_or_else(Vec::new, |list| children(&list));
            for row in &rows {
                row.set_focusable(false);
            }
            passed.extend(rows);
        }
        before = Some(focused.clone());
        let control = std::iter::successors(Some(focused), gtk::Widget::parent)
            .find(|widget| wanted.contains(widget));
        if let Some(control) = control.filter(|control| !reached.contains(control)) {
            reached.push(control);
        }
        if reached.len() == wanted.len() {
            break;
        }
    }
    for row in &passed {
        row.set_focusable(true);
    }
    let missed: Vec<String> = wanted
        .iter()
        .filter(|widget| !reached.contains(widget))
        .map(|widget| format!("{} {:?}", widget.type_().name(), widget.buildable_id()))
        .collect();
    assert!(missed.is_empty(), "{what}: not reached by Tab: {missed:?}");
}

/// Tab reaches every control, in the grid and in the list.
fn keyboard_walk() {
    let (_project, window) = pictured(View::Grid);
    walked(&window, "grid");
    window.destroy();
    let (_project, window) = pictured(View::List);
    walked(&window, "list");
    window.destroy();
}

/// The shortcuts dialog drawn over the window: the keys a person reads.
fn shortcuts_drawn() {
    let application = registered();
    let (_project, window) = pictured(View::Grid);
    application.activate_action("shortcuts", None);
    let _shown: adw::Dialog = dialog(&window);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("shortcuts", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    dismissed(&window);
    window.destroy();
}

/// A folder of pictures in the grid: each picture drawn as its thumbnail,
/// in its own proportions, a text file beside them as its type's icon.
fn thumbnails_drawn() {
    let folder = glib::home_dir().join("Pictures");
    std::fs::create_dir_all(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    for (name, width, height) in [
        ("beach.png", 256, 192),
        ("portrait.png", 192, 256),
        ("square.png", 200, 200),
    ] {
        image(&folder.join(name), width, height);
    }
    let notes = folder.join("captions.txt");
    std::fs::write(&notes, "The beach, a portrait, a square.\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    super::aged(&notes);
    unoccupied();
    let window = window_at(Location::Folder(folder.clone()), |settings| {
        let _ = settings.set_boolean(setting::SIDEBAR, true);
        let _ = settings.set_enum(setting::VIEW, View::Grid.into_glib());
    });
    thumbnailed(&window);
    compared(&window, "thumbnails", &folder);
    window.destroy();
    std::fs::remove_dir_all(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Every accelerator the table sets is in the shortcuts dialog, and every
/// key it writes out.
fn shortcuts() {
    let application = registered();
    let (_project, window) = pictured(View::Grid);
    application.activate_action("shortcuts", None);
    let shown: adw::Dialog = dialog(&window);
    let tree = accessibility::tree(&shown);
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
        let first = row
            .keys
            .first()
            .unwrap_or_else(|| panic!("a row without keys"));
        let (key, modifiers) =
            gtk::accelerator_parse(*first).unwrap_or_else(|| panic!("{first} is no accelerator"));
        let label = gtk::accelerator_get_label(key, modifiers);
        assert!(
            tree.contains(&label.escape_default().to_string()),
            "{first} ({label}) is not in the dialog"
        );
    }
    // Every key the views take is in the table, under the action it runs.
    for (key, action) in keys::VIEW_KEYS {
        assert!(
            keys::TABLE.iter().any(|row| row.keys.contains(&key)),
            "{key} ({action}) is not in the table"
        );
    }
    dismissed(&window);
    window.destroy();
}

/// The window over the project, in German: its picture and its tree.
fn german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_files::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::translate_from(compiled.path());
    let (project, window) = pictured(View::List);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window);
    let tree =
        accessibility::tree(&window).replace(&*project.path().to_string_lossy(), "<scratch>");
    window.destroy();
    application::translate_from(Path::new(program::LOCALE_DIRECTORY));
    let drawn = drawn.unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("german", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    accessibility::compare(&tree, &golden("german", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The window over the project, drawn in a style, compared with its
/// golden.
fn drawn_in(topic: &str) {
    let (_project, window) = pictured(View::Grid);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The dark style.
fn dark() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    settled();
    assert!(styles.is_dark());
    drawn_in("dark");
    styles.set_color_scheme(adw::ColorScheme::Default);
    settled();
}

/// The high contrast style, which libadwaita reads from the desktop's own
/// setting without a portal.
fn high_contrast() {
    let settings = gio::Settings::new("org.gnome.desktop.a11y.interface");
    settings
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    assert!(adw::StyleManager::default().is_high_contrast());
    drawn_in("high-contrast");
    settings.reset("high-contrast");
    settled();
}

/// The window keeps every rule the test kit checks, in the grid and in
/// the list: the kit's checks resize it to its narrowest, where the
/// sidebar collapses, and back. Asked `Activate` over the bus, Files
/// opens a window at home, as its run does: its command line read first.
fn conforms() {
    let application = launched();
    for view in [View::Grid, View::List] {
        let (_project, window) = pictured(view);
        assert_eq!(
            conformance::violations(
                &PROGRAM,
                &application,
                &window,
                Path::new(env!("CARGO_MANIFEST_DIR")),
            ),
            Vec::<String>::new(),
            "{view:?}"
        );
        window.destroy();
    }
}

/// Verifies: R23.7. Technique: partition. Oracle: specification.
/// The window at 360 by 294 in every language Files ships -- a folder in
/// the grid and in the list, and an empty folder -- fits and draws nothing
/// GTK or libadwaita warns of (the test kit's
/// `conformance::every_language`). Each folder is kept until the test
/// ends.
fn every_language() {
    let projects = std::cell::RefCell::new(Vec::new());
    let shown = |view: View| {
        let (project, window) = pictured(view);
        projects.borrow_mut().push(project);
        window
    };
    let (grid, list) = (|| shown(View::Grid), || shown(View::List));
    let empty = scratch("languages-");
    let nothing = || {
        unoccupied();
        let window = window_at(Location::Folder(empty.path().to_path_buf()), |_| ());
        settled();
        window
    };
    let views: [conformance::View<'_, Window>; 3] = [
        ("the grid", &grid),
        ("the list", &list),
        ("an empty folder", &nothing),
    ];
    let found = conformance::every_language(
        &PROGRAM,
        Path::new(env!("CARGO_MANIFEST_DIR")),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &views,
    );
    assert_eq!(found, Vec::<String>::new());
}

/// The window given the rulebook's smallest size and a wide screen's, in
/// the list, fitting both and drawn.
fn narrowest() {
    let (_project, window) = pictured(View::List);
    assert_eq!(
        (window.width_request(), window.height_request()),
        (
            atomos_desktop_kit::layout::MINIMUM_WIDTH,
            atomos_desktop_kit::layout::MINIMUM_HEIGHT
        )
    );
    assert_eq!(layout::fits(&window, 360, 294), Vec::<String>::new());
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(window.narrow());
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("list", "narrowest.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(layout::fits(&window, 1280, 720), Vec::<String>::new());
    assert!(!window.narrow());
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("list", "wide.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
}

/// The groups of a menu, each the actions of its items.
fn groups(model: &gio::MenuModel) -> Vec<Vec<String>> {
    (0..model.n_items())
        .filter_map(|index| model.item_link(index, gio::MENU_LINK_SECTION))
        .map(|group| {
            (0..group.n_items())
                .map(|index| {
                    group
                        .item_attribute_value(index, gio::MENU_ATTRIBUTE_ACTION, None)
                        .and_then(|action| action.get::<String>())
                        .unwrap_or_default()
                })
                .collect()
        })
        .collect()
}

/// The primary menu: the template's groups, then the kit's standard one.
fn primary_menu() {
    let (_project, window) = pictured(View::Grid);
    let model = atomos_desktop_kit::menu::primary(&window)
        .and_then(|button| button.menu_model())
        .unwrap_or_else(|| panic!("no primary menu"));
    assert_eq!(
        groups(&model),
        [
            vec!["app.new-window"],
            vec!["win.undo", "win.redo"],
            vec!["app.shortcuts", "app.help", "app.about"],
        ]
    );
    window.destroy();
}

/// The about dialog, the kit's, names Files with its icon and the atomos
/// Desktop's copyright.
fn about() {
    let application = registered();
    let (_project, window) = pictured(View::Grid);
    application.activate_action("about", None);
    let shown: adw::AboutDialog = dialog(&window);
    assert_eq!(shown.application_name(), "Files");
    assert_eq!(shown.application_icon(), "de.ts13.atomos.Files");
    assert_eq!(shown.copyright(), atomos_desktop_kit::about::COPYRIGHT);
    dismissed(&window);
    window.destroy();
}

/// The nicks and values of an enumeration of the schema.
fn schema_enumeration(schema: &str, identifier: &str) -> Vec<(String, i32)> {
    let start = schema
        .find(&format!("<enum id=\"{identifier}\">"))
        .unwrap_or_else(|| panic!("no enum {identifier}"));
    let body = &schema[start
        ..schema[start..]
            .find("</enum>")
            .map_or(schema.len(), |end| start + end)];
    body.split("<value ")
        .skip(1)
        .map(|value| {
            let attribute = |name: &str| {
                let from = value
                    .find(&format!("{name}=\""))
                    .unwrap_or_else(|| panic!("no {name}"))
                    + name.len()
                    + 2;
                value[from..value[from..]
                    .find('"')
                    .map_or(value.len(), |end| from + end)]
                    .to_owned()
            };
            (
                attribute("nick"),
                attribute("value")
                    .parse()
                    .unwrap_or_else(|_| panic!("a value that is no number")),
            )
        })
        .collect()
}

/// Each enumeration the program mirrors has the schema's nicks and values
/// (the rulebook, R8.1).
fn enumerations() {
    let schema = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("data/de.ts13.atomos.Files.gschema.xml"),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let views: Vec<(String, i32)> = [View::List, View::Grid]
        .into_iter()
        .map(|view| (view.nick().to_owned(), view.into_glib()))
        .collect();
    assert_eq!(
        views,
        schema_enumeration(&schema, "de.ts13.atomos.Files.View")
    );
    let columns: Vec<(String, i32)> = [
        SortColumn::Name,
        SortColumn::Size,
        SortColumn::Type,
        SortColumn::Modified,
    ]
    .into_iter()
    .map(|column| (column.nick().to_owned(), column.into_glib()))
    .collect();
    assert_eq!(
        columns,
        schema_enumeration(&schema, "de.ts13.atomos.Files.SortColumn")
    );
    for (nick, _) in &columns {
        assert_eq!(
            SortColumn::by_nick(nick).map(SortColumn::nick),
            Some(nick.as_str())
        );
    }
    assert_eq!(SortColumn::by_nick("nonsense"), None);
    let settings = super::fresh_settings();
    assert_eq!(View::of(&settings), View::Grid);
    assert_eq!(SortColumn::of(&settings), SortColumn::Name);
    let _ = settings::SCHEMA;
}

/// The lines of the template `text` whose tag is not indented two spaces
/// for each element it is in, by number; a `CDATA` section's lines, which
/// are another document's, are left as they are.
fn misindented(text: &str) -> Vec<usize> {
    let mut depth = 0_usize;
    let mut quoted = false;
    let mut found = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let tag = line.trim_start();
        if quoted {
            if let Some((_, after)) = line.split_once("]]>") {
                quoted = false;
                if after.trim_start().starts_with("</") {
                    depth = depth.saturating_sub(1);
                }
            }
            continue;
        }
        if !tag.starts_with('<') || tag.starts_with("<?") {
            continue;
        }
        let closing = tag.starts_with("</");
        if closing {
            depth = depth.saturating_sub(1);
        }
        if line.len() - tag.len() != 2 * depth {
            found.push(number + 1);
        }
        if closing || tag.starts_with("<!--") {
            continue;
        }
        quoted = tag.contains("<![CDATA[") && !tag.contains("]]>");
        let name: String = tag[1..]
            .chars()
            .take_while(|character| character.is_alphanumeric() || *character == '-')
            .collect();
        if !tag.ends_with("/>") && !tag.contains(&format!("</{name}>")) {
            depth += 1;
        }
    }
    found
}

/// Every template of the app is indented two spaces for each element a tag
/// is in, so that its nesting reads as it is.
fn indented() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/ui");
    let mut templates: Vec<PathBuf> = std::fs::read_dir(&folder)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "ui"))
        .collect();
    templates.sort();
    assert!(templates.len() >= 2, "{templates:?}");
    for template in &templates {
        let text =
            std::fs::read_to_string(template).unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(
            misindented(&text),
            Vec::<usize>::new(),
            "{}",
            template.display()
        );
    }
    // A tag out of its place is found, a quoted document's lines are not.
    assert_eq!(
        misindented("<a>\n<b/>\n  <c><![CDATA[\n<x>\n]]></c>\n    <d/>\n</a>\n"),
        [2, 6]
    );
}

/// The documentation lines of the crate's sources wider than 80 columns,
/// each as `file:line`, for `rustfmt` wraps code and not prose.
fn wide_documentation(folder: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut folders = vec![folder.to_owned()];
    while let Some(folder) = folders.pop() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&folder)
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .flatten()
            .map(|entry| entry.path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let text = std::fs::read_to_string(&path)
                    .unwrap_or_else(|error| panic!("{}", said(&error)));
                found.extend(
                    text.lines()
                        .enumerate()
                        .filter(|(_, line)| {
                            let prose = line.trim_start();
                            (prose.starts_with("///") || prose.starts_with("//!"))
                                && line.chars().count() > 80
                        })
                        .map(|(number, _)| format!("{}:{}", path.display(), number + 1)),
                );
            }
        }
    }
    found
}

/// The crate's documentation is wrapped at 80 columns, as `rustfmt` leaves
/// it to the writer.
fn documentation_wrapped() {
    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for folder in ["src", "tests"] {
        assert_eq!(
            wide_documentation(&crate_root.join(folder)),
            Vec::<String>::new()
        );
    }
    let scratch = scratch("wide-");
    std::fs::write(
        scratch.path().join("wide.rs"),
        format!("/// {}\n// {}\n", "x".repeat(80), "y".repeat(90)),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        wide_documentation(scratch.path()),
        [format!("{}:1", scratch.path().join("wide.rs").display())]
    );
}

/// The program, as a person starts it: `--version` and `--help` answer
/// without a display; without its schema it says so and fails.
fn command_line() {
    let program = env!("CARGO_BIN_EXE_atomos-files");
    let run = |arguments: &[&str], schemas: Option<&Path>| {
        let run = atomos_testkit::run::Run::new(program)
            .args(arguments)
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY");
        match schemas {
            Some(schemas) => run.env("GSETTINGS_SCHEMA_DIR", schemas),
            None => run,
        }
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    let version = run(&["--version"], None);
    assert_eq!(version.status.code(), Some(0), "{version:?}");
    assert!(String::from_utf8_lossy(&version.stdout).starts_with("atomos-files "));
    let help = run(&["--help"], None);
    assert_eq!(help.status.code(), Some(0), "{help:?}");
    let help = String::from_utf8_lossy(&help.stdout);
    for option in ["--version", "[URI…]"] {
        assert!(help.contains(option), "{option} in {help}");
    }
    let empty = scratch("schemas-");
    let unset = run(&[], Some(empty.path()));
    assert_eq!(unset.status.code(), Some(1), "{unset:?}");
    assert!(
        String::from_utf8_lossy(&unset.stderr).contains(settings::SCHEMA),
        "{}",
        String::from_utf8_lossy(&unset.stderr)
    );
}

/// The committed compiled schema is what `glib-compile-schemas` makes of
/// the schema.
fn compiled_schema() {
    let directory = scratch("schemas-");
    let status = atomos_testkit::run::command("/usr/bin/glib-compile-schemas")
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
            == compiled(&fixture("settings").join("gschemas.compiled")),
        "the committed gschemas.compiled is not the schema's: run tests/fixtures/settings/make-fixtures.sh"
    );
}
