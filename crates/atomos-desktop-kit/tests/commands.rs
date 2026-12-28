// SPDX-License-Identifier: Apache-2.0

//! The command search on a headless display (the desktop's rulebook,
//! R7.5): a window's commands read from its header bars' menus and buttons
//! and its key table, each once and by the menu's words; the search opened
//! on the widget with the focus, and closed by its key again, its rows
//! drawn as their actions are found from there; what typing finds and how
//! it is ranked; a command run from where its key would run, the popover
//! gone and let go and the focus back; a command that cannot run shown --
//! or hidden, where its menu hides it -- and never run; and nothing found
//! said.
//!
//! Each test names the requirement it holds (R7.5's sentences) and its
//! oracle: the window the test builds, whose menus, table and actions say
//! what the search must find and run.

#[path = "common/app.rs"]
mod app;
#[path = "common/line.rs"]
mod line;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::process::ExitCode;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::commands::{self, search};
use atomos_desktop_kit::label::{self, Label};
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program, WindowState};
use atomos_desktop_kit::shortcuts::{self, Shortcut};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::wait::{LIVENESS, drained, waited};
use atomos_desktop_testkit::{accessibility, keys};
use atomos_desktop_vocabulary::key::Key;
use atomos_error::said;
use atomos_gettext::Message;

use app::{in_window, started, unwarned};

const EDITING: Message = Message::new("Editing");
const DOCUMENT: Message = Message::new("Document");
const VIEWS: Message = Message::new("Views");

/// The test app's own keys, after the kit's common rows: an action of the
/// document's own group, on a key no act of the vocabulary holds, so that
/// its title is the app's own; and a key a widget handles, `Escape`, named
/// as the vocabulary names a row of it (R23.9).
static KEYS: [Shortcut; 2] = [
    Shortcut::action(
        DOCUMENT,
        Label::new("Save the Document"),
        "doc.save",
        &[Key::named("d").control()],
    ),
    Shortcut::focused(EDITING, Label::new("Cancel"), &[Key::named("Escape")]),
];

/// The keys of the test app beyond the common ones: undo, and the basic
/// view, which the menus name.
const MENU_KEYS: [(&str, &str); 2] = [
    ("win.undo", "<Control>z"),
    ("win.view::basic", "<Control>b"),
];

/// The test window's entry that its menu hides while its action is
/// disabled, as an app's template writes it.
const HIDDEN_WHEN_DISABLED: &str = r#"<interface>
  <menu id="discard">
    <item>
      <attribute name="label">_Discard</attribute>
      <attribute name="action">win.discard</attribute>
      <attribute name="hidden-when">action-disabled</attribute>
    </item>
  </menu>
</interface>"#;

/// The content of the test window's button named by its content's label,
/// as an app's template writes it.
const SCAN_CONTENT: &str = r#"<interface>
  <object class="AdwButtonContent" id="scan">
    <property name="icon-name">scanner-symbolic</property>
    <property name="label">_Scan</property>
    <property name="use-underline">True</property>
  </object>
</interface>"#;

/// A label of the test window's own, as written: no catalogue translates
/// it.
fn written(message: Message) -> String {
    message.identifier.to_owned()
}

/// The program the tests make an app of.
static PROGRAM: Program = Program {
    identifier: atomos_namespace::name!("CommandsTest"),
    name: "Commands Test",
    summary: "Tests the command search",
    about: Label::new("_About Commands Test"),
    domain: "atomos-commands-test",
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
    manual: "desktop/commands-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &KEYS,
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
    command_line: &line::LINE,
};

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "a_window_s_commands_are_its_header_menus_and_its_table_s_actions_each_once",
            commands_read,
        ),
        Test::new(
            "the_command_search_is_a_common_key_every_table_lists",
            common_key,
        ),
        Test::new(
            "the_search_opens_on_the_focus_at_the_top_of_the_window",
            opened_on_the_focus,
        ),
        Test::new(
            "typing_finds_the_commands_whose_names_match_the_best_first",
            typed,
        ),
        Test::new(
            "a_command_runs_from_where_its_key_would_after_the_search_closes",
            run_from_focus,
        ),
        Test::new(
            "a_command_of_another_part_of_the_window_cannot_run_from_here",
            other_scope,
        ),
        Test::new(
            "a_disabled_command_is_shown_and_never_chosen_until_it_is_enabled",
            disabled,
        ),
        Test::new("a_click_runs_the_command_clicked", clicked),
        Test::new(
            "nothing_found_is_shown_and_escape_closes_the_search",
            nothing_found,
        ),
        Test::new(
            "the_chosen_command_is_scrolled_into_the_list_s_view",
            scrolled,
        ),
        Test::new(
            "a_window_of_any_kind_opens_the_search_on_its_content_and_one_without_none",
            windows,
        ),
        Test::new(
            "a_table_s_row_whose_action_is_no_detailed_name_is_no_command",
            malformed,
        ),
        Test::new(
            "the_search_s_key_closes_it_and_a_closed_search_is_let_go",
            toggled,
        ),
        Test::new(
            "a_command_its_menu_hides_while_disabled_is_hidden_in_the_search_too",
            hidden,
        ),
        Test::new("every_part_of_the_search_is_named", named),
        Test::new(
            "a_command_whose_action_has_a_state_shows_it_as_its_menu_does",
            stated,
        ),
        Test::new("the_search_follows_the_window_as_it_is_resized", resized),
    ];
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// What the test window's actions were asked to do, in order.
type Ran = Rc<RefCell<Vec<String>>>;

/// The test window: a header bar with the view options, a button named by
/// its tooltip, one by its content's label, one by its tooltip whose action
/// the table names, one by its label, one without words and a menu button
/// not shown at its start and the primary menu at its end, a menu button of a
/// row in the content, and two entries -- the first inside a part with an
/// action group of its own, `doc`, the second outside it -- each action
/// noting its runs in the returned list.
struct CommandsShown {
    window: adw::ApplicationWindow,
    inside: gtk::Entry,
    outside: gtk::Entry,
    ran: Ran,
}

fn commands_window() -> CommandsShown {
    let application = started(&PROGRAM);
    for (action, key) in MENU_KEYS {
        application.set_accels_for_action(action, &[key]);
    }
    let ran: Ran = Rc::default();
    let primary = gio::Menu::new();
    let editing = gio::Menu::new();
    label::append_entry(&editing, Label::new("_Undo"), "win.undo", written);
    primary.append_section(None, &editing);
    let workflow = gio::Menu::new();
    label::append_entry(&workflow, Label::new("_Export"), "win.export", written);
    // An entry its menu hides while it cannot run, as a template writes it.
    let discard: gio::Menu = gtk::Builder::from_string(HIDDEN_WHEN_DISABLED)
        .object("discard")
        .unwrap_or_else(|| panic!("no hidden entry"));
    workflow.append_item(&gio::MenuItem::from_model(&discard, 0));
    let more = gio::Menu::new();
    label::append_entry(
        &more,
        Label::new("Open in Viewer"),
        "win.file-action::de.ts13.atomos.Viewer",
        written,
    );
    label::append_submenu(&workflow, Label::new("_More Actions"), &more, written);
    primary.append_section(None, &workflow);
    let views = gio::Menu::new();
    label::append_entry(&views, Label::new("_Basic"), "win.view::basic", written);
    label::append_entry(
        &views,
        Label::new("_Scientific"),
        "win.view::scientific",
        written,
    );
    let header = adw::HeaderBar::new();
    header.pack_start(
        &gtk::MenuButton::builder()
            .menu_model(&views)
            .tooltip_text("View Options")
            .build(),
    );
    buttons(&header);
    let never = gio::Menu::new();
    label::append_entry(&never, Label::new("Never Shown"), "win.undo", written);
    header.pack_start(
        &gtk::MenuButton::builder()
            .menu_model(&never)
            .tooltip_text("Hidden Menu")
            .visible(false)
            .build(),
    );
    header.pack_end(
        &gtk::MenuButton::builder()
            .menu_model(&primary)
            .primary(true)
            .icon_name("open-menu-symbolic")
            .tooltip_text("Main Menu")
            .build(),
    );
    let row_menu = gio::Menu::new();
    label::append_entry(&row_menu, Label::new("Row Thing"), "win.row-thing", written);
    let inside = gtk::Entry::new();
    let document = gtk::Box::new(gtk::Orientation::Vertical, 6);
    document.append(&inside);
    let save = gio::ActionEntry::builder("save")
        .activate({
            let ran = ran.clone();
            move |_: &gio::SimpleActionGroup, _, _| ran.borrow_mut().push("doc.save".into())
        })
        .build();
    let group = gio::SimpleActionGroup::new();
    group.add_action_entries([save]);
    document.insert_action_group("doc", Some(&group));
    let outside = gtk::Entry::new();
    let content = gtk::Box::new(gtk::Orientation::Vertical, 6);
    content.append(&document);
    content.append(&outside);
    content.append(&gtk::MenuButton::builder().menu_model(&row_menu).build());
    let view = adw::ToolbarView::builder().content(&content).build();
    view.add_top_bar(&header);
    let window = in_window(&PROGRAM, &view, 800, 600);
    actions(&window, &ran);
    drained();
    CommandsShown {
        window,
        inside,
        outside,
        ran,
    }
}

/// The test window's header buttons that run an action: named by a tooltip
/// written with an underscore, by its content's label, by a tooltip whose
/// action the table names, by its label with an access key and by one
/// without, and one without words; and a menu button of its own popover.
fn buttons(header: &adw::HeaderBar) {
    header.pack_start(
        &gtk::Button::builder()
            .icon_name("list-add-symbolic")
            .tooltip_text("Add to my_list")
            .action_name("win.new-item")
            .build(),
    );
    // A button's content labelled as a template labels one.
    let scan: adw::ButtonContent = gtk::Builder::from_string(SCAN_CONTENT)
        .object("scan")
        .unwrap_or_else(|| panic!("no button content"));
    header.pack_start(
        &gtk::Button::builder()
            .child(&scan)
            .tooltip_text("No Scanner Found")
            .action_name("win.scan")
            .build(),
    );
    header.pack_start(
        &gtk::Button::builder()
            .icon_name("document-save-symbolic")
            .tooltip_text("Nothing to Save")
            .action_name("doc.save")
            .build(),
    );
    let open = gtk::Button::builder()
        .use_underline(true)
        .action_name("win.open")
        .build();
    label::set_button(&open, Label::new("_Open"), written);
    header.pack_start(&open);
    let print = gtk::Button::builder().action_name("win.print").build();
    label::set_button(&print, Label::new("Print"), written);
    header.pack_start(&print);
    header.pack_start(
        &gtk::Button::builder()
            .icon_name("edit-undo-symbolic")
            .action_name("win.wordless")
            .build(),
    );
    // A menu button of a popover of its own, which holds no menu.
    header.pack_start(
        &gtk::MenuButton::builder()
            .popover(&gtk::Popover::new())
            .tooltip_text("Own Popover")
            .build(),
    );
}

/// The window's actions, each noting its runs in `ran`: undo, export,
/// discard, the header bar's buttons' and a row's, a view by its name, and
/// the actions on a file, which run nothing.
fn actions(window: &adw::ApplicationWindow, ran: &Ran) {
    let noted = |name: &'static str| {
        let ran = ran.clone();
        gio::ActionEntry::builder(name)
            .activate(move |_: &adw::ApplicationWindow, _, _| {
                ran.borrow_mut().push(format!("win.{name}"));
            })
            .build()
    };
    let view = gio::ActionEntry::builder("view")
        .parameter_type(Some(glib::VariantTy::STRING))
        .state("basic".to_variant())
        .activate({
            let ran = ran.clone();
            move |_: &adw::ApplicationWindow, action, target| {
                let target = target.and_then(glib::Variant::str).unwrap_or_default();
                ran.borrow_mut().push(format!("win.view::{target}"));
                action.set_state(&target.to_variant());
            }
        })
        .build();
    let file_action = gio::ActionEntry::builder("file-action")
        .parameter_type(Some(glib::VariantTy::STRING))
        .activate(|_: &adw::ApplicationWindow, _, _| {})
        .build();
    window.add_action_entries([
        noted("undo"),
        noted("export"),
        noted("discard"),
        noted("new-item"),
        noted("scan"),
        noted("open"),
        noted("print"),
        noted("wordless"),
        noted("row-thing"),
        view,
        file_action,
    ]);
}

/// Every widget under `root` that is a `T`, breadth first.
fn every<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> Vec<T> {
    let mut found = Vec::new();
    let mut queue = VecDeque::from([root.as_ref().clone()]);
    while let Some(widget) = queue.pop_front() {
        let mut child = widget.first_child();
        while let Some(current) = child {
            child = current.next_sibling();
            queue.push_back(current);
        }
        if let Ok(widget) = widget.downcast::<T>() {
            found.push(widget);
        }
    }
    found
}

/// The command search open over `window`, as `Shift+Ctrl+P` opens it.
fn searched(window: &adw::ApplicationWindow) -> gtk::Popover {
    let application = started(&PROGRAM);
    application.activate_action("commands", None);
    let popover = every::<gtk::Popover>(window)
        .into_iter()
        .find(|popover| popover.has_css_class(search::STYLE))
        .unwrap_or_else(|| panic!("app.commands opened no command search"));
    // The headless compositor grants no popup a grab: the popover is
    // shown, not mapped.
    assert!(popover.is_visible(), "the command search is not shown");
    popover
}

/// The search's entry.
fn entry_of(popover: &gtk::Popover) -> gtk::SearchEntry {
    every::<gtk::SearchEntry>(popover)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("the command search has no entry"))
}

/// The search's list.
fn command_list(popover: &gtk::Popover) -> gtk::ListBox {
    every::<gtk::ListBox>(popover)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("the command search has no list"))
}

/// Types `text` into the search's entry.
fn typed_in(popover: &gtk::Popover, text: &str) {
    entry_of(popover).set_text(text);
}

/// The rows of the list shown -- found, and not hidden -- in the list's
/// order.
fn shown_rows(popover: &gtk::Popover) -> Vec<adw::ActionRow> {
    let list = command_list(popover);
    (0..)
        .map_while(|index| list.row_at_index(index))
        .filter(|row| row.is_child_visible() && row.get_visible())
        .filter_map(|row| row.downcast::<adw::ActionRow>().ok())
        .collect()
}

/// The titles of the list's rows shown, in order, without their markup,
/// each with whether it can run.
fn rows(popover: &gtk::Popover) -> Vec<(String, bool)> {
    shown_rows(popover)
        .into_iter()
        .map(|row| {
            let title = gtk::pango::parse_markup(&row.title(), '\0').map_or_else(
                |error| panic!("{}: {}", row.title(), said(&error)),
                |(_, text, _)| text.to_string(),
            );
            (title, row.is_sensitive())
        })
        .collect()
}

/// The title of the row chosen, without its markup.
fn chosen(popover: &gtk::Popover) -> Option<String> {
    let row = command_list(popover).selected_row()?;
    let row = row.downcast::<adw::ActionRow>().ok()?;
    gtk::pango::parse_markup(&row.title(), '\0')
        .ok()
        .map(|(_, text, _)| text.to_string())
}

/// Presses `key` in the search's entry, as the search's key controller on
/// the popover hears it before the entry's text does; asserts that the
/// search took it for Up and Down only.
#[track_caller]
fn pressed(popover: &gtk::Popover, key: gtk::gdk::Key) {
    let controllers = popover.observe_controllers();
    let controller = (0..controllers.n_items())
        .filter_map(|index| controllers.item(index))
        .filter_map(|item| item.downcast::<gtk::EventControllerKey>().ok())
        .find(|controller| controller.propagation_phase() == gtk::PropagationPhase::Capture)
        .unwrap_or_else(|| panic!("the search hears no keys"));
    let taken: bool = controller.emit_by_name(
        "key-pressed",
        &[&key, &0_u32, &gtk::gdk::ModifierType::empty()],
    );
    let moves = matches!(
        key,
        gtk::gdk::Key::Up | gtk::gdk::Key::Down | gtk::gdk::Key::KP_Up | gtk::gdk::Key::KP_Down
    );
    assert_eq!(taken, moves, "{key:?}");
}

/// Waits until `popover` has closed and has been let go by the widget it
/// was opened on.
fn closed(popover: &gtk::Popover) {
    assert!(
        waited(LIVENESS, || !popover.is_visible()
            && popover.parent().is_none())
        .is_ok(),
        "the command search stayed: visible {}, on {:?}",
        popover.is_visible(),
        popover.parent().map(|parent| parent.type_().name())
    );
}

// R7.5: a window's commands are the items of its header bars' menus shown,
// by their words without access keys and at their menu's or submenu's
// name, then the rows of its table that name an action, under their
// sections, then its header bars' buttons that run an action, by the words
// they show (a label's or an `AdwButtonContent`'s, without the access key)
// or else their tooltip, as written; each action and target once, where it
// came first -- the table's title before a button's tooltip; never a row's
// own menu, a hidden menu's, a button without words, a key without an
// action, or the search itself. Oracle: the window's menus, buttons and
// the table, written above.
fn commands_read() {
    let shown = commands_window();
    let read: Vec<(String, String, String)> = commands::of(&shown.window, &PROGRAM)
        .into_iter()
        .map(|command| (command.detailed(), command.title, command.place))
        .collect();
    let expected: Vec<(String, String, String)> = [
        ("win.view::basic", "Basic", "View Options"),
        ("win.view::scientific", "Scientific", "View Options"),
        ("win.undo", "Undo", "Main Menu"),
        ("win.export", "Export", "Main Menu"),
        ("win.discard", "Discard", "Main Menu"),
        (
            "win.file-action::de.ts13.atomos.Viewer",
            "Open in Viewer",
            "More Actions",
        ),
        ("app.shortcuts", "Keyboard Shortcuts", "Main Menu"),
        ("app.help", "Help", "Main Menu"),
        ("app.about", "About Commands Test", "Main Menu"),
        ("window.close", "Close Window", "General"),
        ("app.quit", "Quit", "General"),
        ("doc.save", "Save the Document", "Document"),
        ("win.new-item", "Add to my_list", ""),
        ("win.scan", "Scan", ""),
        ("win.open", "Open", ""),
        ("win.print", "Print", ""),
    ]
    .into_iter()
    .map(|(action, title, place)| (action.to_owned(), title.to_owned(), place.to_owned()))
    .collect();
    assert_eq!(read, expected);
    shown.window.destroy();
}

// R7.5 and R7.3: `app.commands` has `Shift+Ctrl+P` in either keyboard, a
// row of the kit's common ones, which every app's whole table takes
// first; an application whose search lost its key is told so by the test
// kit's key check. Oracle: the rulebook's key.
fn common_key() {
    let application = started(&PROGRAM);
    assert!(application.has_action("commands"));
    assert_eq!(
        application.accels_for_action(commands::ACTION),
        ["<Shift><Control>p"]
    );
    for keyboard in [Keyboard::Application, Keyboard::Terminal] {
        let program = Program {
            keyboard,
            ..PROGRAM
        };
        assert!(
            shortcuts::common(&program).iter().any(|row| {
                row.accelerated() == Some(commands::ACTION) && row.keys == [commands::KEY]
            }),
            "{keyboard:?}"
        );
    }
    assert_eq!(
        keys::violations(&application, &PROGRAM),
        Vec::<String>::new()
    );
    // The breaker: the search's key taken away is told.
    application.set_accels_for_action(commands::ACTION, &[]);
    assert_eq!(
        keys::violations(&application, &PROGRAM),
        ["app.commands has the keys [], and the table says [\"<Shift><Control>p\"]"]
    );
    let key = commands::KEY.to_string();
    application.set_accels_for_action(commands::ACTION, &[key.as_str()]);
}

// R7.5: the search opens on the widget with the focus, hanging from the
// middle of the window's width at the bottom of its header bar, its entry
// taking the focus and every command listed in the window's order; a
// window without a focus opens it on its content. Oracle: the window's
// geometry and the commands read.
fn opened_on_the_focus() {
    let shown = commands_window();
    shown.outside.grab_focus();
    let focus = gtk::prelude::RootExt::focus(&shown.window)
        .unwrap_or_else(|| panic!("the entry took no focus"));
    let popover = searched(&shown.window);
    assert_eq!(popover.parent(), Some(focus.clone()));
    let entry = entry_of(&popover);
    assert_eq!(entry.placeholder_text().as_deref(), Some("Search Commands"));
    let (set, pointed) = popover.pointing_to();
    assert!(set, "the search points at nothing");
    let at = focus
        .compute_point(
            &shown.window,
            &gtk::graphene::Point::new(float(pointed.x()), float(pointed.y())),
        )
        .unwrap_or_else(|| panic!("the focus is not in the window"));
    let header = every::<adw::HeaderBar>(&shown.window)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no header bar"));
    assert!(
        (at.x() - float(shown.window.width()) / 2.0).abs() <= 1.0,
        "{at:?}"
    );
    assert!((at.y() - float(header.height())).abs() <= 1.0, "{at:?}");
    let listed: Vec<String> = rows(&popover).into_iter().map(|(title, _)| title).collect();
    let expected: Vec<String> = commands::of(&shown.window, &PROGRAM)
        .into_iter()
        .map(|command| command.title)
        .collect();
    assert_eq!(listed, expected);
    // Keys are shown with the commands that have them.
    let undo = every::<adw::ActionRow>(&command_list(&popover))
        .into_iter()
        .find(|row| row.title() == "Undo")
        .unwrap_or_else(|| panic!("no row of Undo"));
    let caps: Vec<String> = every::<gtk::Label>(&undo)
        .into_iter()
        .filter(|label| label.has_css_class("keycap"))
        .map(|label| label.label().to_string())
        .collect();
    assert_eq!(caps, ["Ctrl+Z"]);
    popover.popdown();
    closed(&popover);
    // Without a focus, on the content.
    gtk::prelude::RootExt::set_focus(&shown.window, None::<&gtk::Widget>);
    let popover = searched(&shown.window);
    assert_eq!(popover.parent(), shown.window.content());
    popover.popdown();
    closed(&popover);
    shown.window.destroy();
    unwarned();
}

// R7.5: typing finds the commands whose names hold every typed word's
// characters in order, the best ranked first and the matched parts in
// bold; the first that can run is chosen. Oracle: atomos-matching's
// ranking, which `commands::found` is tested against in the kit's unit
// tests, and the titles.
fn typed() {
    let shown = commands_window();
    shown.inside.grab_focus();
    let popover = searched(&shown.window);
    typed_in(&popover, "sav doc");
    assert!(
        waited(LIVENESS, || rows(&popover)
            == [("Save the Document".to_owned(), true)])
        .is_ok(),
        "{:?}",
        rows(&popover)
    );
    let row = shown_rows(&popover)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no row"));
    assert_eq!(row.title(), "<b>Sav</b>e the <b>Doc</b>ument");
    assert_eq!(chosen(&popover).as_deref(), Some("Save the Document"));
    typed_in(&popover, "e");
    let all = commands::of(&shown.window, &PROGRAM);
    let expected: Vec<String> = commands::found("e", &all)
        .into_iter()
        .map(|found| all[found.index].title.clone())
        .collect();
    let titles = || -> Vec<String> { rows(&popover).into_iter().map(|(title, _)| title).collect() };
    assert!(
        waited(LIVENESS, || titles() == expected).is_ok(),
        "{:?}",
        titles()
    );
    // Every title it finds holds the typed character, and those it leaves
    // do not.
    assert!(
        expected
            .iter()
            .all(|title| title.to_lowercase().contains('e'))
    );
    assert!(
        all.iter()
            .filter(|command| !expected.contains(&command.title))
            .all(|command| !command.title.to_lowercase().contains('e'))
    );
    // Down at once after typing, before the entry has said its change,
    // chooses among what is typed finds, never among what "e" found.
    typed_in(&popover, "scientific");
    pressed(&popover, gtk::gdk::Key::Down);
    assert_eq!(chosen(&popover).as_deref(), Some("Scientific"));
    assert_eq!(rows(&popover), [("Scientific".to_owned(), true)]);
    popover.popdown();
    closed(&popover);
    shown.window.destroy();
}

// R7.5: a command runs from the widget that had the focus, as its key
// would -- an action of the document's own group as well as the window's
// -- after the search has closed and the focus is back there; Enter runs
// the best of the text as typed, however soon it comes. Oracle: the
// actions' own record of their runs.
fn run_from_focus() {
    let shown = commands_window();
    shown.inside.grab_focus();
    let focus = gtk::prelude::RootExt::focus(&shown.window);
    let popover = searched(&shown.window);
    typed_in(&popover, "save");
    assert!(
        waited(LIVENESS, || chosen(&popover).as_deref()
            == Some("Save the Document"))
        .is_ok()
    );
    entry_of(&popover).emit_by_name::<()>("activate", &[]);
    closed(&popover);
    assert_eq!(*shown.ran.borrow(), ["doc.save"]);
    assert_eq!(gtk::prelude::RootExt::focus(&shown.window), focus);
    // A view chosen with its target.
    let popover = searched(&shown.window);
    typed_in(&popover, "scientific");
    assert!(
        waited(LIVENESS, || chosen(&popover).as_deref()
            == Some("Scientific"))
        .is_ok()
    );
    entry_of(&popover).emit_by_name::<()>("activate", &[]);
    closed(&popover);
    assert_eq!(*shown.ran.borrow(), ["doc.save", "win.view::scientific"]);
    // Enter at once after typing, before the entry has said its change,
    // runs the best of what is typed: Export, never the first of all.
    let popover = searched(&shown.window);
    typed_in(&popover, "exp");
    entry_of(&popover).emit_by_name::<()>("activate", &[]);
    closed(&popover);
    assert_eq!(
        *shown.ran.borrow(),
        ["doc.save", "win.view::scientific", "win.export"]
    );
    shown.window.destroy();
    unwarned();
}

// R7.5: from where the document's group is not found, its command is
// shown and cannot run, and Enter runs nothing. Oracle: the group's
// place in the window.
fn other_scope() {
    let shown = commands_window();
    shown.outside.grab_focus();
    let popover = searched(&shown.window);
    typed_in(&popover, "save the");
    assert!(
        waited(LIVENESS, || rows(&popover)
            == [("Save the Document".to_owned(), false)])
        .is_ok(),
        "{:?}",
        rows(&popover)
    );
    assert_eq!(chosen(&popover), None);
    entry_of(&popover).emit_by_name::<()>("activate", &[]);
    assert!(popover.is_visible(), "Enter closed the search on nothing");
    assert!(shown.ran.borrow().is_empty());
    popover.popdown();
    closed(&popover);
    shown.window.destroy();
}

// R7.5: a disabled command is listed, dimmed, passed over by the choice
// and by Up and Down, and can run as soon as it is enabled while the
// search is open. Oracle: the action's enabled state, set by the test.
fn disabled() {
    let shown = commands_window();
    let export = shown
        .window
        .lookup_action("export")
        .and_downcast::<gio::SimpleAction>()
        .unwrap_or_else(|| panic!("no win.export"));
    let undo = shown
        .window
        .lookup_action("undo")
        .and_downcast::<gio::SimpleAction>()
        .unwrap_or_else(|| panic!("no win.undo"));
    undo.set_enabled(false);
    shown.inside.grab_focus();
    let popover = searched(&shown.window);
    let listed = rows(&popover);
    assert_eq!(listed[2], ("Undo".to_owned(), false));
    assert_eq!(listed[3], ("Export".to_owned(), true));
    // Down from Scientific passes Undo over to Export; Up comes back.
    assert_eq!(chosen(&popover).as_deref(), Some("Basic"));
    pressed(&popover, gtk::gdk::Key::Down);
    assert_eq!(chosen(&popover).as_deref(), Some("Scientific"));
    pressed(&popover, gtk::gdk::Key::Down);
    assert_eq!(chosen(&popover).as_deref(), Some("Export"));
    pressed(&popover, gtk::gdk::Key::Up);
    assert_eq!(chosen(&popover).as_deref(), Some("Scientific"));
    // Up at the first stays there.
    pressed(&popover, gtk::gdk::Key::Up);
    pressed(&popover, gtk::gdk::Key::Up);
    assert_eq!(chosen(&popover).as_deref(), Some("Basic"));
    // Undo alone found: nothing to choose, until it is enabled, when it is
    // chosen at once.
    typed_in(&popover, "undo");
    assert!(waited(LIVENESS, || rows(&popover) == [("Undo".to_owned(), false)]).is_ok());
    assert_eq!(chosen(&popover), None);
    undo.set_enabled(true);
    assert!(waited(LIVENESS, || rows(&popover) == [("Undo".to_owned(), true)]).is_ok());
    assert_eq!(chosen(&popover).as_deref(), Some("Undo"));
    entry_of(&popover).emit_by_name::<()>("activate", &[]);
    closed(&popover);
    assert_eq!(*shown.ran.borrow(), ["win.undo"]);
    // Export chosen, then disabled before Enter: nothing runs, and any
    // other key is the entry's.
    let popover = searched(&shown.window);
    typed_in(&popover, "export");
    assert!(waited(LIVENESS, || chosen(&popover).as_deref() == Some("Export")).is_ok());
    export.set_enabled(false);
    assert!(
        waited(LIVENESS, || rows(&popover)
            == [("Export".to_owned(), false)])
        .is_ok()
    );
    entry_of(&popover).emit_by_name::<()>("activate", &[]);
    assert!(
        popover.is_visible(),
        "Enter closed the search on a disabled command"
    );
    assert_eq!(*shown.ran.borrow(), ["win.undo"]);
    pressed(&popover, gtk::gdk::Key::a);
    assert_eq!(*shown.ran.borrow(), ["win.undo"]);
    popover.popdown();
    closed(&popover);
    export.set_enabled(true);
    shown.window.destroy();
}

// R7.5: a click on a row runs its command, and a click where no command
// can run runs nothing. Oracle: the actions' record.
fn clicked() {
    let shown = commands_window();
    shown.inside.grab_focus();
    let popover = searched(&shown.window);
    typed_in(&popover, "export");
    assert!(waited(LIVENESS, || rows(&popover) == [("Export".to_owned(), true)]).is_ok());
    // Mapped without a grab, which the headless compositor does not grant,
    // so that the rows are laid out where a click finds them.
    popover.popdown();
    popover.set_autohide(false);
    popover.popup();
    assert!(
        waited(LIVENESS, || popover.is_mapped()).is_ok(),
        "the search is not mapped"
    );
    let list = command_list(&popover);
    let row = list
        .row_at_index(0)
        .unwrap_or_else(|| panic!("no row of Export"));
    assert!(
        waited(LIVENESS, || row.height() > 0).is_ok(),
        "the row is not laid out"
    );
    let middle = row
        .compute_point(
            &list,
            &gtk::graphene::Point::new(1.0, float(row.height()) / 2.0),
        )
        .unwrap_or_else(|| panic!("the row is not in its list"));
    // The list's own gesture and the search's both hear the click, as the
    // display would hand it to each.
    let controllers = list.observe_controllers();
    let clicks: Vec<gtk::GestureClick> = (0..controllers.n_items())
        .filter_map(|index| controllers.item(index))
        .filter_map(|item| item.downcast::<gtk::GestureClick>().ok())
        .collect();
    let click = |y: f64| {
        for gesture in &clicks {
            gesture.emit_by_name::<()>("released", &[&1_i32, &1.0_f64, &y]);
        }
    };
    // Below every row: nothing runs.
    click(10_000.0);
    assert!(shown.ran.borrow().is_empty());
    assert!(popover.is_visible());
    click(f64::from(middle.y()));
    closed(&popover);
    assert_eq!(*shown.ran.borrow(), ["win.export"]);
    shown.window.destroy();
}

// R7.5: where nothing typed finds a command, the search says so and lists
// none; Escape closes it and runs nothing. Oracle: the titles, of which
// none holds the typed characters.
fn nothing_found() {
    let shown = commands_window();
    shown.inside.grab_focus();
    let popover = searched(&shown.window);
    let said = every::<gtk::Label>(&popover)
        .into_iter()
        .find(|label| label.label() == "No Results Found")
        .unwrap_or_else(|| panic!("the search has no word for nothing found"));
    assert!(!said.is_visible());
    typed_in(&popover, "qqqq");
    assert!(waited(LIVENESS, || rows(&popover).is_empty() && said.is_visible()).is_ok());
    entry_of(&popover).emit_by_name::<()>("activate", &[]);
    assert!(popover.is_visible());
    entry_of(&popover).emit_by_name::<()>("stop-search", &[]);
    closed(&popover);
    assert!(shown.ran.borrow().is_empty());
    shown.window.destroy();
}

/// `pixels` as graphene's coordinates are written.
#[expect(
    clippy::cast_precision_loss,
    reason = "a widget's coordinates in pixels, far below f32's exact range"
)]
fn float(pixels: i32) -> f32 {
    pixels as f32
}

// R7.5: Down past the rows shown scrolls the chosen one into view, and Up
// back to the first scrolls back. Oracle: the list's adjustment.
fn scrolled() {
    let shown = commands_window();
    shown.inside.grab_focus();
    let popover = searched(&shown.window);
    // Mapped without a grab, which the headless compositor does not grant,
    // so that the rows are laid out.
    popover.popdown();
    popover.set_autohide(false);
    popover.popup();
    assert!(
        waited(LIVENESS, || popover.is_mapped()).is_ok(),
        "the search is not mapped"
    );
    let scrolled = every::<gtk::ScrolledWindow>(&popover)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("the list does not scroll"));
    let adjustment = scrolled.vadjustment();
    assert!(
        waited(LIVENESS, || adjustment.upper() > adjustment.page_size()).is_ok(),
        "the commands fit: {} of {}",
        adjustment.page_size(),
        adjustment.upper()
    );
    let count = rows(&popover).len();
    for _ in 0..count {
        pressed(&popover, gtk::gdk::Key::Down);
    }
    let last = rows(&popover).pop().map(|(title, _)| title);
    assert_eq!(chosen(&popover), last);
    // GTK's viewport scrolls to the row, as it may, over its frames.
    assert!(
        waited(LIVENESS, || adjustment.value() > 0.0).is_ok(),
        "the last command is not scrolled to"
    );
    for _ in 0..count {
        pressed(&popover, gtk::gdk::Key::KP_Up);
    }
    assert_eq!(chosen(&popover).as_deref(), Some("Basic"));
    assert!(
        waited(LIVENESS, || adjustment.value() == 0.0).is_ok(),
        "{}",
        adjustment.value()
    );
    popover.popdown();
    closed(&popover);
    shown.window.destroy();
}

// R7.5: a libadwaita window and a GTK window open the search on their
// content where nothing has the focus; a window with neither, or one not
// shown yet, opens none, and the action does nothing where the app has no
// window. Oracle: the windows the test makes.
fn windows() {
    let application = started(&PROGRAM);
    for window in application.windows() {
        window.destroy();
    }
    application.activate_action("commands", None);
    assert_eq!(application.windows(), Vec::<gtk::Window>::new());
    let content = gtk::Label::new(Some("content"));
    let adwaita = adw::Window::builder().content(&content).build();
    adwaita.present();
    gtk::prelude::RootExt::set_focus(&adwaita, None::<&gtk::Widget>);
    let popover = search::open(&adwaita, &PROGRAM)
        .unwrap_or_else(|| panic!("no search over a libadwaita window"));
    assert_eq!(popover.parent(), Some(content.clone().upcast()));
    // A window of no app: its commands are its table's, without keys.
    let titles: Vec<String> = rows(&popover).into_iter().map(|(title, _)| title).collect();
    assert_eq!(
        titles,
        [
            "Keyboard Shortcuts",
            "Show Help",
            "Close Window",
            "Quit",
            "Save the Document"
        ]
    );
    assert!(
        every::<gtk::Label>(&popover)
            .iter()
            .all(|label| !label.has_css_class("keycap"))
    );
    popover.popdown();
    closed(&popover);
    adwaita.destroy();
    let child = gtk::Label::new(Some("child"));
    let plain = gtk::Window::builder().child(&child).build();
    plain.present();
    gtk::prelude::RootExt::set_focus(&plain, None::<&gtk::Widget>);
    let popover =
        search::open(&plain, &PROGRAM).unwrap_or_else(|| panic!("no search over a GTK window"));
    assert_eq!(popover.parent(), Some(child.upcast()));
    let (_, pointed) = popover.pointing_to();
    // No header bar: it hangs from the window's top.
    assert_eq!(pointed.y(), 0);
    popover.popdown();
    closed(&popover);
    plain.destroy();
    // A window not shown yet: no search can be drawn over it.
    let unshown = gtk::Window::builder()
        .child(&gtk::Label::new(Some("unshown")))
        .build();
    assert_eq!(search::open(&unshown, &PROGRAM), None);
    unshown.destroy();
    let empty = adw::ApplicationWindow::builder()
        .application(&application)
        .build();
    empty.present();
    gtk::prelude::RootExt::set_focus(&empty, None::<&gtk::Widget>);
    assert_eq!(search::open(&empty, &PROGRAM), None);
    empty.destroy();
    unwarned();
}

/// A program whose table names an action that is no detailed name.
static MALFORMED: Program = Program {
    identifier: atomos_namespace::name!("CommandsTest", "Malformed"),
    keys: &[
        Shortcut::action(VIEWS, Label::new("No View"), "win.view(", &[]),
        Shortcut::action(VIEWS, Label::new("Export"), "win.export", &[]),
    ],
    ..PROGRAM
};

// R7.5: a row of a table that names no action GIO can read is passed
// over; the next is read. Oracle: GIO's detailed-name syntax, which
// `win.view(` breaks (a target never closed).
fn malformed() {
    let window = gtk::Window::new();
    let read: Vec<String> = commands::of(&window, &MALFORMED)
        .into_iter()
        .map(|command| command.detailed())
        .collect();
    // The kit's common rows that name an action come first, but the
    // search's own.
    assert_eq!(
        read,
        [
            "app.shortcuts",
            "app.help",
            "window.close",
            "app.quit",
            "win.export",
        ]
    );
    window.destroy();
}

// R7.5: the search's key closes the search open over the window, and opens
// it again; a search closed -- by its key, by Escape or by running a
// command -- is let go whole, nothing it holds keeping it. Oracle: the
// popover's own reference count, read by a weak reference.
fn toggled() {
    let shown = commands_window();
    shown.inside.grab_focus();
    let application = started(&PROGRAM);
    let popover = searched(&shown.window);
    application.activate_action("commands", None);
    assert!(!popover.is_visible(), "the search's key left it open");
    gone(popover);
    let popover = searched(&shown.window);
    entry_of(&popover).emit_by_name::<()>("stop-search", &[]);
    gone(popover);
    let popover = searched(&shown.window);
    typed_in(&popover, "export");
    entry_of(&popover).emit_by_name::<()>("activate", &[]);
    gone(popover);
    assert_eq!(*shown.ran.borrow(), ["win.export"]);
    // Shown again before GTK has finished closing it, it stays, until it
    // closes again.
    let popover = searched(&shown.window);
    popover.popdown();
    popover.popup();
    drained();
    assert!(popover.is_visible() && popover.parent().is_some());
    popover.popdown();
    gone(popover);
    // The window closed with the search open: it closes, and goes with the
    // widget it hangs from as that is destroyed -- the test keeping nothing
    // of the window, as an app keeps nothing.
    let popover = searched(&shown.window);
    let CommandsShown {
        window,
        inside,
        outside,
        ran,
    } = shown;
    drop((inside, outside));
    window.destroy();
    drop(window);
    gone(popover);
    assert_eq!(*ran.borrow(), ["win.export"]);
    unwarned();
}

/// Waits until `popover`, closed, is let go and gone.
fn gone(popover: gtk::Popover) {
    closed(&popover);
    let weak = popover.downgrade();
    drop(popover);
    assert!(
        waited(LIVENESS, || weak.upgrade().is_none()).is_ok(),
        "the closed search is still held"
    );
}

// R7.5 and GTK's `hidden-when`: an item its menu hides while its action is
// disabled is not listed while it is, nor found, and is again once enabled.
// Oracle: the action's enabled state, set by the test.
fn hidden() {
    let shown = commands_window();
    let discard = shown
        .window
        .lookup_action("discard")
        .and_downcast::<gio::SimpleAction>()
        .unwrap_or_else(|| panic!("no win.discard"));
    shown.inside.grab_focus();
    let popover = searched(&shown.window);
    typed_in(&popover, "discard");
    assert!(
        waited(LIVENESS, || rows(&popover)
            == [("Discard".to_owned(), true)])
        .is_ok()
    );
    let said = every::<gtk::Label>(&popover)
        .into_iter()
        .find(|label| label.label() == "No Results Found")
        .unwrap_or_else(|| panic!("the search has no word for nothing found"));
    assert!(!said.get_visible());
    discard.set_enabled(false);
    assert!(
        waited(LIVENESS, || rows(&popover).is_empty()).is_ok(),
        "{:?}",
        rows(&popover)
    );
    assert_eq!(chosen(&popover), None);
    // Found, but hidden: nothing is shown, and the search says so.
    assert!(said.get_visible());
    discard.set_enabled(true);
    assert!(
        waited(LIVENESS, || rows(&popover)
            == [("Discard".to_owned(), true)])
        .is_ok()
    );
    assert!(!said.get_visible());
    popover.popdown();
    closed(&popover);
    shown.window.destroy();
}

// R11.1 and R11.5: every part of the open search is named. Oracle: the
// test kit's check, and its breaker -- the entry's name taken away is told.
fn named() {
    let shown = commands_window();
    shown.inside.grab_focus();
    let popover = searched(&shown.window);
    assert_eq!(accessibility::unnamed(&popover), Vec::<String>::new());
    let entry = entry_of(&popover);
    entry.reset_property(gtk::AccessibleProperty::Label);
    entry.set_placeholder_text(None);
    assert_ne!(accessibility::unnamed(&popover), Vec::<String>::new());
    popover.popdown();
    closed(&popover);
    shown.window.destroy();
}

/// The state each listed command shows, by its title: whether its check is
/// on, and whether it is drawn as a radio; none where it shows no state.
fn states(popover: &gtk::Popover) -> Vec<(String, Option<(bool, bool)>)> {
    shown_rows(popover)
        .into_iter()
        .map(|row| {
            let state = every::<gtk::CheckButton>(&row)
                .into_iter()
                .next()
                .map(|check| {
                    let radio = every::<gtk::Widget>(&check)
                        .iter()
                        .any(|part| part.css_name() == "radio");
                    (check.is_active(), radio)
                });
            (row.title().to_string(), state)
        })
        .collect()
}

// R7.5 and the HIG's menus: a command whose action has a state shows it as
// its menu does -- a setting by a check, on or off; a choice among targets
// by a radio, on for the target chosen -- and follows it while the search
// is open; a command whose action has none, or a state its menu marks not
// (a text without a target), shows none. Oracle: the actions' states, set
// by the test, and GTK's menu model's rules for a check and a radio.
fn stated() {
    let shown = commands_window();
    let wrap = gio::SimpleAction::new_stateful("wrap", None, &true.to_variant());
    shown.window.add_action(&wrap);
    // A state that is neither a setting nor a choice of targets: its menu
    // draws no mark, nor does the search.
    let zoom = gio::SimpleAction::new_stateful("zoom", None, &"100 %".to_variant());
    shown.window.add_action(&zoom);
    let primary = every::<gtk::MenuButton>(&shown.window)
        .into_iter()
        .find(gtk::MenuButton::is_primary)
        .and_then(|button| button.menu_model())
        .and_downcast::<gio::Menu>()
        .unwrap_or_else(|| panic!("no primary menu"));
    let settings = gio::Menu::new();
    label::append_entry(&settings, Label::new("_Wrap Lines"), "win.wrap", written);
    label::append_entry(&settings, Label::new("_Zoom"), "win.zoom", written);
    primary.append_section(None, &settings);
    shown.inside.grab_focus();
    let popover = searched(&shown.window);
    let expected = |basic: bool, wrapped: bool| {
        vec![
            ("Basic".to_owned(), Some((basic, true))),
            ("Scientific".to_owned(), Some((!basic, true))),
            ("Wrap Lines".to_owned(), Some((wrapped, false))),
        ]
    };
    let with_state = || -> Vec<(String, Option<(bool, bool)>)> {
        states(&popover)
            .into_iter()
            .filter(|(_, state)| state.is_some())
            .collect()
    };
    assert_eq!(with_state(), expected(true, true));
    // The breaker of "shows none": every other command shows no state.
    assert!(
        states(&popover)
            .iter()
            .any(|(title, state)| title == "Export" && state.is_none())
    );
    assert!(
        states(&popover)
            .iter()
            .any(|(title, state)| title == "Zoom" && state.is_none())
    );
    shown
        .window
        .change_action_state("view", &"scientific".to_variant());
    wrap.change_state(&false.to_variant());
    assert!(
        waited(LIVENESS, || with_state() == expected(false, false)).is_ok(),
        "{:?}",
        with_state()
    );
    assert_eq!(accessibility::unnamed(&popover), Vec::<String>::new());
    popover.popdown();
    closed(&popover);
    shown.window.destroy();
    unwarned();
}

/// Where `popover` hangs from, in `window`: the point its origin's
/// coordinates give.
fn hung_at(popover: &gtk::Popover, window: &adw::ApplicationWindow) -> gtk::graphene::Point {
    let (_, pointed) = popover.pointing_to();
    popover
        .parent()
        .and_then(|origin| {
            origin.compute_point(
                window,
                &gtk::graphene::Point::new(float(pointed.x()), float(pointed.y())),
            )
        })
        .unwrap_or_else(|| panic!("the search hangs from nothing in the window"))
}

// R7.5: as the window is resized while the search is open, the search
// hangs from the middle of its new width and is as wide as the new width
// lets it be -- in a window of an entry alone, which can be narrower than
// the search is wide. Oracle: the window's geometry after each resize; the
// breaker is the middle before it, which the search must have left.
fn resized() {
    let entry = gtk::Entry::new();
    let window = in_window(&PROGRAM, &entry, 800, 600);
    entry.grab_focus();
    let popover = searched(&window);
    let content = popover
        .child()
        .unwrap_or_else(|| panic!("the search has no content"));
    let before = hung_at(&popover, &window);
    assert!((before.x() - 400.0).abs() <= 1.0, "{before:?}");
    assert_eq!(content.width_request(), search::WIDEST);
    // Wider: the middle moves; the search stays the shortcuts dialog's width.
    window.set_default_size(1200, 700);
    assert!(
        waited(LIVENESS, || window.width() == 1200).is_ok(),
        "the window was not resized: {}",
        window.width()
    );
    assert!(
        waited(LIVENESS, || (hung_at(&popover, &window).x() - 600.0).abs()
            <= 1.0)
        .is_ok(),
        "the search stays at {:?}, the old middle",
        hung_at(&popover, &window)
    );
    assert_eq!(content.width_request(), search::WIDEST);
    // Narrower than the search was: it narrows with the window, keeping
    // the window's margins.
    window.set_default_size(400, 600);
    assert!(
        waited(LIVENESS, || window.width() == 400).is_ok(),
        "the window was not narrowed: {}",
        window.width()
    );
    assert!(
        waited(LIVENESS, || content.width_request() == 352).is_ok(),
        "the search stays {} wide over a window 400 wide",
        content.width_request()
    );
    assert!(
        waited(LIVENESS, || (hung_at(&popover, &window).x() - 200.0).abs()
            <= 1.0)
        .is_ok(),
        "{:?}",
        hung_at(&popover, &window)
    );
    popover.popdown();
    closed(&popover);
    window.destroy();
    unwarned();
}
