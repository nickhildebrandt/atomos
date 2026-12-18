// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's names: the variables and functions popovers, their lists,
//! their checks of a new name, and the history's rows.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use adw::prelude::*;
use atomos_calculator::completion_provider::{self, Kind};
use atomos_calculator::equation::Equation;
use atomos_calculator::function_popover::FunctionPopover;
use atomos_calculator::history_entry::HistoryEntry;
use atomos_calculator::history_item::HistoryItem;
use atomos_calculator::history_view;
use atomos_calculator::name_item::NameItem;
use atomos_calculator::names::Names;
use atomos_calculator::popover;
use atomos_calculator::settings::Mode;
use atomos_calculator::variable_popover::VariablePopover;
use atomos_calculator::window::Window;
use atomos_calculator_model::store::FUNCTIONS_HEADER;
use atomos_desktop_testkit::picture;

use super::{descendants, keyed, part, settled, solved, window};

/// The menu button `id` of the window's panel, and its popover.
fn popover<T: IsA<gtk::Popover>>(window: &Window, id: &str) -> T {
    let panel = window.visible_panel().unwrap_or_else(|| panic!("no panel"));
    descendants(&panel)
        .into_iter()
        .find(|widget| widget.buildable_id().as_deref() == Some(id))
        .and_downcast::<gtk::MenuButton>()
        .and_then(|button| button.popover())
        .and_downcast::<T>()
        .unwrap_or_else(|| panic!("no popover of {id}"))
}

/// The rows of a list.
fn rows(list: &gtk::ListBox) -> Vec<gtk::ListBoxRow> {
    (0..).map_while(|index| list.row_at_index(index)).collect()
}

/// The buttons of a row, by their accessible name's tooltip.
fn button_of(row: &gtk::ListBoxRow, tooltip: &str) -> gtk::Button {
    descendants(row.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.tooltip_text().as_deref() == Some(tooltip))
        .unwrap_or_else(|| panic!("no {tooltip} button"))
}

/// The label texts under a widget, joined.
fn texts(root: &impl IsA<gtk::Widget>) -> String {
    descendants(root.as_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .map(|label| label.text().to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Each bad name is refused with its reason; spaces become underscores; a
/// good name stores the display's number, which the list then shows, and
/// a row inserts or deletes it.
pub(crate) fn variable_names() {
    let window = window(Mode::Basic);
    let equation = window.equation();
    let popover: VariablePopover = popover(&window, "calc_memory_button");
    popover.popup();
    settled();
    let list: gtk::ListBox = part(&popover, "variable_list");
    assert_eq!(rows(&list).len(), 2, "the answer and the random number");
    let entry: gtk::Entry = part(&popover, "name_entry");
    let add: gtk::Button = part(&popover, "add_button");
    let error: gtk::Label = part(&popover, "error_label");
    for (name, reason) in [
        ("sin", "Can not use defined function or operator names"),
        ("mod", "Can not use defined function or operator names"),
        ("rand", "Can not use built-in variable or constant names"),
        ("pi", "Can not use built-in variable or constant names"),
        ("1x", "Variable name can not start with a digit"),
        (
            "x-y",
            "Variable name can only contain digits, letters and underscores",
        ),
    ] {
        entry.set_text(name);
        assert!(!add.is_sensitive(), "{name}");
        assert!(entry.has_css_class("error"), "{name}");
        assert_eq!(error.label(), reason, "{name}");
    }
    entry.set_text("my value");
    assert_eq!(entry.text(), "my_value");
    assert!(add.is_sensitive());
    assert!(!entry.has_css_class("error"));
    entry.set_text("");
    assert!(!add.is_sensitive());
    entry.emit_activate();
    keyed(&window, "6\u{d7}7");
    entry.set_text("answer");
    entry.emit_activate();
    solved(&equation);
    settled();
    assert_eq!(entry.text(), "");
    popover.popdown();
    popover.popup();
    settled();
    let shown = rows(&list);
    assert_eq!(shown.len(), 3);
    assert!(texts(&shown[2]).contains("answer"), "{}", texts(&shown[2]));
    assert!(texts(&shown[2]).contains("42"), "{}", texts(&shown[2]));
    equation.clear();
    list.emit_by_name::<()>("row-activated", &[&shown[2]]);
    settled();
    assert_eq!(equation.display(), "answer");
    assert!(!popover.is_visible());
    popover.popup();
    settled();
    let shown = rows(&list);
    let delete = button_of(&shown[2], "Delete");
    delete.emit_clicked();
    settled();
    assert_eq!(rows(&list).len(), 2);
    delete.emit_clicked();
    settled();
    assert_eq!(rows(&list).len(), 2, "a name deleted twice is gone once");
    popover.popdown();
    window.destroy();
}

/// A field of constants opens its page, whose first row goes back and
/// whose others insert their constant.
pub(crate) fn constants() {
    let window = window(Mode::Basic);
    let equation = window.equation();
    let popover: VariablePopover = popover(&window, "calc_memory_button");
    popover.popup();
    settled();
    let stack: gtk::Stack = part(&popover, "stack");
    let fields: gtk::ListBox = part(&popover, "constant_list");
    let first = rows(&fields)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no field"));
    fields.emit_by_name::<()>("row-activated", &[&first]);
    settled();
    let page = stack
        .visible_child()
        .and_downcast::<gtk::ListBox>()
        .unwrap_or_else(|| panic!("no page of constants"));
    let constants = rows(&page);
    page.emit_by_name::<()>("row-activated", &[&constants[0]]);
    settled();
    assert_eq!(
        stack.visible_child_name().as_deref(),
        stack
            .pages()
            .item(0)
            .and_downcast::<gtk::StackPage>()
            .and_then(|page| page.name())
            .as_deref()
    );
    fields.emit_by_name::<()>("row-activated", &[&first]);
    page.emit_by_name::<()>("row-activated", &[&constants[1]]);
    settled();
    assert_ne!(equation.display(), "");
    assert!(!popover.is_visible());
    window.destroy();
}

/// Each bad function name is refused with its reason; a good one with its
/// number of arguments starts the function's definition in the display.
pub(crate) fn function_names() {
    let window = window(Mode::Basic);
    let equation = window.equation();
    keyed(&window, "5");
    equation.set_text("v=5");
    equation.solve();
    solved(&equation);
    let popover: FunctionPopover = popover(&window, "calc_function_button");
    popover.popup();
    settled();
    let entry: gtk::Entry = part(&popover, "name_entry");
    let add: gtk::Button = part(&popover, "add_button");
    let error: gtk::Label = part(&popover, "error_label");
    let arguments: gtk::SpinButton = part(&popover, "add_arguments_button");
    for (name, reason) in [
        ("_", "Can not use defined variable or constant names"),
        ("v", "Can not use defined variable or constant names"),
        ("e", "Can not use defined variable or constant names"),
        ("sin", "Can not use built-in function or operator names"),
        ("xor", "Can not use built-in function or operator names"),
        ("2f", "Function name can not start with a digit"),
        (
            "f.g",
            "Function name can only contain digits, letters and underscores",
        ),
    ] {
        entry.set_text(name);
        assert!(!add.is_sensitive(), "{name}");
        assert_eq!(error.label(), reason, "{name}");
    }
    entry.set_text("");
    add.emit_clicked();
    assert_eq!(equation.display(), "5", "an empty name starts nothing");
    entry.set_text("area");
    arguments.set_value(2.0);
    add.emit_clicked();
    settled();
    assert_eq!(equation.display(), "area(x; y)=");
    assert!(!popover.is_visible());
    popover.popup();
    settled();
    assert_eq!(entry.text(), "", "the popover starts afresh");
    assert_eq!(arguments.value_as_int(), 1);
    popover.popdown();
    window.destroy();
}

/// A person's function: its row inserts it, its edit button puts its
/// definition in the display, its delete button removes it.
pub(crate) fn function_rows() {
    let window = window(Mode::Basic);
    let equation = window.equation();
    equation.set_text("twice(x)=x\u{d7}2@doubles");
    equation.solve();
    solved(&equation);
    let popover: FunctionPopover = popover(&window, "calc_function_button");
    popover.popup();
    settled();
    let list: gtk::ListBox = part(&popover, "custom_list");
    assert!(list.is_visible());
    let shown = rows(&list);
    assert_eq!(shown.len(), 1);
    assert!(texts(&shown[0]).contains("twice"));
    equation.clear();
    list.emit_by_name::<()>("row-activated", &[&shown[0]]);
    settled();
    assert_eq!(equation.display(), "twice()");
    popover.popup();
    settled();
    let shown = rows(&list);
    button_of(&shown[0], "Edit").emit_clicked();
    settled();
    assert_eq!(equation.display(), "twice(x)=x\u{d7}2@doubles");
    popover.popup();
    settled();
    let shown = rows(&list);
    let delete = button_of(&shown[0], "Delete");
    delete.emit_clicked();
    settled();
    assert_eq!(rows(&list), Vec::<gtk::ListBoxRow>::new());
    delete.emit_clicked();
    settled();
    assert_eq!(rows(&list), Vec::<gtk::ListBoxRow>::new());
    assert!(!list.is_visible());
    popover.popdown();
    window.destroy();
}

/// A kind of built-in functions opens its page, whose first row goes back
/// and whose others insert their function.
pub(crate) fn built_in() {
    let window = window(Mode::Basic);
    let equation = window.equation();
    let popover: FunctionPopover = popover(&window, "calc_function_button");
    popover.popup();
    settled();
    let stack: gtk::Stack = part(&popover, "stack");
    let kinds: gtk::ListBox = part(&popover, "built_in_list");
    let first = rows(&kinds)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no kind"));
    kinds.emit_by_name::<()>("row-activated", &[&first]);
    settled();
    let page = descendants(&stack.visible_child().unwrap_or_else(|| panic!("no page")))
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::ListBox>().ok())
        .unwrap_or_else(|| panic!("no page of functions"));
    let functions = rows(&page);
    page.emit_by_name::<()>("row-activated", &[&functions[0]]);
    settled();
    let home = stack
        .pages()
        .item(0)
        .and_downcast::<gtk::StackPage>()
        .map(|page| page.child());
    assert_eq!(stack.visible_child(), home);
    kinds.emit_by_name::<()>("row-activated", &[&first]);
    page.emit_by_name::<()>("row-activated", &[&functions[1]]);
    settled();
    assert!(equation.display().ends_with("()"), "{}", equation.display());
    assert!(!popover.is_visible());
    window.destroy();
}

/// In a language read right to left, a row's text is set to the right.
pub(crate) fn right_to_left() {
    gtk::Widget::set_default_direction(gtk::TextDirection::Rtl);
    let window = window(Mode::Basic);
    let popover: VariablePopover = popover(&window, "calc_memory_button");
    popover.popup();
    settled();
    let list: gtk::ListBox = part(&popover, "variable_list");
    let justified = descendants(list.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .all(|label| label.justify() == gtk::Justification::Right);
    popover.popdown();
    window.destroy();
    gtk::Widget::set_default_direction(gtk::TextDirection::Ltr);
    assert!(justified);
}

/// The history keeps a repeated equation once; a click on a row's
/// equation puts it in the display, one on its answer inserts the answer.
pub(crate) fn history_rows() {
    let window = window(Mode::Basic);
    let equation = window.equation();
    keyed(&window, "2+2=");
    keyed(&window, "2+2=");
    let history = window.history();
    assert_eq!(history.entries().len(), 1);
    history.add(&HistoryItem::saved("2+2", "4"));
    assert_eq!(history.entries().len(), 1);
    let entry = history.entry(0).unwrap_or_else(|| panic!("no row"));
    let clicks: Vec<gtk::GestureClick> = descendants(entry.upcast_ref())
        .into_iter()
        .flat_map(|widget| {
            widget
                .observe_controllers()
                .into_iter()
                .filter_map(Result::ok)
                .collect::<Vec<_>>()
        })
        .filter_map(|controller| controller.downcast::<gtk::GestureClick>().ok())
        .collect();
    assert_eq!(clicks.len(), 2);
    equation.clear();
    clicks[0].emit_by_name::<()>("pressed", &[&1_i32, &0.0_f64, &0.0_f64]);
    settled();
    assert_eq!(equation.display(), "2+2");
    equation.clear();
    keyed(&window, "1+");
    clicks[1].emit_by_name::<()>("pressed", &[&1_i32, &0.0_f64, &0.0_f64]);
    settled();
    assert_eq!(equation.display(), "1+4");
    let alone = HistoryEntry::new(&HistoryItem::saved("1", "1"));
    let alone_clicks: Vec<gtk::GestureClick> = descendants(alone.upcast_ref())
        .into_iter()
        .flat_map(|widget| {
            widget
                .observe_controllers()
                .into_iter()
                .filter_map(Result::ok)
                .collect::<Vec<_>>()
        })
        .filter_map(|controller| controller.downcast::<gtk::GestureClick>().ok())
        .collect();
    for click in alone_clicks {
        click.emit_by_name::<()>("pressed", &[&1_i32, &0.0_f64, &0.0_f64]);
    }
    assert_eq!(
        equation.display(),
        "1+4",
        "a row in no history chooses nothing"
    );
    window.destroy();
}

/// A row the lists did not make -- as no row of theirs is -- chooses
/// nothing; a saved row keeps its answer as written when the numbers are
/// written anew; a history gone before its scroll is not scrolled.
pub(crate) fn stray_rows() {
    let window = window(Mode::Basic);
    let equation = window.equation();
    keyed(&window, "7");
    let stray = gtk::ListBoxRow::new();
    let variables: VariablePopover = popover(&window, "calc_memory_button");
    let functions: FunctionPopover = popover(&window, "calc_function_button");
    let mut lists: Vec<gtk::ListBox> = vec![
        part(&variables, "variable_list"),
        part(&functions, "custom_list"),
    ];
    for stack in [
        part::<gtk::Stack>(&variables, "stack"),
        part::<gtk::Stack>(&functions, "stack"),
    ] {
        lists.extend(
            descendants(stack.upcast_ref())
                .into_iter()
                .filter_map(|widget| widget.downcast::<gtk::ListBox>().ok())
                .filter(|list| list.buildable_id().is_none()),
        );
    }
    assert!(lists.len() > 2);
    for list in &lists {
        list.emit_by_name::<()>("row-activated", &[&stray]);
    }
    let history: gtk::ListBox = part(&window.history(), "listbox");
    history.emit_by_name::<()>("row-activated", &[&stray]);
    settled();
    assert_eq!(equation.display(), "7");
    window.history().add(&HistoryItem::saved("6\u{d7}7", "42"));
    window
        .settings()
        .set_boolean(atomos_calculator::settings::keys::SHOW_THOUSANDS, true)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    settled();
    window.history().rewrite(&equation);
    assert_eq!(window.history().entries()[0].answer(), "42");
    window
        .settings()
        .reset(atomos_calculator::settings::keys::SHOW_THOUSANDS);
    window.history().scroll_to_end();
    window.destroy();
    settled();
}

/// A popover outside a window closes without a display to focus.
pub(crate) fn closed_alone() {
    let functions = FunctionPopover::new(&Equation::new(&Names::detached()));
    let entry: gtk::Entry = part(&functions, "name_entry");
    let add: gtk::Button = part(&functions, "add_button");
    entry.set_text("alone");
    add.set_sensitive(true);
    entry.emit_activate();
    settled();
    assert!(!functions.is_visible());
}

/// A window in `mode` whose names are `names`, presented: its first frame
/// drawn, after which the names are read.
fn window_with(names: &Names, mode: Mode) -> Window {
    let window = Window::new(&super::registered(), &super::fresh_settings(), names);
    window.set_mode(mode);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", super::said(&error)));
    settled();
    window
}

/// Solves `text` in a window's display.
fn solved_text(window: &Window, text: &str) {
    let equation = window.equation();
    equation.set_text(text);
    equation.solve();
    solved(&equation);
}

/// A file's text, empty where it cannot be read.
fn text_or_nothing(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Writes a file of a test's directory.
fn written(path: &Path, text: impl AsRef<[u8]>) {
    std::fs::write(path, text).unwrap_or_else(|error| panic!("{}", super::said(&error)));
}

/// Sets a test directory's permissions.
fn permitted(directory: &Path, mode: u32) {
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(mode))
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
}

/// Functions kept in name order are read whole: one calling another
/// defined after it, and one whose variable is gone, which is kept as it
/// was written, listed, written back unchanged, and defined once its
/// variable is.
pub(crate) fn functions_resolved() {
    let directory = super::scratch("names-");
    let file = directory.path().join("functions");
    let scaled = "scaled\t10\tx\tx\u{d7}gone\tby what is gone\n";
    written(
        &file,
        format!(
            "{FUNCTIONS_HEADER}\narea\t10\tx\tsq(x)\u{d7}3\t\norphan\t10\tx\tx\u{d7}nowhere\t\n{scaled}sq\t10\tx\tx\u{d7}x\t\n"
        ),
    );
    let names = Names::kept_in(directory.path(), &super::registered());
    let window = window_with(&names, Mode::Basic);
    let equation = window.equation();
    super::until("the functions are read", || {
        !completion_provider::matches(Kind::Function, "area", Some(&equation)).is_empty()
    });
    solved_text(&window, "area(2)");
    assert_eq!(equation.display(), "12");
    let popover: FunctionPopover = popover(&window, "calc_function_button");
    popover.popup();
    settled();
    let custom: gtk::ListBox = part(&popover, "custom_list");
    let listed = rows(&custom);
    assert_eq!(
        listed.len(),
        4,
        "the functions that do not parse among them"
    );
    assert!(
        texts(&listed[1]).contains("orphan"),
        "{}",
        texts(&listed[1])
    );
    button_of(&listed[1], "Delete").emit_clicked();
    settled();
    popover.popdown();
    super::until("the functions are written", || {
        !text_or_nothing(&file).contains("orphan")
    });
    assert!(
        text_or_nothing(&file).contains(scaled),
        "{}",
        text_or_nothing(&file)
    );
    solved_text(&window, "extra(x)=x+1");
    super::until("a new function is written beside the waiting one", || {
        let text = text_or_nothing(&file);
        text.contains("extra") && text.contains(scaled)
    });
    solved_text(&window, "gone=2");
    solved_text(&window, "scaled(3)");
    assert_eq!(equation.display(), "6");
    equation.set_text("5");
    equation.store("first");
    equation.store("second");
    let variables = directory.path().join("variables");
    super::until("both variables are written", || {
        let text = text_or_nothing(&variables);
        text.contains("first") && text.contains("second")
    });
    window.destroy();
    settled();
}

/// Two windows of the application share the person's names.
pub(crate) fn names_shared() {
    let directory = super::scratch("names-");
    let names = Names::kept_in(directory.path(), &super::registered());
    let first = window_with(&names, Mode::Basic);
    let second = window_with(&names, Mode::Basic);
    solved_text(&first, "shared=5");
    assert_eq!(second.equation().variable_names(), ["shared"]);
    solved_text(&second, "twice(x)=2\u{d7}x");
    solved_text(&first, "twice(shared)");
    assert_eq!(first.equation().display(), "10");
    super::until("the names are written", || {
        text_or_nothing(&directory.path().join("functions")).contains("twice")
    });
    first.destroy();
    second.destroy();
    settled();
}

/// Files that cannot be read are renamed and kept, the person told, and
/// the names written anew beside them.
pub(crate) fn names_set_aside() {
    let directory = super::scratch("names-");
    let path = directory.path();
    written(&path.join("variables"), "not a store\n");
    written(&path.join("variables.unreadable"), "older\n");
    let mut large = format!("{FUNCTIONS_HEADER}\n");
    large.push_str(&"\n".repeat(1 << 20));
    written(&path.join("functions"), large);
    let names = Names::kept_in(path, &super::registered());
    let window = window_with(&names, Mode::Basic);
    super::toasted(&window, "\u{201c}variables.unreadable.2\u{201d}");
    super::until("the functions are set aside", || {
        path.join("functions.unreadable").exists()
    });
    assert_eq!(
        text_or_nothing(&path.join("variables.unreadable")),
        "older\n"
    );
    assert_eq!(
        text_or_nothing(&path.join("variables.unreadable.2")),
        "not a store\n"
    );
    solved_text(&window, "fresh=1");
    super::until("the variables are written anew", || {
        text_or_nothing(&path.join("variables")).contains("fresh")
    });
    window.destroy();
    settled();
}

/// Files that can neither be read nor renamed are never written over, and
/// the person is told.
pub(crate) fn names_refused() {
    let directory = super::scratch("names-");
    let path = directory.path();
    written(&path.join("variables"), "not a store\n");
    written(&path.join("functions"), "nor this\n");
    permitted(path, 0o500);
    let names = Names::kept_in(path, &super::registered());
    let window = window_with(&names, Mode::Basic);
    super::toasted(&window, "changes to them will not be saved");
    solved_text(&window, "kept=1");
    solved_text(&window, "kept_too(x)=x");
    settled();
    permitted(path, 0o700);
    assert_eq!(text_or_nothing(&path.join("variables")), "not a store\n");
    assert_eq!(text_or_nothing(&path.join("functions")), "nor this\n");
    window.destroy();
    settled();
}

/// Names set before the files are read are written once they are; a
/// write that fails is said in a toast.
pub(crate) fn names_unsaved() {
    let directory = super::scratch("names-");
    let path = directory.path();
    let names = Names::kept_in(path, &super::registered());
    let window = Window::new(&super::registered(), &super::fresh_settings(), &names);
    let equation = window.equation();
    equation.set_text("4");
    equation.store("early");
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", super::said(&error)));
    super::until("the early variable is written", || {
        text_or_nothing(&path.join("variables")).contains("early")
    });
    permitted(path, 0o500);
    solved_text(&window, "late=2");
    super::toasted(&window, "Variables could not be saved");
    permitted(path, 0o700);
    assert!(!text_or_nothing(&path.join("variables")).contains("late"));
    window.destroy();
    settled();
}

/// A row is made from an item of the history or of a list of names; an
/// object of another type, which neither list holds, gets an empty row.
pub(crate) fn rows_of_other_objects() {
    let other: glib::Object = gtk::Label::new(Some("7")).upcast();
    let entry = history_view::entry_of(HistoryItem::saved("1", "1").upcast_ref());
    assert!(entry.is::<HistoryEntry>());
    let empty = history_view::entry_of(&other);
    assert!(!empty.is::<HistoryEntry>());
    assert!(empty.first_child().is_none());
    let row = popover::row_of(NameItem::new("x", " = 7", "x=7").upcast_ref(), true, true);
    assert!(descendants(&row).iter().any(|widget| {
        widget
            .downcast_ref::<gtk::Label>()
            .is_some_and(|label| label.text().contains("x = 7"))
    }));
    let empty = popover::row_of(&other, true, true);
    assert!(empty.first_child().is_none());
}
