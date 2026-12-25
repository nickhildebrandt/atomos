// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's names: the variables and functions popovers, their lists
//! and their checks of a new name.

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use adw::prelude::*;
use atomos_calculator::equation::Equation;
use atomos_calculator::function_popover::FunctionPopover;
use atomos_calculator::history_item::HistoryItem;
use atomos_calculator::name_item::NameItem;
use atomos_calculator::names::Names;
use atomos_calculator::popover;
use atomos_calculator::session::Session;
use atomos_calculator::settings::View;
use atomos_calculator::variable_popover::VariablePopover;
use atomos_calculator::window::Window;
use atomos_calculator_model::functions::user::Definition;
use atomos_calculator_model::workspace::worksheet::{KeptWindow, Worksheet};
use atomos_desktop_testkit::picture;

use super::{descendants, drained, keyed, on, part, shown_exactly, solved, window};

/// The menu button `id` of the window's panel, and its popover.
fn popover<T: IsA<gtk::Popover>>(window: &Window, id: &str) -> T {
    let panel = on(window)
        .visible_panel()
        .unwrap_or_else(|| panic!("no panel"));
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
    let window = window(View::Basic);
    let equation = on(&window).equation();
    let popover: VariablePopover = popover(&window, "calc_memory_button");
    popover.popup();
    drained();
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
    drained();
    assert_eq!(entry.text(), "");
    popover.popdown();
    popover.popup();
    drained();
    let shown = rows(&list);
    assert_eq!(shown.len(), 3);
    assert!(texts(&shown[2]).contains("answer"), "{}", texts(&shown[2]));
    assert!(texts(&shown[2]).contains("42"), "{}", texts(&shown[2]));
    equation.clear();
    list.emit_by_name::<()>("row-activated", &[&shown[2]]);
    drained();
    assert_eq!(equation.display(), "answer");
    assert!(!popover.is_visible());
    popover.popup();
    drained();
    let shown = rows(&list);
    let delete = button_of(&shown[2], "Delete");
    delete.emit_clicked();
    drained();
    assert_eq!(rows(&list).len(), 2);
    delete.emit_clicked();
    drained();
    assert_eq!(rows(&list).len(), 2, "a name deleted twice is gone once");
    popover.popdown();
    window.destroy();
}

/// The variables popover lists each value kept by `name = value` after the
/// answer and the random number, each with its value, as a person sees
/// it: its picture is the golden `variables/window.png`.
pub(crate) fn variables_drawn() {
    let window = window(View::Basic);
    for text in ["x=5", "width=7"] {
        solved_text(&window, text);
    }
    on(&window).equation().clear();
    let popover: VariablePopover = popover(&window, "calc_memory_button");
    // A popover that hides itself asks the compositor for a grab, which
    // needs an input event's serial; the headless display has none.
    popover.set_autohide(false);
    popover.popup();
    super::until("the popover shown", || popover.is_mapped());
    let list: gtk::ListBox = part(&popover, "variable_list");
    let shown = rows(&list);
    assert_eq!(shown.len(), 4, "the answer, the random number, x and width");
    let kept: Vec<String> = shown[2..].iter().map(texts).collect();
    for (name, value) in [("x", "5"), ("width", "7")] {
        assert!(
            kept.iter()
                .any(|said| said.contains(name) && said.contains(value)),
            "{name} = {value} in {kept:?}"
        );
    }
    let drawn =
        picture::rendered(&popover).unwrap_or_else(|error| panic!("{}", super::said(&error)));
    picture::compare(&drawn, &super::golden("variables", "window.png"))
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    popover.popdown();
    window.destroy();
}

/// A field of constants opens its page, whose first row goes back and
/// whose others insert their constant.
pub(crate) fn constants() {
    let window = window(View::Basic);
    let equation = on(&window).equation();
    let popover: VariablePopover = popover(&window, "calc_memory_button");
    popover.popup();
    drained();
    let stack: gtk::Stack = part(&popover, "stack");
    let fields: gtk::ListBox = part(&popover, "constant_list");
    let first = rows(&fields)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no field"));
    fields.emit_by_name::<()>("row-activated", &[&first]);
    drained();
    let page = stack
        .visible_child()
        .and_downcast::<gtk::ListBox>()
        .unwrap_or_else(|| panic!("no page of constants"));
    let constants = rows(&page);
    page.emit_by_name::<()>("row-activated", &[&constants[0]]);
    drained();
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
    drained();
    assert_ne!(equation.display(), "");
    assert!(!popover.is_visible());
    window.destroy();
}

/// Each bad function name is refused with its reason; a good one with its
/// number of arguments starts the function's definition in the display.
pub(crate) fn function_names() {
    let window = window(View::Basic);
    let equation = on(&window).equation();
    keyed(&window, "5");
    equation.set_text("v=5");
    equation.solve();
    solved(&equation);
    let popover: FunctionPopover = popover(&window, "calc_function_button");
    popover.popup();
    drained();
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
    drained();
    assert_eq!(equation.display(), "area(x; y)=");
    assert!(!popover.is_visible());
    popover.popup();
    drained();
    assert_eq!(entry.text(), "", "the popover starts afresh");
    assert_eq!(arguments.value_as_int(), 1);
    popover.popdown();
    window.destroy();
}

/// A person's function: its row inserts it, its edit button puts its
/// definition in the display, its delete button removes it.
pub(crate) fn function_rows() {
    let window = window(View::Basic);
    let equation = on(&window).equation();
    equation.set_text("twice(x)=x\u{d7}2@doubles");
    equation.solve();
    solved(&equation);
    let popover: FunctionPopover = popover(&window, "calc_function_button");
    popover.popup();
    drained();
    let list: gtk::ListBox = part(&popover, "custom_list");
    assert!(list.is_visible());
    let shown = rows(&list);
    assert_eq!(shown.len(), 1);
    assert!(texts(&shown[0]).contains("twice"));
    equation.clear();
    list.emit_by_name::<()>("row-activated", &[&shown[0]]);
    drained();
    assert_eq!(equation.display(), "twice()");
    popover.popup();
    drained();
    let shown = rows(&list);
    button_of(&shown[0], "Edit").emit_clicked();
    drained();
    assert_eq!(equation.display(), "twice(x)=x\u{d7}2@doubles");
    popover.popup();
    drained();
    let shown = rows(&list);
    let delete = button_of(&shown[0], "Delete");
    delete.emit_clicked();
    drained();
    assert_eq!(rows(&list), Vec::<gtk::ListBoxRow>::new());
    delete.emit_clicked();
    drained();
    assert_eq!(rows(&list), Vec::<gtk::ListBoxRow>::new());
    assert!(!list.is_visible());
    popover.popdown();
    window.destroy();
}

/// A kind of built-in functions opens its page, whose first row goes back
/// and whose others insert their function.
pub(crate) fn built_in() {
    let window = window(View::Basic);
    let equation = on(&window).equation();
    let popover: FunctionPopover = popover(&window, "calc_function_button");
    popover.popup();
    drained();
    let stack: gtk::Stack = part(&popover, "stack");
    let kinds: gtk::ListBox = part(&popover, "built_in_list");
    let first = rows(&kinds)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no kind"));
    kinds.emit_by_name::<()>("row-activated", &[&first]);
    drained();
    let page = descendants(&stack.visible_child().unwrap_or_else(|| panic!("no page")))
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::ListBox>().ok())
        .unwrap_or_else(|| panic!("no page of functions"));
    let functions = rows(&page);
    page.emit_by_name::<()>("row-activated", &[&functions[0]]);
    drained();
    let home = stack
        .pages()
        .item(0)
        .and_downcast::<gtk::StackPage>()
        .map(|page| page.child());
    assert_eq!(stack.visible_child(), home);
    kinds.emit_by_name::<()>("row-activated", &[&first]);
    page.emit_by_name::<()>("row-activated", &[&functions[1]]);
    drained();
    assert!(equation.display().ends_with("()"), "{}", equation.display());
    assert!(!popover.is_visible());
    window.destroy();
}

/// In a language read right to left, a row's text is set to the right.
pub(crate) fn right_to_left() {
    gtk::Widget::set_default_direction(gtk::TextDirection::Rtl);
    let window = window(View::Basic);
    let popover: VariablePopover = popover(&window, "calc_memory_button");
    popover.popup();
    drained();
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

/// A row the lists did not make -- as no row of theirs is -- chooses
/// nothing; a saved row of the history keeps its answer as written when
/// the numbers are written anew.
pub(crate) fn stray_rows() {
    let window = window(View::Basic);
    let equation = on(&window).equation();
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
    drained();
    assert_eq!(equation.display(), "7");
    on(&window)
        .history()
        .add(&HistoryItem::saved(&shown_exactly("6\u{d7}7", "42")));
    window
        .settings()
        .set_boolean(atomos_calculator::settings::keys::SHOW_THOUSANDS, true)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    drained();
    on(&window).history().rewrite(&equation);
    assert_eq!(
        on(&window)
            .history()
            .get(0)
            .map(|calculation| calculation.answer),
        Some("42".to_owned())
    );
    window
        .settings()
        .reset(atomos_calculator::settings::keys::SHOW_THOUSANDS);
    window.destroy();
    drained();
}

/// A popover outside a window closes without a display to focus.
pub(crate) fn closed_alone() {
    let functions = FunctionPopover::new(&Equation::new(&Names::new(
        atomos_calculator_model::equation::Settings::default(),
    )));
    let entry: gtk::Entry = part(&functions, "name_entry");
    let add: gtk::Button = part(&functions, "add_button");
    entry.set_text("alone");
    add.set_sensitive(true);
    entry.emit_activate();
    drained();
    assert!(!functions.is_visible());
}

/// A window of one tab on `worksheet`, presented.
fn window_on(worksheet: Worksheet) -> Window {
    let kept = KeptWindow {
        width: 360,
        height: 616,
        maximised: false,
        selected: 0,
        sheets: vec![worksheet],
    };
    let window = Window::restored(
        &super::registered(),
        &super::fresh_settings(),
        &Session::detached(),
        &kept,
    );
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", super::said(&error)));
    drained();
    window
}

/// Solves `text` in a window's display.
fn solved_text(window: &Window, text: &str) {
    let equation = on(window).equation();
    equation.set_text(text);
    equation.solve();
    solved(&equation);
}

/// A function of a worksheet.
fn function(name: &str, expression: &str, description: &str) -> Definition {
    Definition {
        name: name.to_owned(),
        parameters: vec!["x".to_owned()],
        expression: expression.to_owned(),
        description: description.to_owned(),
        base: 10,
    }
}

/// The names of the functions the worksheet of a window's tab keeps.
fn kept_functions(window: &Window) -> Vec<String> {
    on(window)
        .worksheet()
        .definitions
        .into_iter()
        .map(|definition| definition.name)
        .collect()
}

/// A worksheet's functions are restored whole, in any order: one calling
/// another defined after it, and one whose variable is gone, which is
/// kept as it was written, listed, kept unchanged, and defined once its
/// variable is.
pub(crate) fn functions_resolved() {
    let window = window_on(Worksheet {
        definitions: vec![
            function("area", "sq(x)\u{d7}3", ""),
            function("orphan", "x\u{d7}nowhere", ""),
            function("scaled", "x\u{d7}gone", "by what is gone"),
            function("sq", "x\u{d7}x", ""),
        ],
        ..Worksheet::default()
    });
    let equation = on(&window).equation();
    solved_text(&window, "area(2)");
    assert_eq!(equation.display(), "12");
    let popover: FunctionPopover = popover(&window, "calc_function_button");
    popover.popup();
    drained();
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
    drained();
    popover.popdown();
    assert_eq!(kept_functions(&window), ["area", "scaled", "sq"]);
    let scaled = on(&window)
        .worksheet()
        .definitions
        .into_iter()
        .find(|definition| definition.name == "scaled");
    assert_eq!(
        scaled,
        Some(function("scaled", "x\u{d7}gone", "by what is gone")),
        "a waiting function is kept as it was written"
    );
    solved_text(&window, "extra(x)=x+1");
    assert_eq!(kept_functions(&window), ["area", "extra", "scaled", "sq"]);
    solved_text(&window, "gone=2");
    solved_text(&window, "scaled(3)");
    assert_eq!(equation.display(), "6");
    equation.set_text("5");
    equation.store("first");
    equation.store("second");
    let variables = on(&window).worksheet().variables;
    assert!(variables.contains("first") && variables.contains("second"));
    window.destroy();
    drained();
}

/// Each tab is a workspace of its own: a name defined in one is unknown in
/// another, of the same window or another; a definition that would call
/// itself through another function is refused, and the status says the
/// circle.
pub(crate) fn names_apart() {
    let first = window(View::Basic);
    solved_text(&first, "shared=5");
    solved_text(&first, "twice(x)=2\u{d7}x");
    first.open_tab(&Worksheet::default());
    drained();
    assert_eq!(first.sheets().len(), 2);
    assert_eq!(on(&first).equation().variable_names().len(), 0);
    solved_text(&first, "twice(1)");
    assert_ne!(on(&first).equation().display(), "2");
    let second = window(View::Basic);
    assert_eq!(on(&second).equation().variable_names().len(), 0);
    second.destroy();
    let tab_view = first.tab_view();
    tab_view.set_selected_page(&tab_view.nth_page(0));
    drained();
    solved_text(&first, "twice(shared)");
    assert_eq!(on(&first).equation().display(), "10");
    solved_text(&first, "half(x)=twice(x)\u{f7}4");
    solved_text(&first, "twice(x)=half(x)");
    assert_eq!(
        on(&first).equation().status(),
        "Function \u{201c}twice\u{201d} would call itself: twice \u{2192} half \u{2192} twice"
    );
    assert_eq!(kept_functions(&first), ["half", "twice"]);
    solved_text(&first, "twice(3)");
    assert_eq!(
        on(&first).equation().display(),
        "6",
        "the first twice stays"
    );
    first.destroy();
    drained();
}

/// A row is made from an item of a list of names; an object of another
/// type, which the list does not hold, gets an empty row.
pub(crate) fn rows_of_other_objects() {
    let other: glib::Object = gtk::Label::new(Some("7")).upcast();
    let row = popover::row_of(NameItem::new("x", " = 7", "x=7").upcast_ref(), true, true);
    assert!(descendants(&row).iter().any(|widget| {
        widget
            .downcast_ref::<gtk::Label>()
            .is_some_and(|label| label.text().contains("x = 7"))
    }));
    let empty = popover::row_of(&other, true, true);
    assert!(empty.first_child().is_none());
}
