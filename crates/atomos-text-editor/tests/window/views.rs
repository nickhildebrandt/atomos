// SPDX-License-Identifier: GPL-3.0-or-later

//! The views of a page: the source view's font, zoom, line height, white
//! space, Vim input method, keys, line actions, word selection and
//! scrolling; the overview map on its scheme's background; and the search
//! bar's moves, count, options, replacements and keys.

use std::cell::Cell;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::rc::Rc;

use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::picture;
use atomos_desktop_vocabulary::key::Key;
use atomos_text_editor::document::Document;
use atomos_text_editor::keys;
use atomos_text_editor::messages::shortcuts;
use atomos_text_editor::page::Page;
use atomos_text_editor::page_settings::PageSettings;
use atomos_text_editor::search_bar::{Mode, SearchBar, SearchEntry};
use atomos_text_editor::settings::{DrawSpaces, keys as setting};
use atomos_text_editor::source_map::SourceMap;
use atomos_text_editor::source_view::SourceView;
use atomos_text_editor_model::settings::Source;
use gtk::glib::subclass::types::ObjectSubclassIsExt;
use gtk::prelude::*;
use gtk::subclass::prelude::TextViewImpl;
use sourceview5::prelude::*;

use super::{
    activate, descendants, drained, fresh_settings, page, said, scratch, text_of, until, window,
};

/// The tests of this part.
pub(super) fn view_tests() -> Vec<Test> {
    vec![
        Test::new("the_zoom_moves_the_font_a_point_at_a_time", zoomed),
        Test::new("the_line_height_spaces_the_lines", line_height),
        Test::new("the_white_space_drawn_follows_its_flags", white_space),
        Test::new("vim_s_input_method_comes_and_goes_with_its_keys", vim_input),
        Test::new("ctrl_alt_a_increments_the_number_at_the_cursor", increment),
        Test::new(
            "the_line_actions_select_delete_and_duplicate_lines",
            line_actions,
        ),
        Test::new("a_double_click_selects_a_word_of_its_line_alone", words),
        Test::new(
            "the_view_scrolls_into_its_padding_and_past_its_end",
            padding,
        ),
        Test::new("a_view_jumps_to_its_cursor_once_it_is_shown", jumps),
        Test::new(
            "a_view_put_in_a_window_again_keeps_where_the_reader_is",
            kept_in_place,
        ),
        Test::new(
            "a_context_menu_moves_the_cursor_where_it_is_asked_unless_text_is_selected",
            menu_placed,
        ),
        Test::new("the_map_is_painted_with_its_scheme_s_background", map),
        Test::new(
            "the_search_moves_through_its_matches_and_round",
            search_moves,
        ),
        Test::new("the_search_options_change_what_matches", search_options),
        Test::new("replace_and_replace_all_change_the_matches", replaced),
        Test::new("closing_the_search_scrolls_back_to_the_cursor", jump_back),
        Test::new(
            "a_scheme_without_a_match_style_leaves_the_current_match_uncoloured",
            matchless_scheme,
        ),
        Test::new("the_search_entry_clears_and_counts", search_entry),
        Test::new(
            "a_search_bar_without_its_view_searches_nothing",
            viewless_search,
        ),
        Test::new(
            "an_editorconfig_that_is_no_regular_file_is_passed_over_at_once",
            editorconfig_fifo,
        ),
    ]
}

/// The size of the font the view is drawn in, in Pango's units, once the
/// window has drawn it.
fn drawn_size(window: &impl IsA<gtk::Window>, view: &SourceView) -> f64 {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    f64::from(
        view.pango_context()
            .font_description()
            .map_or(0, |description| description.size()),
    )
}

/// The zoom moves the view's font a point at a time, within one point,
/// labelled as a share of the font and drawn at its size; the same font
/// again keeps the zoom, a new one starts it again.
fn zoomed() {
    let window = window();
    let page = page(&window);
    let view = page.view();
    view.set_property("font", "Monospace 10");
    let zoom = || {
        (
            view.property::<i32>("font-scale"),
            view.property::<String>("zoom-label"),
        )
    };
    assert_eq!(zoom(), (0, "100%".to_owned()));
    let unzoomed = drawn_size(&window, &view);
    assert!(unzoomed > 0.0);
    activate(&page, "page.zoom-in");
    activate(&page, "page.zoom-in");
    assert_eq!(zoom(), (2, "120%".to_owned()));
    assert!((view.property::<f64>("zoom-level") - 1.2).abs() < 1e-9);
    let zoomed = drawn_size(&window, &view) / unzoomed;
    assert!((zoomed - 1.2).abs() < 0.02, "drawn at {zoomed} of its size");
    for _ in 0..3 {
        activate(&page, "page.zoom-out");
    }
    assert_eq!(zoom(), (-1, "90%".to_owned()));
    activate(&page, "page.zoom-one");
    assert_eq!(zoom(), (0, "100%".to_owned()));
    for _ in 0..20 {
        activate(&page, "page.zoom-out");
    }
    assert_eq!(zoom(), (-9, "10%".to_owned()), "never below one point");
    view.set_property("font", "Monospace 10");
    assert_eq!(zoom().0, -9, "the same font keeps the zoom");
    view.set_property("font", "Monospace 12");
    assert_eq!(zoom(), (0, "100%".to_owned()), "a new font starts again");
    assert_eq!(view.property::<String>("font"), "Monospace 12");
    let new = drawn_size(&window, &view) / unzoomed;
    assert!((new - 1.2).abs() < 0.02, "drawn at {new} of the first");

    // The wheel zooms with Ctrl alone, and a touchpad's scroll that ends
    // is smooth again.
    let controllers = view.observe_controllers();
    let scroll = (0..controllers.n_items())
        .filter_map(|index| controllers.item(index))
        .find_map(|item| item.downcast::<gtk::EventControllerScroll>().ok())
        .unwrap_or_else(|| panic!("the view takes no scroll"));
    let smooth = gtk::EventControllerScrollFlags::VERTICAL;
    assert!(!scroll.emit_by_name::<bool>("scroll", &[&0.0_f64, &-1.0_f64]));
    assert_eq!(zoom().0, 0, "the wheel without Ctrl scrolls");
    scroll.emit_by_name::<()>("scroll-begin", &[]);
    assert_eq!(scroll.flags(), smooth, "without Ctrl a scroll stays smooth");
    scroll.set_flags(smooth | gtk::EventControllerScrollFlags::DISCRETE);
    scroll.emit_by_name::<()>("scroll-end", &[]);
    assert_eq!(scroll.flags(), smooth);
    window.destroy();
}

/// The line height of the preferences is the view's, and spaces its lines.
fn line_height() {
    let settings = fresh_settings();
    let window = window();
    let view = page(&window).view();
    let height = || view.line_yrange(&view.buffer().start_iter()).1;
    settings
        .set_double(setting::LINE_HEIGHT, 1.0)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!((view.property::<f64>("line-height") - 1.0).abs() < f64::EPSILON);
    until("the single line height drawn", || height() > 0);
    drained();
    let single = height();
    settings
        .set_double(setting::LINE_HEIGHT, 2.0)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!((view.property::<f64>("line-height") - 2.0).abs() < f64::EPSILON);
    until("the double line height drawn", || {
        height() >= single * 3 / 2
    });
    fresh_settings();
    window.destroy();
}

/// The white space the view draws, by location, for the flags of
/// `draw-spaces`.
fn drawn_spaces(view: &SourceView) -> [sourceview5::SpaceTypeFlags; 3] {
    let drawer = view.space_drawer();
    [
        sourceview5::SpaceLocationFlags::LEADING,
        sourceview5::SpaceLocationFlags::INSIDE_TEXT,
        sourceview5::SpaceLocationFlags::TRAILING,
    ]
    .map(|location| drawer.types_for_locations(location))
}

/// The flags of `draw-spaces` choose the white space drawn and where: kinds
/// without a place are drawn everywhere, line ends at every place, a place
/// without a kind draws nothing, and no flag turns the drawing off.
fn white_space() {
    use sourceview5::SpaceTypeFlags as Kind;
    let settings = fresh_settings();
    let window = window();
    let view = page(&window).view();
    let set = |flags: DrawSpaces| {
        settings
            .set_flags(setting::DRAW_SPACES, flags.bits())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(view.property::<DrawSpaces>("draw-spaces"), flags);
    };
    set(DrawSpaces::SPACE | DrawSpaces::TAB);
    assert!(view.space_drawer().enables_matrix());
    assert_eq!(drawn_spaces(&view), [Kind::SPACE | Kind::TAB; 3]);
    set(DrawSpaces::NEWLINE | DrawSpaces::NBSP | DrawSpaces::LEADING | DrawSpaces::TRAILING);
    assert_eq!(
        drawn_spaces(&view),
        [
            Kind::NEWLINE | Kind::NBSP,
            Kind::NEWLINE,
            Kind::NEWLINE | Kind::NBSP
        ]
    );
    set(DrawSpaces::TEXT);
    assert!(view.space_drawer().enables_matrix());
    assert_eq!(drawn_spaces(&view), [Kind::NONE; 3]);
    set(DrawSpaces::empty());
    assert!(!view.space_drawer().enables_matrix());
    fresh_settings();
    window.destroy();
}

/// The texts of Vim's command bar and command as the view tells them.
fn command_texts(view: &SourceView) -> (String, String) {
    (
        view.property::<String>("command-bar-text"),
        view.property::<String>("command-text"),
    )
}

/// The view's own key controller, which acts before `GtkTextView`'s keys.
fn key_controller(view: &SourceView) -> gtk::EventControllerKey {
    let controllers = view.observe_controllers();
    (0..controllers.n_items())
        .filter_map(|index| controllers.item(index))
        .filter_map(|item| item.downcast::<gtk::EventControllerKey>().ok())
        .find(|keys| {
            keys.propagation_phase() == gtk::PropagationPhase::Capture
                && keys.im_context().is_none()
        })
        .unwrap_or_else(|| panic!("the view has no key controller of its own"))
}

/// Presses `key` with `modifiers` on the view's own key controller; whether
/// it took the key.
fn key_pressed(view: &SourceView, key: gtk::gdk::Key, modifiers: gtk::gdk::ModifierType) -> bool {
    key_controller(view).emit_by_name::<bool>("key-pressed", &[&key, &0_u32, &modifiers])
}

/// Vim's keys make the view's input method, whose command texts the view
/// tells, and take `Ctrl+Shift+A`; the same keys again change nothing;
/// leaving them removes the method and Vim's replace mode, and a view
/// disposed lets go of it.
fn vim_input() {
    let ctrl_shift = gtk::gdk::ModifierType::CONTROL_MASK | gtk::gdk::ModifierType::SHIFT_MASK;
    let settings = fresh_settings();
    let window = window();
    let page = page(&window);
    let view = page.view();
    assert!(page.vim().is_none());
    assert_eq!(command_texts(&view), (String::new(), String::new()));
    let told = Rc::new(Cell::new(0_u32));
    let counter = told.clone();
    view.connect_notify_local(Some("command-bar-text"), move |_, _| {
        counter.set(counter.get() + 1);
    });
    settings
        .set_string(setting::KEYBINDINGS, "vim")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("Vim's input method", || page.vim().is_some());
    let context = page.vim().unwrap_or_else(|| panic!("no Vim input method"));
    assert_eq!(
        command_texts(&view),
        (
            context.command_bar_text().to_string(),
            context.command_text().to_string()
        )
    );
    assert_eq!(told.get(), 1);
    view.set_property("vim", true);
    assert_eq!(page.vim(), Some(context), "the same keys keep the method");
    assert_eq!(told.get(), 1);
    page.document().set_text("x 41 y");
    assert!(
        !key_pressed(&view, gtk::gdk::Key::A, ctrl_shift),
        "Ctrl+Shift+A is Vim's"
    );
    assert_eq!(text_of(&page.document()), "x 41 y");
    view.set_overwrite(true);
    fresh_settings();
    until("Vim's input method gone", || page.vim().is_none());
    assert!(
        !view.property::<bool>("overwrite"),
        "Vim's replace mode is left"
    );
    assert_eq!(told.get(), 2);
    assert_eq!(command_texts(&view), (String::new(), String::new()));
    page.document().set_modified(false);
    window.destroy();

    // A view that goes lets go of its input method, which outlives it.
    let alone: SourceView = glib::Object::new();
    alone.set_property("vim", true);
    let method = alone.vim();
    assert!(method.is_some());
    let gone = alone.downgrade();
    drop(alone);
    assert!(gone.upgrade().is_none(), "the input method holds the view");
    drop(method);
    settings.reset(setting::KEYBINDINGS);
}

/// `Ctrl+Alt+A` increments the number at the cursor of an editable view:
/// each key the table writes for it, read as GTK reads it, its letter in
/// either case; other keys -- `Shift+Ctrl+A`, the view's Select None, among
/// them -- and a view that cannot be edited, leave it to the view.
fn increment() {
    let ctrl_shift = gtk::gdk::ModifierType::CONTROL_MASK | gtk::gdk::ModifierType::SHIFT_MASK;
    let ctrl_alt = gtk::gdk::ModifierType::CONTROL_MASK | gtk::gdk::ModifierType::ALT_MASK;
    let window = window();
    let page = page(&window);
    let view = page.view();
    let document = page.document();
    document.set_text("x 41 y");
    document.place_cursor(&document.iter_at_offset(3));
    let written: Vec<Key> = keys::TABLE
        .iter()
        .filter(|row| row.title == shortcuts::INCREMENT)
        .flat_map(|row| row.keys.iter().copied())
        .collect();
    assert_eq!(written, vec![Key::named("a").control().alt()]);
    let mut number = 41;
    for key in written {
        let (keyval, modifiers) = gtk::accelerator_parse(key.to_string())
            .unwrap_or_else(|| panic!("{key} is no accelerator"));
        for pressed in [keyval, keyval.to_upper()] {
            assert!(key_pressed(&view, pressed, modifiers), "{key}");
            number += 1;
            assert_eq!(text_of(&document), format!("x {number} y"));
        }
    }
    // Shift+Ctrl+A is the view's own Select None (R23.9), Ctrl+A its
    // Select All: the increment takes neither.
    assert!(!key_pressed(&view, gtk::gdk::Key::a, ctrl_shift));
    assert!(!key_pressed(
        &view,
        gtk::gdk::Key::a,
        gtk::gdk::ModifierType::CONTROL_MASK
    ));
    view.set_editable(false);
    assert!(!key_pressed(&view, gtk::gdk::Key::a, ctrl_alt));
    view.set_editable(true);
    assert_eq!(text_of(&document), "x 43 y");
    document.set_modified(false);
    window.destroy();
}

/// The selection's bounds as character offsets.
fn selection_of(document: &Document) -> Option<(i32, i32)> {
    document
        .selection_bounds()
        .map(|(start, end)| (start.offset(), end.offset()))
}

/// The cursor's character offset.
fn cursor(document: &Document) -> i32 {
    document.iter_at_mark(&document.get_insert()).offset()
}

/// The text on the primary selection.
fn primary(view: &SourceView) -> Option<String> {
    view.primary_clipboard()
        .content()
        .and_then(|content| content.value(glib::Type::STRING).ok())
        .and_then(|value| value.get::<String>().ok())
}

/// Sets `text` with the cursor at `offset`, nothing selected.
fn placed(document: &Document, text: &str, offset: i32) {
    document.set_text(text);
    document.place_cursor(&document.iter_at_offset(offset));
}

/// Selecting a line takes it whole, then one more; deleting lines puts
/// them on the primary selection and the cursor on the next line's text;
/// duplicating copies the lines of the selection, or the cursor's line,
/// below them.
fn line_actions() {
    let window = window();
    let page = page(&window);
    let view = page.view();
    let document = page.document();
    let act = |action: &str| activate(&view, action);

    placed(&document, "one\ntwo\nthree", 5);
    act("buffer.select-line");
    assert_eq!(selection_of(&document), Some((4, 8)), "the cursor's line");
    act("buffer.select-line");
    assert_eq!(selection_of(&document), Some((4, 13)), "and the next");
    document.select_range(&document.iter_at_offset(0), &document.iter_at_offset(4));
    act("buffer.select-line");
    assert_eq!(
        selection_of(&document),
        Some((0, 8)),
        "whole lines and one more"
    );
    document.select_range(&document.iter_at_offset(4), &document.iter_at_offset(6));
    act("buffer.select-line");
    assert_eq!(
        selection_of(&document),
        Some((4, 8)),
        "a part widened to its line"
    );
    placed(&document, "one\ntwo\nthree", 7);
    act("buffer.select-line");
    assert_eq!(selection_of(&document), Some((4, 8)), "from the line's end");

    placed(&document, "one\n  two\nthree", 1);
    act("buffer.delete-line");
    assert_eq!(text_of(&document), "  two\nthree");
    assert_eq!(cursor(&document), 2, "on the next line's text");
    assert_eq!(primary(&view).as_deref(), Some("one\n"));
    placed(&document, "a\nb", 2);
    act("buffer.delete-line");
    assert_eq!(text_of(&document), "a", "the last line and its line end");
    assert_eq!(primary(&view).as_deref(), Some("\nb"));
    placed(&document, "x\n  ", 0);
    act("buffer.delete-line");
    assert_eq!(text_of(&document), "  ");
    assert_eq!(cursor(&document), 2, "past blanks to the end");

    placed(&document, "ab cd", 0);
    document.select_range(&document.iter_at_offset(0), &document.iter_at_offset(2));
    act("buffer.duplicate-line");
    assert_eq!(
        text_of(&document),
        "ab cd\nab cd",
        "the selection's whole line"
    );
    assert_eq!(selection_of(&document), Some((6, 8)), "the copy selected");
    placed(&document, "ab cd", 1);
    act("buffer.duplicate-line");
    assert_eq!(text_of(&document), "ab cd\nab cd");
    placed(&document, "ab cd", 5);
    act("buffer.duplicate-line");
    assert_eq!(text_of(&document), "ab cd\nab cd", "from the line's end");
    document.set_modified(false);
    window.destroy();
}

/// The bounds a double click at `offset` selects, by `granularity`.
fn extended(view: &SourceView, granularity: gtk::TextExtendSelection, offset: i32) -> (i32, i32) {
    let location = view.buffer().iter_at_offset(offset);
    let (mut start, mut end) = (location, location);
    let handled =
        TextViewImpl::extend_selection(view.imp(), granularity, &location, &mut start, &mut end);
    assert_eq!(
        handled,
        glib::ControlFlow::Continue,
        "the selection is extended"
    );
    (start.offset(), end.offset())
}

/// A double click selects the word of its line around it, from at most a
/// reach of characters on each side; a triple click its line, as GTK does.
fn words() {
    let window = window();
    let page = page(&window);
    let view = page.view();
    let document = page.document();
    document.set_text("first line\nlet some_name2 = 4;\nlast");
    assert_eq!(
        extended(&view, gtk::TextExtendSelection::Word, 17),
        (15, 25)
    );
    assert_eq!(
        extended(&view, gtk::TextExtendSelection::Line, 17),
        (11, 30)
    );
    assert_eq!(
        extended(&view, gtk::TextExtendSelection::Word, 30),
        (29, 30),
        "at the line's end, the punctuation before it"
    );
    let reach = atomos_text_editor::source_view::WORD_REACH;
    document.set_text(&"a".repeat(10_000));
    assert_eq!(
        extended(&view, gtk::TextExtendSelection::Word, 5000),
        (5000 - reach, 5000 + reach)
    );
    document.set_modified(false);
    window.destroy();
}

/// A move to the first line or a line's start scrolls into the view's
/// padding, once for a run of moves, and a move elsewhere does not; the
/// view may be scrolled three quarters of its height past its last line,
/// set once for a run of allocations.
fn padding() {
    let window = window();
    let page = page(&window);
    let view = page.view();
    let document = page.document();
    let overscroll = |view: &SourceView| {
        let height = f64::from(view.visible_rect().height()) * 0.75;
        format!("{height:.0}").parse::<i32>().unwrap_or(-1)
    };
    until("the overscroll", || {
        (view.bottom_margin() - overscroll(&view)).abs() <= 1
    });
    let (width, height) = (view.width(), view.height());
    view.allocate(width, height - 1, -1, None);
    view.allocate(width, height, -1, None);
    view.queue_resize();
    until("the overscroll again", || {
        (view.bottom_margin() - overscroll(&view)).abs() <= 1
    });

    document.set_text(&"    indented line\n".repeat(300));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (Some(vertical), Some(horizontal)) = (view.vadjustment(), view.hadjustment()) else {
        panic!("the view is not scrolled");
    };
    document.place_cursor(&document.end_iter());
    view.jump_to_insert();
    until("the end in sight", || vertical.value() > 100.0);
    view.emit_move_cursor(gtk::MovementStep::BufferEnds, -1, false);
    view.emit_move_cursor(gtk::MovementStep::BufferEnds, -1, false);
    assert_eq!(cursor(&document), 0);
    until("the padding above the first line", || {
        (vertical.value() - vertical.lower()).abs() < f64::EPSILON
            && (horizontal.value() - horizontal.lower()).abs() < f64::EPSILON
    });
    document.place_cursor(
        &document
            .iter_at_line_offset(200, 6)
            .unwrap_or_else(|| panic!("no line 200")),
    );
    view.jump_to_insert();
    until("line 200 in sight", || vertical.value() > 100.0);
    view.emit_move_cursor(gtk::MovementStep::VisualPositions, 1, false);
    drained();
    assert!(
        vertical.value() > 100.0,
        "a move within the text stays there"
    );
    document.set_modified(false);
    window.destroy();
}

/// A view jumps to its cursor once it is in a window, once for being put in
/// twice; a view that goes before its scroll into the padding drops it.
fn jumps() {
    let view: SourceView = glib::Object::new();
    let buffer = view.buffer();
    buffer.set_text(&"line\n".repeat(300));
    buffer.place_cursor(&buffer.end_iter());
    let scroller = gtk::ScrolledWindow::new();
    let holder = gtk::Window::new();
    holder.set_default_size(300, 200);
    holder.set_child(Some(&scroller));
    scroller.set_child(Some(&view));
    scroller.set_child(None::<&gtk::Widget>);
    scroller.set_child(Some(&view));
    picture::presented(&holder).unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the jump to the cursor", || {
        view.vadjustment()
            .is_some_and(|vertical| vertical.value() > 100.0)
    });
    holder.destroy();

    let alone: SourceView = glib::Object::new();
    alone.buffer().set_text("a\nb");
    alone.emit_move_cursor(gtk::MovementStep::BufferEnds, 1, false);
    assert_eq!(
        alone
            .buffer()
            .iter_at_mark(&alone.buffer().get_insert())
            .offset(),
        3
    );
    let gone = alone.downgrade();
    drop(alone);
    assert!(
        gone.upgrade().is_none(),
        "the view went with its scroll pending"
    );
    drained();
}

/// A view taken out of its window and put in again -- as the window's
/// layout moves it at a breakpoint -- stays where the reader scrolled it:
/// the jump to the cursor is its first window's alone.
fn kept_in_place() {
    let view: SourceView = glib::Object::new();
    let buffer = view.buffer();
    buffer.set_text(&"line\n".repeat(300));
    buffer.place_cursor(&buffer.start_iter());
    let scroller = gtk::ScrolledWindow::new();
    scroller.set_child(Some(&view));
    let holder = gtk::Window::new();
    holder.set_default_size(300, 200);
    holder.set_child(Some(&scroller));
    picture::presented(&holder).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let Some(vertical) = view.vadjustment() else {
        panic!("the view has no vertical adjustment");
    };
    vertical.set_value(1000.0);
    drained();
    holder.set_child(None::<&gtk::Widget>);
    holder.set_child(Some(&scroller));
    picture::presented(&holder).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(
        (vertical.value() - 1000.0).abs() < 1.0,
        "the view was scrolled to {}, not left where the reader was",
        vertical.value()
    );
    holder.destroy();
}

/// A context menu asked for over the text moves the cursor to where it
/// was asked, so that the menu acts there; where text is selected, the
/// selection stays.
fn menu_placed() {
    let window = window();
    let page = page(&window);
    let document = page.document();
    let view = page.view();
    placed(&document, "alpha beta\ngamma delta\n", 0);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    // The middle of the character at `offset`, in the view's coordinates.
    let middle = |offset: i32| {
        let area = view.iter_location(&document.iter_at_offset(offset));
        let (x, y) = view.buffer_to_window_coords(gtk::TextWindowType::Widget, area.x(), area.y());
        (
            f64::from(x) + f64::from(area.width()) / 2.0,
            f64::from(y) + f64::from(area.height()) / 2.0,
        )
    };
    // The view's own press of the secondary button, which opens the
    // context menu.
    let controllers = view.observe_controllers();
    let click = (0..controllers.n_items())
        .filter_map(|index| controllers.item(index))
        .filter_map(|item| item.downcast::<gtk::GestureClick>().ok())
        .find(|click| click.button() == gtk::gdk::BUTTON_SECONDARY)
        .unwrap_or_else(|| panic!("the view takes no press of the secondary button"));
    // The "m" of "gamma": a second press of the button, which opens no
    // menu, moves nothing; the first does.
    let (x, y) = middle(13);
    click.emit_by_name::<()>("pressed", &[&2_i32, &x, &y]);
    assert_eq!(cursor(&document), 0);
    click.emit_by_name::<()>("pressed", &[&1_i32, &x, &y]);
    assert_eq!(cursor(&document), 13);
    assert!(!document.has_selection());
    // Below the text, in the view's margin, there is no character to move
    // to: the cursor stays.
    view.place_for_menu(x, f64::from(view.height() - 2));
    assert_eq!(cursor(&document), 13, "the cursor moved to no character");
    document.select_range(&document.iter_at_offset(0), &document.iter_at_offset(5));
    let (x, y) = middle(17);
    view.place_for_menu(x, y);
    assert_eq!(
        document
            .selection_bounds()
            .map(|(start, end)| (start.offset(), end.offset())),
        Some((0, 5)),
        "the selection was lost"
    );
    document.set_modified(false);
    window.destroy();
}

/// The colour of the pixel at (2, 2) of `widget` as drawn: red, green,
/// blue and alpha; none where it draws nothing.
fn corner(widget: &impl IsA<gtk::Widget>) -> Option<[u8; 4]> {
    if let Some(window) = widget.root().and_downcast::<gtk::Window>() {
        picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let texture = picture::rendered(widget).ok()?;
    let width = usize::try_from(texture.width()).unwrap_or(0);
    let height = usize::try_from(texture.height()).unwrap_or(0);
    let mut pixels = vec![0_u8; width * height * 4];
    texture.download(&mut pixels, width * 4);
    let at = (2 * width + 2) * 4;
    // Cairo's order on a little-endian machine: blue, green, red, alpha.
    Some([pixels[at + 2], pixels[at + 1], pixels[at], pixels[at + 3]])
}

/// Style schemes of the test's own, in a scratch directory the style
/// manager searches while they live. Dropped, they leave the search path as
/// it was, a failed test's as well: the window tests share one process.
struct OwnSchemes {
    /// Where the schemes are written.
    directory: tempfile::TempDir,
    /// The search path before.
    searched: Vec<String>,
}

impl OwnSchemes {
    /// An empty directory of schemes, searched from now on.
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{}", said(&error)));
        let manager = sourceview5::StyleSchemeManager::default();
        let searched = manager
            .search_path()
            .iter()
            .map(ToString::to_string)
            .collect();
        manager.append_search_path(&directory.path().to_string_lossy());
        Self {
            directory,
            searched,
        }
    }

    /// The scheme `id`, of `styles`, written into the directory.
    fn scheme(&self, id: &str, styles: &str) -> sourceview5::StyleScheme {
        std::fs::write(
            self.directory.path().join(format!("{id}.xml")),
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <style-scheme id=\"{id}\" name=\"{id}\" version=\"1.0\">\n{styles}\n</style-scheme>\n"
            ),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        let manager = sourceview5::StyleSchemeManager::default();
        manager.force_rescan();
        manager
            .scheme(id)
            .unwrap_or_else(|| panic!("the scheme {id} is not found"))
    }
}

impl Drop for OwnSchemes {
    fn drop(&mut self) {
        let manager = sourceview5::StyleSchemeManager::default();
        let paths: Vec<&str> = self.searched.iter().map(String::as_str).collect();
        manager.set_search_path(&paths);
        manager.force_rescan();
    }
}

/// The log domain of GtkSourceView's messages.
const SOURCE_VIEW: &str = "GtkSourceView";

/// GtkSourceView's warnings, caught while this lives in place of being
/// logged. Dropped, they are logged again, a failed test's as well: the
/// window tests share one process.
struct CaughtWarnings {
    /// The warnings caught.
    caught: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    /// The handler catching them, until the drop.
    handler: Option<glib::LogHandlerId>,
}

impl CaughtWarnings {
    /// Catches from now on.
    fn new() -> Self {
        let caught = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let heard = caught.clone();
        let handler = glib::log_set_handler(
            Some(SOURCE_VIEW),
            glib::LogLevels::LEVEL_WARNING,
            false,
            false,
            move |_, _, message| {
                heard
                    .lock()
                    .unwrap_or_else(|error| panic!("{}", said(&error)))
                    .push(message.to_owned());
            },
        );
        Self {
            caught,
            handler: Some(handler),
        }
    }

    /// The warnings caught so far.
    fn caught(&self) -> Vec<String> {
        self.caught
            .lock()
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .clone()
    }
}

impl Drop for CaughtWarnings {
    fn drop(&mut self) {
        if let Some(handler) = self.handler.take() {
            glib::log_remove_handler(Some(SOURCE_VIEW), handler);
        }
    }
}

/// The topmost tag of the current match.
#[derive(Debug, PartialEq, Eq)]
enum Topmost {
    /// The search bar's own, and the background it gives, written as CSS,
    /// where it gives one.
    Bar(Option<String>),
    /// None, or one the other match wears as well: not the bar's.
    NotTheBar,
}

/// The topmost tag of the current match at `current`. The bar's tag is on
/// no other match (at `other`), where GtkSourceView's own match tag is as
/// well.
fn current_match_top(document: &Document, current: i32, other: i32) -> Topmost {
    let elsewhere = document.iter_at_offset(other).tags();
    document
        .iter_at_offset(current)
        .tags()
        .last()
        .filter(|tag| !elsewhere.contains(tag))
        .map_or(Topmost::NotTheBar, |tag| {
            Topmost::Bar(tag.background_rgba().map(|colour| colour.to_string()))
        })
}

/// The map shows the page's view on the background of the text's scheme,
/// follows a new view and its new buffer, and paints nothing of its own
/// where the scheme sets no text background or there is no scheme or view.
fn map() {
    let settings = fresh_settings();
    settings
        .set_boolean(setting::SHOW_MAP, true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    let page = page(&window);
    let document = page.document();
    let map = descendants(page.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<SourceMap>().ok())
        .unwrap_or_else(|| panic!("the page has no map"));
    let shown = || map.property::<Option<sourceview5::View>>("view");
    assert_eq!(shown(), Some(page.view().upcast()));
    until("the map shown", || map.is_mapped() && map.width() > 0);
    document.set_text("fn main() {}\n");
    document.set_style_scheme(
        sourceview5::StyleSchemeManager::default()
            .scheme("Adwaita-dark")
            .as_ref(),
    );
    let painted = Some([0x1D, 0x1D, 0x20, 0xFF]);
    assert_eq!(corner(&map), painted);

    let manager = sourceview5::StyleSchemeManager::default();
    let schemes = OwnSchemes::new();
    let unpainted = schemes.scheme(
        "views-unpainted",
        "<style name=\"text\" foreground=\"#000000\"/>",
    );
    let textless = schemes.scheme(
        "views-textless",
        "<style name=\"def:comment\" foreground=\"#000000\"/>",
    );
    for scheme in [Some(&unpainted), Some(&textless), None] {
        document.set_style_scheme(scheme);
        assert_ne!(
            corner(&map),
            painted,
            "{:?}",
            scheme.map(sourceview5::StyleScheme::id)
        );
    }
    drop(schemes);

    let other: SourceView = glib::Object::new();
    let first = sourceview5::Buffer::new(None);
    other.set_buffer(Some(&first));
    map.set_property("view", &other);
    assert_eq!(shown(), Some(other.clone().upcast()));
    let dark = sourceview5::Buffer::new(None);
    dark.set_style_scheme(manager.scheme("classic-dark").as_ref());
    other.set_buffer(Some(&dark));
    first.set_style_scheme(manager.scheme("Adwaita-dark").as_ref());
    assert_eq!(
        corner(&map),
        Some([0x10, 0x10, 0x10, 0xFF]),
        "the new buffer's"
    );
    map.set_property("view", &other);
    assert_eq!(shown(), Some(other.clone().upcast()), "the same view kept");
    map.set_property("view", None::<&sourceview5::View>);
    assert_eq!(shown(), None);
    assert_ne!(corner(&map), Some([0x10, 0x10, 0x10, 0xFF]));
    map.set_property("view", page.view());
    page.document()
        .set_style_scheme(manager.scheme("Adwaita-dark").as_ref());
    assert_eq!(corner(&map), painted);
    document.set_modified(false);
    fresh_settings();
    window.destroy();

    // A map that goes is let go of, though the view it showed stays.
    let watching: SourceMap = glib::Object::builder().property("view", &other).build();
    assert_eq!(
        watching.property::<Option<sourceview5::View>>("view"),
        Some(other.clone().upcast())
    );
    let gone = watching.downgrade();
    drop(watching);
    assert!(gone.upgrade().is_none(), "the view holds its map");
}

/// The page's search bar.
fn search_bar(page: &Page) -> SearchBar {
    descendants(page.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<SearchBar>().ok())
        .unwrap_or_else(|| panic!("the page has no search bar"))
}

/// The bar's search entry.
fn search_entry_of(bar: &SearchBar) -> SearchEntry {
    descendants(bar.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<SearchEntry>().ok())
        .unwrap_or_else(|| panic!("the bar has no search entry"))
}

/// The entry's text box.
fn text_box(entry: &SearchEntry) -> gtk::Text {
    descendants(entry.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::Text>().ok())
        .unwrap_or_else(|| panic!("the entry has no text box"))
}

/// What the entry says of the matches: "2 of 5".
fn count(entry: &SearchEntry) -> String {
    let entry: &gtk::Widget = entry.upcast_ref();
    descendants(entry)
        .into_iter()
        .filter(|widget| widget.parent().as_ref() == Some(entry))
        .find_map(|widget| widget.downcast::<gtk::Label>().ok())
        .unwrap_or_else(|| panic!("the entry has no count"))
        .label()
        .to_string()
}

/// The bar's replacement entry.
fn replace_entry(bar: &SearchBar) -> gtk::Entry {
    descendants(bar.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::Entry>().ok())
        .unwrap_or_else(|| panic!("the bar has no replacement entry"))
}

/// Whether the page shows the bar.
fn bar_shown(bar: &SearchBar) -> bool {
    bar.ancestor(gtk::Revealer::static_type())
        .and_downcast::<gtk::Revealer>()
        .is_some_and(|revealer| revealer.reveals_child())
}

/// Activates a move of the bar's, hiding the bar after where `hide`.
fn step(bar: &SearchBar, action: &str, hide: bool) {
    WidgetExt::activate_action(bar, action, Some(&hide.to_variant()))
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
}

/// The bar moves to the next and the previous match, round the ends, as
/// its buttons and keys ask, a move asked before the count waiting for it;
/// Enter on a match closes the bar, elsewhere moves on and closes it;
/// Escape returns to where the search began; a selection becomes the text
/// searched for, unless it is a match already.
fn search_moves() {
    let window = window();
    let page = page(&window);
    let document = page.document();
    placed(&document, "beta alpha beta\nbeta", 0);
    activate(&page, "page.begin-search");
    let bar = search_bar(&page);
    let entry = search_entry_of(&bar);
    assert!(bar_shown(&bar));
    assert_eq!(bar.mode(), Mode::Search);
    entry.set_text("beta");
    until("the count", || count(&entry) == "0 of 3");
    assert!(bar.can_move() && bar.can_replace_all() && !bar.can_replace());
    for (action, bounds, said_count) in [
        ("search.move-next", (0, 4), "1 of 3"),
        ("search.move-next", (11, 15), "2 of 3"),
        ("search.move-next", (16, 20), "3 of 3"),
        ("search.move-next", (0, 4), "1 of 3"),
        ("search.move-previous", (16, 20), "3 of 3"),
        ("search.move-previous", (11, 15), "2 of 3"),
    ] {
        step(&bar, action, false);
        until(said_count, || {
            selection_of(&document) == Some(bounds) && count(&entry) == said_count
        });
    }
    assert!(bar.can_replace());

    document.select_range(&document.iter_at_offset(5), &document.iter_at_offset(10));
    page.begin_search(false);
    assert_eq!(entry.text(), "alpha", "a selection not a match is taken");
    until("the count", || count(&entry) == "1 of 1");
    entry.set_text("beta");
    until("the count", || count(&entry) == "0 of 3");
    document.select_range(&document.iter_at_offset(0), &document.iter_at_offset(4));
    until("the match", || count(&entry) == "1 of 3");
    document.select_range(&document.iter_at_offset(0), &document.iter_at_offset(2));
    page.begin_search(false);
    assert_eq!(entry.text(), "be");
    entry.set_text("beta");
    document.select_range(&document.iter_at_offset(11), &document.iter_at_offset(15));
    until("the match", || count(&entry) == "2 of 3");
    page.begin_search(false);
    assert_eq!(entry.text(), "beta", "a match keeps the text");

    text_box(&entry).emit_by_name::<()>("activate", &[]);
    until("the bar closed", || !bar_shown(&bar));
    assert_eq!(selection_of(&document), Some((11, 15)), "Enter on a match");

    document.place_cursor(&document.iter_at_offset(6));
    page.begin_search(false);
    until("the count", || count(&entry) == "0 of 3");
    activate(&bar, "search.activate");
    until("the bar closed", || !bar_shown(&bar));
    assert_eq!(selection_of(&document), Some((11, 15)), "Enter elsewhere");

    document.place_cursor(&document.iter_at_offset(6));
    page.begin_search(false);
    entry.set_text("alpha");
    bar.move_next(false);
    until("the waiting move", || {
        selection_of(&document) == Some((5, 10))
    });
    entry.set_text("beta");
    until("the count", || count(&entry) == "0 of 3");
    step(&bar, "search.move-next", true);
    until("the bar closed", || !bar_shown(&bar));
    assert_eq!(selection_of(&document), Some((11, 15)));

    document.place_cursor(&document.iter_at_offset(6));
    page.begin_search(false);
    until("the count", || count(&entry) == "0 of 3");
    step(&bar, "search.move-next", false);
    step(&bar, "search.move-next", false);
    until("the moves", || selection_of(&document) == Some((16, 20)));
    activate(&bar, "search.cancel");
    until("the bar closed", || !bar_shown(&bar));
    assert_eq!(selection_of(&document), None, "Escape returns");
    assert_eq!(cursor(&document), 6);
    document.set_modified(false);
    window.destroy();
}

/// The options of the bar's menu: matching case, whole words, and regular
/// expressions, a selection escaped for one; an expression that does not
/// compile, and a text without a match, are said as "0 of 0" and marked.
fn search_options() {
    let window = window();
    let page = page(&window);
    let document = page.document();
    placed(&document, "Beta beta.x betax b.ta", 0);
    page.begin_search(false);
    let bar = search_bar(&page);
    let entry = search_entry_of(&bar);
    let option = |name: &str| activate(&bar, &format!("search-options.{name}"));
    let marked = || entry.has_css_class("error");
    entry.set_text("beta");
    until("the count", || count(&entry) == "0 of 3");
    option("case-sensitive");
    until("matching case", || count(&entry) == "0 of 2");
    option("match-whole-word");
    until("whole words", || count(&entry) == "0 of 1");
    option("case-sensitive");
    option("match-whole-word");
    option("regex");
    entry.set_text("b.ta");
    until("the expression", || count(&entry) == "0 of 4");
    assert!(!marked());
    entry.set_text("(");
    until("the expression refused", || {
        count(&entry) == "0 of 0" && marked()
    });
    entry.set_text("b.ta");
    until("the expression again", || {
        count(&entry) == "0 of 4" && !marked()
    });

    page.hide_search();
    document.select_range(&document.iter_at_offset(18), &document.iter_at_offset(22));
    page.begin_search(false);
    assert_eq!(entry.text(), "b\\.ta", "escaped for an expression");
    until("the count", || count(&entry) == "1 of 1");
    option("regex");
    entry.set_text("zzz");
    bar.move_next(false);
    until("no match", || count(&entry) == "0 of 0" && marked());
    assert_eq!(
        selection_of(&document),
        Some((18, 22)),
        "a waiting move without a match stays"
    );
    entry.set_text("");
    until("nothing searched", || count(&entry).is_empty() && !marked());
    page.hide_search();
    document.set_modified(false);
    window.destroy();
}

/// Replace takes the selected match and moves to the next, Replace All
/// takes every one; a replacement is unescaped as plain text, read with
/// its references for an expression; one that cannot be made changes
/// nothing, nor does a replacement without a match.
fn replaced() {
    let window = window();
    let page = page(&window);
    let document = page.document();
    placed(&document, "one two one two", 0);
    activate(&page, "page.begin-replace");
    let bar = search_bar(&page);
    let entry = search_entry_of(&bar);
    let replacement = replace_entry(&bar);
    assert_eq!(bar.mode(), Mode::Replace);
    assert!(WidgetExt::is_visible(&replacement));
    entry.set_text("one");
    replacement.set_text("1");
    until("the count", || count(&entry) == "0 of 2");
    bar.replace_one();
    assert_eq!(text_of(&document), "one two one two", "no match selected");
    step(&bar, "search.move-next", false);
    until("the match", || bar.can_replace());
    activate(&bar, "search.replace-one");
    assert_eq!(text_of(&document), "1 two one two");
    until("the next match", || selection_of(&document) == Some((6, 9)));
    until("the match", || bar.can_replace());
    document.place_cursor(&document.start_iter());
    bar.replace_one();
    assert_eq!(text_of(&document), "1 two one two", "the selection is gone");
    activate(&bar, "search.replace-all");
    assert_eq!(text_of(&document), "1 two 1 two");

    entry.set_text("two");
    replacement.set_text("a\\tb");
    until("the count", || count(&entry) == "0 of 2");
    activate(&bar, "search.replace-all");
    assert_eq!(text_of(&document), "1 a\tb 1 a\tb");

    activate(&bar, "search-options.regex");
    entry.set_text("([0-9])");
    replacement.set_text("<\\1>");
    until("the count", || count(&entry) == "0 of 2");
    step(&bar, "search.move-next", false);
    until("the match", || bar.can_replace());
    activate(&bar, "search.replace-one");
    assert_eq!(text_of(&document), "<1> a\tb 1 a\tb");
    replacement.set_text("\\");
    until("the match", || bar.can_replace());
    activate(&bar, "search.replace-one");
    activate(&bar, "search.replace-all");
    assert_eq!(
        text_of(&document),
        "<1> a\tb 1 a\tb",
        "nothing to replace with"
    );
    activate(&bar, "search-options.regex");

    entry.set_text("none");
    until("no match", || count(&entry) == "0 of 0");
    bar.replace_all();
    assert_eq!(text_of(&document), "<1> a\tb 1 a\tb");
    let toggle = descendants(bar.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::ToggleButton>().ok())
        .unwrap_or_else(|| panic!("the bar has no mode button"));
    assert!(toggle.is_active());
    toggle.set_active(false);
    assert_eq!(bar.mode(), Mode::Search);
    assert!(!WidgetExt::is_visible(&replacement));
    page.hide_search();
    document.set_modified(false);
    window.destroy();
}

/// The first match is scrolled to as it is typed, the cursor left where it
/// is; closing the bar scrolls back to the cursor. The match the selection
/// is wears the scheme's match colour, opaque, in the bar's own tag above
/// the others, and the new scheme's after a change.
fn jump_back() {
    let manager = sourceview5::StyleSchemeManager::default();
    let window = window();
    let page = page(&window);
    let document = page.document();
    let view = page.view();
    document.set_style_scheme(manager.scheme("Adwaita").as_ref());
    placed(
        &document,
        &format!("{}needle needle\n", "line\n".repeat(300)),
        0,
    );
    page.begin_search(false);
    let bar = search_bar(&page);
    let entry = search_entry_of(&bar);
    let Some(vertical) = view.vadjustment() else {
        panic!("the view is not scrolled");
    };
    entry.set_text("needle");
    until("the first match in sight", || vertical.value() > 100.0);
    assert_eq!(cursor(&document), 0, "the cursor stays");
    activate(&bar, "search.close");
    until("the cursor in sight again", || vertical.value() < 50.0);
    assert!(!bar_shown(&bar));

    page.begin_search(false);
    step(&bar, "search.move-next", false);
    until("the match", || count(&entry) == "1 of 2");
    let current = || current_match_top(&document, 1500, 1507);
    assert_eq!(
        current(),
        Topmost::Bar(Some("rgb(248,228,92)".to_owned())),
        "Adwaita's yellow"
    );
    document.set_style_scheme(manager.scheme("classic").as_ref());
    until("the match in the new scheme's colour", || {
        current() == Topmost::Bar(Some("rgb(255,255,0)".to_owned()))
    });
    // A match style of no background marks the match with no colour of
    // its own. (A scheme without one GtkSourceView itself warns of.)
    let schemes = OwnSchemes::new();
    let unshaded = schemes.scheme(
        "views-unshaded",
        "<style name=\"search-match\" foreground=\"#000000\"/>",
    );
    document.set_style_scheme(Some(&unshaded));
    until("the match without colour", || {
        current() == Topmost::Bar(None)
    });
    document.set_style_scheme(manager.scheme("Adwaita").as_ref());
    drop(schemes);
    page.hide_search();
    document.set_modified(false);
    window.destroy();
}

/// The warning GtkSourceView gives of a scheme without a match style.
const NO_MATCH_STYLE: &str = "No match style defined nor 'search-match' style available.";

/// A style scheme without a `search-match` style leaves the current match
/// without a colour of its own, in the bar's own tag above the others,
/// where one with it colours the match. GtkSourceView itself warns of such
/// a scheme while it highlights a search: its warnings are caught while the
/// scheme is set, and read.
fn matchless_scheme() {
    let manager = sourceview5::StyleSchemeManager::default();
    let window = window();
    let page = page(&window);
    let document = page.document();
    document.set_style_scheme(manager.scheme("Adwaita").as_ref());
    placed(&document, "needle hay needle\n", 0);
    page.begin_search(false);
    let bar = search_bar(&page);
    let entry = search_entry_of(&bar);
    entry.set_text("needle");
    step(&bar, "search.move-next", false);
    until("the match", || count(&entry) == "1 of 2");
    let current = || current_match_top(&document, 2, 13);
    assert_eq!(
        current(),
        Topmost::Bar(Some("rgb(248,228,92)".to_owned())),
        "Adwaita's yellow"
    );
    let schemes = OwnSchemes::new();
    let warnings = CaughtWarnings::new();
    let matchless = schemes.scheme(
        "views-matchless",
        "<style name=\"text\" foreground=\"#000000\"/>",
    );
    document.set_style_scheme(Some(&matchless));
    until("the match without colour", || {
        current() == Topmost::Bar(None)
    });
    document.set_style_scheme(manager.scheme("Adwaita").as_ref());
    let caught = warnings.caught();
    drop(warnings);
    drop(schemes);
    until("the match in Adwaita's yellow again", || {
        current() == Topmost::Bar(Some("rgb(248,228,92)".to_owned()))
    });
    assert!(
        !caught.is_empty() && caught.iter().all(|warning| warning == NO_MATCH_STYLE),
        "{caught:?}"
    );
    page.hide_search();
    document.set_modified(false);
    window.destroy();
}

/// The entry's clearing icon shows while there is text and clears it; the
/// bar gives its focus to the entry.
fn search_entry() {
    let window = window();
    let page = page(&window);
    page.begin_search(false);
    let bar = search_bar(&page);
    let entry = search_entry_of(&bar);
    let clear = descendants(entry.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Image>().ok())
        .find(|image| image.icon_name().as_deref() == Some("edit-clear-symbolic"))
        .unwrap_or_else(|| panic!("the entry has no clearing icon"));
    assert!(!clear.is_visible());
    entry.set_text("abc");
    assert!(clear.is_visible());
    let controllers = clear.observe_controllers();
    let click = (0..controllers.n_items())
        .filter_map(|index| controllers.item(index))
        .find_map(|item| item.downcast::<gtk::GestureClick>().ok())
        .unwrap_or_else(|| panic!("the clearing icon takes no click"));
    click.emit_by_name::<()>("pressed", &[&1_i32, &0.0_f64, &0.0_f64]);
    assert_eq!(entry.text(), "");
    assert!(!clear.is_visible());
    GtkWindowExt::set_focus(&window, None::<&gtk::Widget>);
    assert!(bar.grab_focus());
    assert_eq!(
        GtkWindowExt::focus(&window),
        Some(text_box(&entry).upcast())
    );
    page.hide_search();
    window.destroy();
}

/// A bar without a view begins no search; a bar whose view goes keeps
/// counting in the buffer it searched, and Escape asks it closed all the
/// same; another view ends the search.
fn viewless_search() {
    let holder = gtk::Window::new();
    let bar = SearchBar::new();
    holder.set_child(Some(&bar));
    picture::presented(&holder).unwrap_or_else(|error| panic!("{}", said(&error)));
    let entry = search_entry_of(&bar);
    bar.begin(Mode::Replace);
    assert_eq!(bar.mode(), Mode::Replace);
    bar.move_next(false);
    activate(&bar, "search.activate");
    assert!(!bar.can_move());
    assert_eq!(count(&entry), "");

    let stopped = Rc::new(Cell::new(0_u32));
    let counter = stopped.clone();
    bar.connect_local("stopped", false, move |_| {
        counter.set(counter.get() + 1);
        None
    });
    let view: SourceView = glib::Object::new();
    // The search follows the buffer weakly, as GtkSourceView's does: the
    // buffer is kept here, where the view would otherwise take it along.
    let buffer = view.buffer();
    buffer.set_text("x y x");
    bar.attach(&view);
    bar.attach(&view);
    bar.begin(Mode::Search);
    entry.set_text("x");
    let gone = view.downgrade();
    drop(view);
    assert!(gone.upgrade().is_none(), "the view is gone");
    until("the count", || count(&entry) == "0 of 2");
    activate(&bar, "search.cancel");
    assert_eq!(stopped.get(), 1);
    let other: SourceView = glib::Object::new();
    bar.attach(&other);
    assert_eq!(count(&entry), "", "the search ended");
    assert!(!bar.can_move());
    holder.destroy();
}

/// The `.editorconfig` files above a document are read where each is a
/// regular file or a link to one: a FIFO of that name, met itself or
/// through a link, is passed over at once rather than waited on for a
/// writer, as are a file that is not UTF-8 and one that cannot be opened.
fn editorconfig_fifo() {
    let scratch = scratch();
    let root = scratch.path();
    let deepest = root.join("a/b/c/d/e");
    std::fs::create_dir_all(&deepest).unwrap_or_else(|error| panic!("{}", said(&error)));
    let write = |path: &Path, text: &[u8]| {
        std::fs::write(path, text).unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    let link = |original: &Path, link: &Path| {
        std::os::unix::fs::symlink(original, link)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    write(
        &root.join(".editorconfig"),
        b"root = true\n[*]\nindent_size = 5\n",
    );
    let fifo = root.join("a/.editorconfig");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        &fifo,
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    link(&fifo, &root.join("a/b/.editorconfig"));
    write(
        &root.join("a/b/c/.editorconfig"),
        b"[*]\ntab_width = 7\n# \xff\n",
    );
    write(&root.join("shared"), b"[*]\ntab_width = 6\n");
    link(&root.join("shared"), &root.join("a/b/c/d/.editorconfig"));
    let closed = deepest.join(".editorconfig");
    write(&closed, b"[*]\ntab_width = 3\n");
    let mode = |mode: u32| {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the file this test wrote, closed to provoke"
        )]
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    mode(0o000);
    let document = Document::for_file(
        &root.join("drafts"),
        &gio::File::for_path(deepest.join("notes.txt")),
    );
    let settings = PageSettings::new(&fresh_settings(), &document);
    until("the regular files read", || {
        settings.property::<u32>("tab-width") == 6 && settings.property::<i32>("indent-width") == 5
    });
    mode(0o600);
    assert_eq!(settings.source("tab-width"), Some(Source::EditorConfig));
    assert_eq!(settings.source("indent-width"), Some(Source::EditorConfig));
}
