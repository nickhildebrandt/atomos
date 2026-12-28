// SPDX-License-Identifier: Apache-2.0

//! The kit's utility pane on a headless display: where it stands at each
//! of the kit's widths, what it keeps of the person's choice, the focus it
//! keeps and gives back, Escape and use closing it over the content, one
//! pane over the content at a time, its action and key, its accessible
//! region, its motion where the person reduces animation, and its
//! pictures. Each test names the rule it verifies (the desktop's rulebook,
//! R23.1, R23.7, R23.9 and R20), its technique and its oracle.

#[path = "common/app.rs"]
mod app;
#[path = "common/line.rs"]
mod line;
#[path = "common/pictures.rs"]
mod pictures;

use std::cell::RefCell;
use std::process::ExitCode;
use std::rc::Rc;

use adw::prelude::*;
use atomos_attribution::{Licence, Origin, Point, Upstream};
use atomos_desktop_kit::label::{self, Label};
use atomos_desktop_kit::program::{self, Keyboard, Program, WindowState};
use atomos_desktop_kit::utility_pane::{Presentation, UtilityPane};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::wait::{LIVENESS, drained, until, waited};
use atomos_desktop_testkit::{accessibility, layout, motion, picture};
use atomos_error::said;
use atomos_layout::{Breakpoint, MINIMUM_SIZE};
use gtk::gdk;

use app::{in_window, started, unwarned};
use pictures::golden;

/// The program the tests make an app of, whose start puts the kit's
/// stylesheet on the display.
static PROGRAM: Program = Program {
    identifier: atomos_namespace::name!("UtilityPaneTest"),
    name: "Utility Pane Test",
    summary: "Tests the utility pane",
    about: Label::new("_About Utility Pane Test"),
    domain: "atomos-utility-pane-test",
    stylesheet: "",
    licence: Licence::Apache20,
    origin: Origin {
        upstream: Upstream {
            title: "libadwaita",
            point: Point::Release("1.7"),
            licence: Licence::Lgpl21OrLater,
        },
        copyright: "Copyright The libadwaita Authors",
        authors: &["Alice Mikhaylenko"],
    },
    sources: &[],
    manual: "desktop/utility-pane-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
    command_line: &line::LINE,
};

/// A width beside the content, above the two-column width.
const WIDE: i32 = 1100;

/// The height every test's window has.
const HEIGHT: i32 = 500;

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "each_width_of_the_window_has_its_presentation",
            presentations,
        ),
        Test::new("the_pane_changes_exactly_at_the_kit_s_widths", boundaries),
        Test::new("the_content_and_the_pane_are_given_and_replaced", replaced),
        Test::new("a_pane_taken_out_of_its_window_opens_alone", unrooted),
        Test::new("the_pane_s_breakpoints_are_the_kit_s_widths", own_widths),
        Test::new(
            "a_pane_in_another_s_content_is_laid_out_by_the_room_it_has",
            nested_room,
        ),
        Test::new(
            "the_person_s_choice_is_kept_beside_the_content_and_only_there",
            choice_kept,
        ),
        Test::new(
            "a_pane_with_the_focus_stays_shown_with_the_focus_across_widths",
            focus_held,
        ),
        Test::new(
            "escape_closes_a_pane_over_the_content_and_gives_the_focus_back",
            escaped,
        ),
        Test::new(
            "a_click_on_the_dimmed_content_closes_a_pane_over_it",
            dimmed_click,
        ),
        Test::new(
            "a_pane_closes_after_use_over_the_content_and_stays_beside_it",
            used,
        ),
        Test::new(
            "an_unavailable_pane_hides_and_keeps_the_person_s_choice",
            availability,
        ),
        Test::new(
            "a_window_shows_one_pane_over_its_content_at_a_time",
            one_at_a_time,
        ),
        Test::new(
            "the_action_toggles_the_pane_is_its_key_s_and_a_toggle_shows_it",
            action_and_key,
        ),
        Test::new("the_pane_is_a_region_named_by_its_title", accessible),
        Test::new(
            "the_pane_comes_in_at_once_where_animation_is_reduced",
            reduced_motion,
        ),
        Test::new("the_pane_is_drawn_in_each_presentation", pictures_light),
        Test::new("the_pane_is_drawn_in_the_dark_style", pictures_dark),
        Test::new(
            "the_pane_is_drawn_in_the_high_contrast_style",
            pictures_high_contrast,
        ),
    ];
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// What a test sees of a window with a utility pane.
struct Shown {
    /// The window, with the kit's three breakpoints.
    window: adw::ApplicationWindow,
    /// The pane.
    pane: UtilityPane,
    /// A focusable widget in the content.
    entry: gtk::Entry,
    /// A focusable widget in the pane.
    button: gtk::Button,
}

impl Drop for Shown {
    fn drop(&mut self) {
        self.window.destroy();
        drained();
    }
}

/// A libadwaita breakpoint at the desktop's width `width`.
fn breakpoint(width: Breakpoint) -> adw::Breakpoint {
    let condition = width.to_string();
    adw::Breakpoint::new(
        adw::BreakpointCondition::parse(&condition)
            .unwrap_or_else(|error| panic!("{condition}: {}", said(&error))),
    )
}

/// A window of the test app holding `content`, `width` wide, with the
/// kit's smallest size and no breakpoint of its own: the pane has the
/// kit's widths by itself.
fn with_widths(content: &impl IsA<gtk::Widget>, width: i32) -> adw::ApplicationWindow {
    let window = in_window(&PROGRAM, content, width, HEIGHT);
    window.set_width_request(MINIMUM_SIZE.width);
    window.set_height_request(MINIMUM_SIZE.height);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window
}

/// A pane at `position` titled "History", with an entry as content and a
/// button and a list of results in the pane, in a window of the test app
/// with the kit's three breakpoints, `width` wide.
fn with_pane(position: gtk::PackType, width: i32) -> Shown {
    let entry = gtk::Entry::new();
    entry.set_valign(gtk::Align::Start);
    entry.set_margin_top(12);
    entry.set_margin_start(12);
    entry.set_margin_end(12);
    entry.set_hexpand(true);
    entry.set_vexpand(true);
    entry.update_property(&[gtk::accessible::Property::Label("Equation")]);
    let button = labelled(Label::new("Clear History"));
    button.set_margin_top(12);
    button.set_margin_bottom(12);
    button.set_margin_start(12);
    button.set_margin_end(12);
    let list = gtk::ListBox::new();
    list.add_css_class("navigation-sidebar");
    for (answer, equation) in [("42", "6 * 7"), ("3", "1 + 2"), ("144", "12 * 12")] {
        let row = adw::ActionRow::builder()
            .title(answer)
            .subtitle(equation)
            .build();
        list.append(&row);
    }
    let column = gtk::Box::new(gtk::Orientation::Vertical, 0);
    column.append(&list);
    column.append(&button);
    let pane = UtilityPane::new("History", position, &entry, &column);
    let window = with_widths(&pane, width);
    Shown {
        window,
        pane,
        entry,
        button,
    }
}

impl Shown {
    /// Lays the window out `width` wide: nothing drawn beyond it, nothing
    /// warned of.
    fn sized(&self, width: i32) {
        assert_eq!(
            layout::fits(&self.window, width, HEIGHT),
            Vec::<String>::new(),
            "{width}"
        );
    }

    /// Runs the pane's action, as its toggle or its key does.
    fn toggled(&self) {
        WidgetExt::activate_action(&self.window, "win.show-pane", None)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        drained();
    }

    /// Whether `widget` holds the window's focus.
    fn focused(&self, widget: &impl IsA<gtk::Widget>) -> bool {
        GtkWindowExt::focus(&self.window)
            .is_some_and(|focus| focus == *widget.as_ref() || focus.is_ancestor(widget.as_ref()))
    }
}

/// A shown pane whose action the window has, `win.show-pane`.
fn with_action(position: gtk::PackType, width: i32) -> Shown {
    let shown = with_pane(position, width);
    shown.window.add_action(&shown.pane.action("show-pane"));
    shown
}

/// The layout the pane's layout view shows.
fn layout_name(pane: &UtilityPane) -> String {
    pane.first_child()
        .and_downcast::<adw::MultiLayoutView>()
        .and_then(|layouts| layouts.layout_name())
        .map_or_else(String::new, String::from)
}

/// Verifies: R23.7 (beside above the two-column width, over the content
/// below it, a bottom sheet from the narrow width down). Technique:
/// equivalence partitioning, one width in each of the four ranges the
/// pane's breakpoints make, the compact one included. Oracle: R23.7's
/// table, read in the widgets libadwaita shows.
fn presentations() {
    let shown = with_pane(gtk::PackType::End, WIDE);
    let split = shown.pane.split_view();
    let sheet = shown.pane.bottom_sheet();
    assert_eq!(shown.pane.presentation(), Presentation::Beside);
    assert_eq!(layout_name(&shown.pane), "beside");
    assert!(split.is_mapped() && !split.is_collapsed());
    for (width, presentation, layout, collapsed) in [
        (660, Presentation::Overlay, "beside", true),
        (500, Presentation::Sheet, "sheet", false),
        (360, Presentation::Sheet, "sheet", false),
        (WIDE, Presentation::Beside, "beside", false),
    ] {
        shown.sized(width);
        assert_eq!(shown.pane.presentation(), presentation, "{width}");
        assert_eq!(layout_name(&shown.pane), layout, "{width}");
        if layout == "sheet" {
            assert!(sheet.is_mapped() && !split.is_mapped(), "{width}");
        } else {
            assert!(split.is_mapped() && !sheet.is_mapped(), "{width}");
            assert_eq!(split.is_collapsed(), collapsed, "{width}");
        }
    }
    assert_eq!(split.sidebar_position(), gtk::PackType::End);
    unwarned();
}

/// Verifies: R23.7 (a window rearranges only at the kit's widths, in
/// `sp`). Technique: boundary-value analysis on both sides of each width,
/// at the default text scale, where one `sp` is one pixel. Oracle: the
/// conditions' `max-width`, inclusive.
fn boundaries() {
    let shown = with_pane(gtk::PackType::Start, WIDE);
    for (width, presentation) in [
        (721, Presentation::Beside),
        (720, Presentation::Overlay),
        (601, Presentation::Overlay),
        (600, Presentation::Sheet),
        (401, Presentation::Sheet),
        (400, Presentation::Sheet),
    ] {
        shown.sized(width);
        assert_eq!(shown.pane.presentation(), presentation, "{width}");
    }
    // The conditions the pane reads are the kit's, as libadwaita writes
    // them back.
    for each in [
        Breakpoint::TwoColumn,
        Breakpoint::Narrow,
        Breakpoint::Compact,
    ] {
        let written = breakpoint(each)
            .condition()
            .map(|condition| condition.to_str().to_string());
        assert_eq!(written, Some(each.to_string()));
    }
    unwarned();
}

/// Verifies: the pane's content and pane are the app's (the brief: "the
/// pane's content stays the app's"). Technique: state transition of both
/// slots -- given, given again, replaced and taken away -- and of the
/// title. Oracle: the properties read back, and the widget shown in the
/// slot.
fn replaced() {
    let pane = UtilityPane::default();
    assert_eq!(pane.content(), None);
    assert_eq!(pane.pane(), None);
    assert_eq!(pane.position(), gtk::PackType::Start);
    assert_eq!(pane.presentation(), Presentation::Beside);
    assert!(pane.available() && !pane.open() && !pane.open_beside());
    // The layouts are built once the pane is shown.
    let window = with_widths(&pane, WIDE);
    let first = gtk::Label::new(Some("First")).upcast::<gtk::Widget>();
    pane.set_content(Some(first.clone()));
    pane.set_content(Some(first.clone()));
    assert_eq!(pane.content().as_ref(), Some(&first));
    assert!(first.is_ancestor(&pane), "given again, still shown");
    let second = gtk::Label::new(Some("Second")).upcast::<gtk::Widget>();
    pane.set_content(Some(second.clone()));
    assert!(second.is_ancestor(&pane) && first.parent().is_none());
    pane.set_content(None::<gtk::Widget>);
    assert_eq!(pane.content(), None);
    assert!(second.parent().is_none(), "taken away");
    let list = gtk::ListBox::new().upcast::<gtk::Widget>();
    pane.set_pane(Some(list.clone()));
    assert_eq!(pane.pane().as_ref(), Some(&list));
    assert_eq!(pane.region().child().as_ref(), Some(&list));
    pane.set_pane(None::<gtk::Widget>);
    assert_eq!(pane.region().child(), None);
    pane.set_position(gtk::PackType::End);
    assert_eq!(pane.split_view().sidebar_position(), gtk::PackType::End);
    window.destroy();
    drained();
    unwarned();
}

/// Verifies: R23.7's one pane over the content, for a pane no window
/// holds. Technique: error guessing -- a pane taken out of its window
/// while a sheet. Oracle: it opens and closes by itself, nothing to close
/// beside it and nothing warned of.
fn unrooted() {
    let shown = with_action(gtk::PackType::End, 500);
    shown.sized(500);
    assert_eq!(shown.pane.presentation(), Presentation::Sheet);
    shown.window.set_content(None::<&gtk::Widget>);
    drained();
    assert!(shown.pane.root().is_none());
    shown.pane.set_open(true);
    assert!(shown.pane.open() && shown.pane.bottom_sheet().is_open());
    shown.pane.set_open(false);
    assert!(!shown.pane.open());
    unwarned();
}

/// Verifies: R23.7 (a window rearranges only at the kit's widths, each a
/// breakpoint written in a template). Technique: specification check of
/// the kit's own interface definitions, the pane's among them. Oracle: the
/// test kit's `layout::conditions` against `Breakpoint::ALL`, and the
/// pane's template naming all three.
fn own_widths() {
    let templates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("data/ui");
    assert_eq!(
        layout::conditions(&templates, &Breakpoint::ALL),
        Vec::<String>::new()
    );
    let template = std::fs::read_to_string(templates.join("utility_pane.ui"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for condition in Breakpoint::ALL {
        assert!(
            template.contains(&format!("<condition>{condition}</condition>")),
            "{condition}"
        );
    }
}

/// Verifies: R23.7 for a pane inside another pane's content, as the Text
/// Editor's properties are inside its folder's: laid out by the room it
/// has. Technique: state transition of the outer pane beside and over the
/// content at one window width. Oracle: the inner pane's presentation is
/// the one of its own width -- over the content while the outer pane,
/// beside it, leaves it less than the two-column width, beside it once the
/// outer pane is hidden.
fn nested_room() {
    let inner = UtilityPane::new(
        "Properties",
        gtk::PackType::End,
        &gtk::Label::new(Some("Text")),
        &labelled(Label::new("Properties")),
    );
    let outer = UtilityPane::new(
        "Folder",
        gtk::PackType::Start,
        &inner,
        &labelled(Label::new("Folder")),
    );
    let window = with_widths(&outer, 900);
    assert_eq!(layout::fits(&window, 900, HEIGHT), Vec::<String>::new());
    assert_eq!(outer.presentation(), Presentation::Beside);
    assert_eq!(inner.presentation(), Presentation::Beside, "900 to itself");
    outer.set_open(true);
    assert_eq!(layout::fits(&window, 900, HEIGHT), Vec::<String>::new());
    assert_eq!(
        inner.presentation(),
        Presentation::Overlay,
        "beside the folder it has less than the two-column width"
    );
    outer.set_open(false);
    assert_eq!(layout::fits(&window, 900, HEIGHT), Vec::<String>::new());
    assert_eq!(inner.presentation(), Presentation::Beside);
    window.destroy();
    drained();
    unwarned();
}

/// Verifies: R23.7 and the Calculator's M12.19 (the pane beside the
/// content as the person last chose, hidden over it until asked for; the
/// width writes nothing). Technique: state transition -- shown and hidden
/// beside, each carried over to both presentations over the content and
/// back, with toggles there. Oracle: `open-beside` changes only by a
/// toggle beside the content.
fn choice_kept() {
    let shown = with_action(gtk::PackType::End, WIDE);
    let pane = &shown.pane;
    assert!(!pane.open() && !pane.open_beside(), "a new pane is hidden");
    shown.toggled();
    assert!(pane.open() && pane.open_beside(), "shown beside, and kept");
    assert!(pane.split_view().shows_sidebar());
    for width in [660, 500] {
        shown.sized(width);
        assert!(!pane.open(), "{width}: hidden over the content");
        assert!(pane.open_beside(), "{width}: the width writes nothing");
        shown.toggled();
        assert!(pane.open(), "{width}: shown when asked for");
        shown.toggled();
        assert!(!pane.open(), "{width}: hidden when asked to");
        assert!(
            pane.open_beside(),
            "{width}: a toggle over it writes nothing"
        );
    }
    shown.sized(WIDE);
    assert!(pane.open(), "beside again, as the person left it");
    assert!(pane.split_view().shows_sidebar());
    shown.toggled();
    assert!(
        !pane.open() && !pane.open_beside(),
        "hidden beside, and kept"
    );
    shown.sized(500);
    shown.sized(WIDE);
    assert!(!pane.open(), "beside again, still hidden");
    // The kept choice given back, as an app's settings give it.
    pane.set_open_beside(true);
    assert!(pane.open(), "the kept choice shows the pane beside");
    shown.sized(500);
    pane.set_open_beside(false);
    assert!(!pane.open_beside());
    assert!(
        !pane.open(),
        "a kept choice changes nothing over the content"
    );
    unwarned();
}

/// Verifies: R23.7 with the brief's "focus kept" (a pane the person works
/// in is not taken away by a change of width). Technique: state
/// transition over every pair of presentations, the pane holding the
/// focus, then the content; once in a window without breakpoints of its
/// own and once in one with the kit's three, as an app's window has them,
/// whose own changes hide its content for a frame too. Oracle: the focus
/// widget before and after is the same, and the pane is shown.
fn focus_held() {
    for window_breakpoints in [false, true] {
        let shown = with_action(gtk::PackType::End, WIDE);
        if window_breakpoints {
            for each in Breakpoint::ALL {
                shown.window.add_breakpoint(breakpoint(each));
            }
            shown.sized(WIDE);
        }
        shown.toggled();
        assert!(shown.button.grab_focus());
        drained();
        for width in [660, 500, 660, WIDE, 500, WIDE] {
            shown.sized(width);
            assert!(shown.pane.open(), "{width}: shown, holding the focus");
            assert!(
                shown.focused(&shown.button),
                "{width} ({window_breakpoints}): the focus where it was"
            );
        }
        // Without the focus it hides as it goes over the content, and the
        // content keeps the focus through every change of width.
        assert!(shown.entry.grab_focus());
        drained();
        for width in [660, 500, 360, WIDE, 500, 660, WIDE] {
            shown.sized(width);
            assert!(!shown.pane.open() || width == WIDE, "{width}");
            assert!(
                shown.focused(&shown.entry),
                "{width} ({window_breakpoints}): the content keeps the focus"
            );
            assert_eq!(
                shown.window.current_breakpoint().is_some(),
                window_breakpoints && width != WIDE,
                "{width}: the window's own breakpoint changes with it"
            );
        }
        // The sheet's close button, which leaves the window with the sheet,
        // takes no focus (libadwaita's): a focus in a shown pane is in the
        // app's pane, which both layouts hold.
        shown.sized(500);
        shown.toggled();
        let close = close_button(&shown.pane.bottom_sheet());
        assert!(close.is_mapped(), "the sheet's close button is shown");
        assert!(!close.grab_focus(), "and takes no focus");
        drop(shown);
        unwarned();
    }
}

/// The shortcut libadwaita gives Escape under `root`, with the widget it
/// is on.
fn escape_shortcut(root: &gtk::Widget) -> Option<(gtk::Widget, gtk::Shortcut)> {
    let mut pending = vec![root.clone()];
    while let Some(widget) = pending.pop() {
        let controllers = widget.observe_controllers();
        for position in 0..controllers.n_items() {
            let Some(shortcuts) = controllers
                .item(position)
                .and_downcast::<gtk::ShortcutController>()
            else {
                continue;
            };
            for index in 0..shortcuts.n_items() {
                let Some(shortcut) = shortcuts.item(index).and_downcast::<gtk::Shortcut>() else {
                    continue;
                };
                let escape = shortcut
                    .trigger()
                    .and_downcast::<gtk::KeyvalTrigger>()
                    .is_some_and(|trigger| trigger.keyval() == gdk::Key::Escape);
                if escape {
                    return Some((widget, shortcut));
                }
            }
        }
        let mut child = widget.first_child();
        while let Some(next) = child {
            child = next.next_sibling();
            pending.push(next);
        }
    }
    None
}

/// Presses Escape as libadwaita's widget under `root` takes it.
fn escape(root: &impl IsA<gtk::Widget>) {
    let (widget, shortcut) = escape_shortcut(root.as_ref())
        .unwrap_or_else(|| panic!("no Escape under {}", root.as_ref().type_().name()));
    let action = shortcut
        .action()
        .unwrap_or_else(|| panic!("an Escape shortcut without an action"));
    assert!(action.activate(gtk::ShortcutActionFlags::EXCLUSIVE, &widget, None));
    drained();
}

/// Verifies: the brief's "Escape closing the sheet" and R23.7's focus
/// given back. Technique: state transition, open to closed by Escape, in
/// both presentations over the content, the focus in the content before,
/// and by the sheet's close button.
/// Oracle: the pane is closed, `open-beside` unchanged, and the focus is
/// the content's widget that had it.
fn escaped() {
    let shown = with_action(gtk::PackType::End, WIDE);
    for (width, root) in [
        (500, shown.pane.bottom_sheet().upcast::<gtk::Widget>()),
        (660, shown.pane.split_view().upcast::<gtk::Widget>()),
    ] {
        shown.sized(width);
        assert!(shown.entry.grab_focus());
        drained();
        shown.toggled();
        assert!(shown.pane.open(), "{width}");
        assert!(
            shown.focused(&shown.pane.region()),
            "{width}: the open pane takes the focus"
        );
        escape(&root);
        assert!(!shown.pane.open(), "{width}: Escape closes it");
        assert!(!shown.pane.open_beside(), "{width}: and writes nothing");
        assert!(
            shown.focused(&shown.entry),
            "{width}: the focus is back where it was"
        );
    }
    // The sheet's close button, in its header, closes it too.
    shown.sized(500);
    shown.toggled();
    assert!(shown.pane.open());
    close_button(&shown.pane.bottom_sheet()).emit_clicked();
    drained();
    assert!(!shown.pane.open(), "the close button closes the sheet");
    unwarned();
}

/// The click gesture on the widget libadwaita dims the content with under
/// `owner` -- the split view's shield, the sheet's dimming -- named `name`
/// in CSS, where it is shown.
fn dimmed_content(owner: &impl IsA<gtk::Widget>, name: &str) -> gtk::GestureClick {
    let mut child = owner.as_ref().first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        if widget.css_name() != name || !widget.is_child_visible() {
            continue;
        }
        let controllers = widget.observe_controllers();
        for position in 0..controllers.n_items() {
            if let Some(click) = controllers
                .item(position)
                .and_downcast::<gtk::GestureClick>()
            {
                return click;
            }
        }
    }
    panic!(
        "no dimmed content shown under {}",
        owner.as_ref().type_().name()
    )
}

/// Verifies: R23.7's "a click on the dimmed content" closing a pane over
/// it, and the focus given back. Technique: state transition, open to
/// closed by a click on the dimmed content, in both presentations over
/// the content. Oracle: the pane is closed, `open-beside` unchanged, and
/// the focus is the content's widget that had it.
fn dimmed_click() {
    let shown = with_action(gtk::PackType::End, WIDE);
    for (width, owner, name) in [
        (
            660,
            shown.pane.split_view().upcast::<gtk::Widget>(),
            "widget",
        ),
        (
            500,
            shown.pane.bottom_sheet().upcast::<gtk::Widget>(),
            "dimming",
        ),
    ] {
        shown.sized(width);
        assert!(shown.entry.grab_focus());
        drained();
        shown.toggled();
        assert!(shown.pane.open(), "{width}");
        let click = dimmed_content(&owner, name);
        click.emit_by_name::<()>("released", &[&1_i32, &10.0_f64, &10.0_f64]);
        drained();
        assert!(!shown.pane.open(), "{width}: the click closes it");
        assert!(!shown.pane.open_beside(), "{width}: and writes nothing");
        assert!(
            shown.focused(&shown.entry),
            "{width}: the focus is back where it was"
        );
    }
    unwarned();
}

/// The close button libadwaita gives a header bar in a bottom sheet.
fn close_button(sheet: &adw::BottomSheet) -> gtk::Button {
    let mut pending = vec![sheet.clone().upcast::<gtk::Widget>()];
    while let Some(widget) = pending.pop() {
        if widget.type_().name() == "AdwSheetControls"
            && let Some(button) = widget.first_child().and_downcast::<gtk::Button>()
        {
            return button;
        }
        let mut child = widget.first_child();
        while let Some(next) = child {
            child = next.next_sibling();
            pending.push(next);
        }
    }
    panic!("no close button in the sheet's header")
}

/// Verifies: M12.19 and M12.22 (a pane over the content closes once it
/// has been used; beside it, it stays). Technique: equivalence
/// partitioning over the three presentations. Oracle: the pane's `open`.
fn used() {
    let shown = with_action(gtk::PackType::Start, WIDE);
    shown.toggled();
    shown.pane.close_after_use();
    assert!(shown.pane.open(), "beside the content it stays");
    for width in [660, 500] {
        shown.sized(width);
        shown.toggled();
        assert!(shown.pane.open(), "{width}");
        shown.pane.close_after_use();
        drained();
        assert!(!shown.pane.open(), "{width}: closed once used");
    }
    shown.sized(WIDE);
    assert!(shown.pane.open(), "beside again as the person left it");
    unwarned();
}

/// Verifies: M12.19 (the Conversion view has no history pane) and M12.22
/// (no folder, no folder pane): a pane that cannot be shown. Technique:
/// state transition, available to unavailable and back, in each
/// presentation. Oracle: hidden, its action disabled and libadwaita's
/// swipe unable to show it while unavailable; the person's choice
/// unchanged and shown again beside.
fn availability() {
    let shown = with_action(gtk::PackType::End, WIDE);
    shown.toggled();
    shown.pane.set_available(false);
    drained();
    assert!(!shown.pane.open(), "hidden while unavailable");
    assert!(shown.pane.open_beside(), "the choice kept");
    assert!(!shown.window.is_action_enabled("show-pane"));
    let split = shown.pane.split_view();
    assert!(!split.enables_show_gesture(), "no swipe shows it");
    let _ = WidgetExt::activate_action(&shown.window, "win.show-pane", None);
    shown.pane.set_open(true);
    drained();
    assert!(!shown.pane.open(), "nothing shows an unavailable pane");
    shown.pane.set_available(true);
    drained();
    assert!(shown.pane.open(), "beside again, as kept");
    assert!(shown.window.is_action_enabled("show-pane"));
    assert!(split.enables_show_gesture());
    shown.sized(500);
    shown.toggled();
    assert!(shown.pane.open());
    shown.pane.set_available(false);
    assert!(!shown.pane.open(), "a sheet hides too");
    shown.pane.set_available(true);
    assert!(!shown.pane.open(), "and stays hidden over the content");
    shown.pane.set_available(true);
    assert!(shown.pane.available());
    unwarned();
}

/// Verifies: R23.7's "one pane" at the narrow width. Technique: state
/// transition with two panes, one in the other's content, as the Text
/// Editor has its folder and its properties. Oracle: of the panes over
/// the content, the last opened is the only one open; beside the content
/// both stand.
fn one_at_a_time() {
    let inner_content = gtk::Label::new(Some("Text"));
    let inner = UtilityPane::new(
        "Properties",
        gtk::PackType::End,
        &inner_content,
        &labelled(Label::new("Properties")),
    );
    let outer = UtilityPane::new(
        "Folder",
        gtk::PackType::Start,
        &inner,
        &labelled(Label::new("Folder")),
    );
    let window = with_widths(&outer, WIDE);
    outer.set_open(true);
    inner.set_open(true);
    assert!(outer.open() && inner.open(), "beside, both stand");
    for width in [500, 660] {
        assert_eq!(layout::fits(&window, width, HEIGHT), Vec::<String>::new());
        outer.set_open(true);
        assert!(outer.open() && !inner.open(), "{width}");
        inner.set_open(true);
        assert!(inner.open() && !outer.open(), "{width}");
    }
    window.destroy();
    drained();
    unwarned();
}

/// Verifies: R23.9 (F9, the pane that affects the main view) and R23.1
/// (the header's toggle of a utility pane). Technique: state transition
/// through the action and the toggle button, and a specification check of
/// the key's binding. Oracle: the action's state is the pane's `open`, F9
/// is bound to the action alone, and the toggle is pressed exactly while
/// the pane is shown.
fn action_and_key() {
    let shown = with_action(gtk::PackType::End, WIDE);
    let application = started(&PROGRAM);
    application.set_accels_for_action("win.show-pane", &["F9"]);
    assert_eq!(application.accels_for_action("win.show-pane"), ["F9"]);
    let toggle = gtk::ToggleButton::builder()
        .icon_name("sidebar-show-right-symbolic")
        .action_name("win.show-pane")
        .build();
    let header = adw::HeaderBar::new();
    header.pack_end(&toggle);
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header);
    shown.window.set_content(Some(&toolbar));
    toolbar.set_content(Some(&shown.pane));
    picture::presented(&shown.window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let state = || {
        shown
            .window
            .action_state("show-pane")
            .and_then(|state| state.get::<bool>())
    };
    assert_eq!(state(), Some(false));
    assert!(!toggle.is_active());
    toggle.emit_clicked();
    drained();
    assert!(shown.pane.open());
    assert_eq!(state(), Some(true));
    assert!(toggle.is_active(), "pressed while shown");
    shown.pane.set_open(false);
    drained();
    assert_eq!(state(), Some(false));
    assert!(!toggle.is_active(), "released while hidden");
    // The key runs the action: the accelerator's action activated, as GTK
    // activates it for F9.
    let accelerated = application
        .actions_for_accel("F9")
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    assert_eq!(accelerated, ["win.show-pane"]);
    shown.toggled();
    assert!(shown.pane.open() && toggle.is_active());
    application.set_accels_for_action("win.show-pane", &[]);
    unwarned();
}

/// Verifies: R15 (every control named; a pane announced by what it is).
/// Technique: specification check of the accessibility tree. Oracle: the
/// region role, given a label as the pane is given its title (GTK reads
/// no label's text back, only that one is set), every control named, and
/// the golden tree of the pane beside the content and as a sheet.
fn accessible() {
    let shown = with_action(gtk::PackType::End, WIDE);
    shown.toggled();
    let region = shown.pane.region();
    assert_eq!(region.accessible_role(), gtk::AccessibleRole::Region);
    assert!(gtk::test_accessible_has_property(
        &region,
        gtk::AccessibleProperty::Label
    ));
    shown.pane.set_title("Results");
    assert_eq!(shown.pane.title(), "Results");
    shown.pane.set_title("History");
    let tree = accessibility::tree(&shown.window);
    accessibility::compare(&tree, &golden("utility-pane-beside", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(tree.contains("Region"), "{tree}");
    assert_eq!(accessibility::unnamed(&shown.window), Vec::<String>::new());
    shown.sized(500);
    shown.toggled();
    let tree = accessibility::tree(&shown.window);
    accessibility::compare(&tree, &golden("utility-pane-sheet", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(accessibility::unnamed(&shown.window), Vec::<String>::new());
    unwarned();
}

/// What `read` says of `widget` at each frame drawn, from `change` until
/// it says `whole`.
fn drawn_frames(
    widget: &impl IsA<gtk::Widget>,
    read: impl Fn() -> i32 + 'static,
    change: impl FnOnce(),
    whole: i32,
) -> Vec<i32> {
    let clock = widget
        .frame_clock()
        .unwrap_or_else(|| panic!("the widget is not realised"));
    let read_each: Rc<RefCell<Vec<i32>>> = Rc::default();
    let painted = clock.connect_after_paint(glib::clone!(
        #[strong]
        read_each,
        move |_| read_each.borrow_mut().push(read())
    ));
    change();
    let reached = waited(LIVENESS, || read_each.borrow().last() == Some(&whole)).is_ok();
    clock.disconnect(painted);
    assert!(reached, "reaches {whole}: {:?}", read_each.borrow());
    read_each.take()
}

/// How much of the sidebar of `split`, at its end, is drawn over the
/// content, in pixels.
fn sidebar_shown(split: &adw::OverlaySplitView) -> i32 {
    // A hidden sidebar's holder is kept out of sight by the split view.
    let Some(sidebar) = split.sidebar().filter(|sidebar| {
        sidebar
            .parent()
            .is_some_and(|holder| holder.is_child_visible())
    }) else {
        return 0;
    };
    let start = sidebar
        .compute_point(split, &gtk::graphene::Point::new(0.0, 0.0))
        .map_or(0.0, |point| point.x());
    // A whole pixel's width: the sidebar stands at whole pixels.
    #[expect(clippy::cast_possible_truncation, reason = "a pixel's position")]
    let start = start.round() as i32;
    (split.width() - start).clamp(0, sidebar.width())
}

/// Verifies: R20 (every motion follows the person's "reduce animation"
/// setting) for the pane's two motions, libadwaita's own (the kit's
/// `motion`, "a pane shown or hidden"): the sheet rising and the pane
/// sliding over the content from its side. Technique: comparison of the
/// two settings on the same change, read frame by frame. Oracle: reduced,
/// the first frame drawn after the change shows the whole sheet or the
/// whole pane; animated, the first shows less of it, and it comes in
/// whole over the frames after.
fn reduced_motion() {
    let shown = with_action(gtk::PackType::End, 500);
    shown.sized(500);
    let sheet = shown.pane.bottom_sheet();
    shown.toggled();
    picture::presented(&shown.window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let whole = sheet.sheet_height();
    assert!(whole > 0, "the open sheet has a height");
    shown.pane.set_open(false);
    until("closed", || sheet.sheet_height() == 0);
    let height = glib::clone!(
        #[strong]
        sheet,
        move || sheet.sheet_height()
    );
    // The harness reduces animation, as a test sees a widget where it ends
    // up.
    let reduced = drawn_frames(&sheet, height.clone(), || shown.pane.set_open(true), whole);
    assert_eq!(reduced.first(), Some(&whole), "at once: {reduced:?}");
    shown.pane.set_open(false);
    until("closed", || sheet.sheet_height() == 0);
    let animated =
        motion::animated(|| drawn_frames(&sheet, height, || shown.pane.set_open(true), whole));
    assert!(
        animated.first().is_some_and(|first| *first < whole),
        "rising: {animated:?}"
    );
    // Over the content at its side, the pane slides in from its edge.
    shown.pane.set_open(false);
    shown.sized(660);
    let split = shown.pane.split_view();
    assert!(split.is_collapsed());
    shown.toggled();
    picture::presented(&shown.window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let whole = sidebar_shown(&split);
    assert!(whole > 0, "the shown pane has a width");
    shown.pane.set_open(false);
    until("hidden", || sidebar_shown(&split) == 0);
    let width = glib::clone!(
        #[strong]
        split,
        move || sidebar_shown(&split)
    );
    let reduced = drawn_frames(&split, width.clone(), || shown.pane.set_open(true), whole);
    assert_eq!(reduced.first(), Some(&whole), "at once: {reduced:?}");
    shown.pane.set_open(false);
    until("hidden", || sidebar_shown(&split) == 0);
    let animated =
        motion::animated(|| drawn_frames(&split, width, || shown.pane.set_open(true), whole));
    assert!(
        animated.first().is_some_and(|first| *first < whole),
        "sliding: {animated:?}"
    );
    unwarned();
}

/// The pane drawn beside, over and below the content, each held to its
/// golden `name`.
fn pictured(name: &str) {
    for (width, topic) in [
        (WIDE, "utility-pane-beside"),
        (660, "utility-pane-overlay"),
        (360, "utility-pane-sheet"),
    ] {
        let shown = with_action(gtk::PackType::End, width);
        shown.sized(width);
        shown.toggled();
        picture::presented(&shown.window).unwrap_or_else(|error| panic!("{}", said(&error)));
        let drawn =
            picture::rendered(&shown.window).unwrap_or_else(|error| panic!("{}", said(&error)));
        picture::compare(&drawn, &golden(topic, name))
            .unwrap_or_else(|error| panic!("{topic} {name}: {}", said(&error)));
        // A window that goes with its pane open over the content warns of
        // nothing on its way.
        drop(shown);
        unwarned();
    }
}

fn pictures_light() {
    pictured("window.png");
    unwarned();
}

fn pictures_dark() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    drained();
    assert!(styles.is_dark());
    pictured("dark.png");
    styles.set_color_scheme(adw::ColorScheme::Default);
    drained();
    unwarned();
}

fn pictures_high_contrast() {
    let settings = gio::Settings::new("org.gnome.desktop.a11y.interface");
    settings
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(adw::StyleManager::default().is_high_contrast());
    pictured("high-contrast.png");
    settings.reset("high-contrast");
    drained();
    unwarned();
}

/// A button labelled `label` as the kit labels a command's (R23.6), in the
/// label's own words.
fn labelled(label: Label) -> gtk::Button {
    let button = gtk::Button::new();
    label::set_button(&button, label, |message| message.identifier.to_owned());
    button
}
