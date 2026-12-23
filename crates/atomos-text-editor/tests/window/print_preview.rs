// SPDX-License-Identifier: GPL-3.0-or-later

//! The print preview: the program's own dialog in place of the program GTK
//! would start, showing as many pages as the print prints, turned by its
//! buttons and keys within the first and the last, drawing the page's text
//! on white paper, fitting the smallest window, and ending the operation
//! when it closes -- or closing when the operation ends.

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, layout};
use atomos_testkit::timeout::Timeout;
use atomos_text_editor::application;
use atomos_text_editor::messages::filled;
use atomos_text_editor::page::Page;
use atomos_text_editor::print::{self, Outcome, PAGE_SHOWN, Preview};
use atomos_text_editor::window::Window;
use gtk::{gdk, gsk};

use super::{of_type, page, said, scratch, settled, until, window};

/// The tests of this part.
pub(super) fn print_preview_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_page_of_text_is_previewed_as_one_page_and_a_line_more_as_two",
            page_boundary,
        ),
        Test::new(
            "the_preview_turns_its_pages_within_the_first_and_the_last",
            turning,
        ),
        Test::new(
            "the_previewed_page_shows_dark_text_on_white_paper",
            drawn_page,
        ),
        Test::new("closing_the_preview_ends_the_print_operation", closing_ends),
        Test::new(
            "a_preview_ended_by_the_operation_closes_its_dialog",
            ended_closes,
        ),
        Test::new(
            "a_preview_closed_before_its_pages_are_laid_out_ends_once_they_are",
            closed_early,
        ),
        Test::new(
            "a_preview_shows_only_the_pages_the_settings_select",
            selected_pages,
        ),
        Test::new(
            "the_preview_fits_the_smallest_window_and_names_its_controls",
            smallest_window,
        ),
    ]
}

/// `count` short lines, none wrapped, without a newline after the last: the
/// document has `count` lines exactly.
fn lines(count: usize) -> String {
    (1..=count)
        .map(|line| format!("line {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Keeps the print settings the program reads: to print `ranges` of the
/// pages alone.
fn keep_ranges(ranges: &[gtk::PageRange]) {
    let settings = gtk::PrintSettings::new();
    settings.set_print_pages(gtk::PrintPages::Ranges);
    settings.set_page_ranges(ranges);
    let kept = application::data_directory();
    std::fs::create_dir_all(&kept).unwrap_or_else(|error| panic!("{}", said(&error)));
    settings
        .to_file(kept.join("print-settings"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Removes what the program keeps of printing.
fn forget_settings() {
    let kept = application::data_directory();
    if kept.is_dir() {
        std::fs::remove_dir_all(&kept).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
}

/// A print operation run by the program for a page, and what it tells.
struct PrintRun {
    /// The operation.
    operation: gtk::PrintOperation,
    /// What the program's run returned, once it returned.
    returned: Rc<RefCell<Option<Result<Outcome, print::Error>>>>,
    /// The result the operation's `done` gave, once it fired.
    done: Rc<Cell<Option<gtk::PrintOperationResult>>>,
    /// Whether a handler of `preview` connected after the program's ran:
    /// GTK runs them, and then its own preview, only where the program's
    /// did not answer that it shows the preview itself.
    unhandled: Rc<Cell<bool>>,
}

impl PrintRun {
    /// Runs a new operation for `page` of `window` as `action` asks,
    /// without waiting.
    fn started(window: &Window, page: &Page, action: gtk::PrintOperationAction) -> Self {
        Self::with(gtk::PrintOperation::new(), window, page, action)
    }

    /// Runs `operation` for `page` of `window` as `action` asks, without
    /// waiting.
    fn with(
        operation: gtk::PrintOperation,
        window: &Window,
        page: &Page,
        action: gtk::PrintOperationAction,
    ) -> Self {
        let unhandled = Rc::new(Cell::new(false));
        operation.connect_local("preview", true, {
            let unhandled = Rc::clone(&unhandled);
            move |_| {
                unhandled.set(true);
                Some(false.to_value())
            }
        });
        let done = Rc::new(Cell::new(None));
        operation.connect_done({
            let done = Rc::clone(&done);
            move |_, result| done.set(Some(result))
        });
        let returned = Rc::new(RefCell::new(None));
        glib::spawn_future_local({
            let operation = operation.clone();
            let window = window.clone().upcast::<gtk::Window>();
            let page = page.clone();
            let returned = Rc::clone(&returned);
            async move {
                let result = print::run(&operation, &window, &page, action).await;
                returned.replace(Some(result));
            }
        });
        Self {
            operation,
            returned,
            done,
            unhandled,
        }
    }

    /// Waits for the run's end: its outcome, which the test requires to be
    /// one.
    fn outcome(&self) -> Outcome {
        until("the run's end", || self.returned.borrow().is_some());
        match self.returned.take() {
            Some(Ok(outcome)) => outcome,
            Some(Err(error)) => panic!("the run failed: {}", said(&error)),
            None => unreachable!("the wait ended on the run's return"),
        }
    }
}

/// How many pages the print of `page`'s document has, exported as a PDF
/// into `output` without a dialog by the same handlers as every print: the
/// count GtkSourceView's compositor gave the operation for that text and
/// paper.
fn laid_out_pages(window: &Window, page: &Page, output: &Path) -> i32 {
    let file = output.join("exported.pdf");
    let operation = gtk::PrintOperation::new();
    operation.set_export_filename(&file);
    let running = PrintRun::with(operation, window, page, gtk::PrintOperationAction::Export);
    assert_eq!(running.outcome(), Outcome::Printed);
    let exported = std::fs::read(&file).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(exported.starts_with(b"%PDF"), "no PDF was exported");
    running.operation.property::<i32>("n-pages")
}

/// The preview `running` shows over `window`, once its pages are laid out.
fn shown_preview(window: &Window, running: &PrintRun) -> Preview {
    until("the preview", || {
        window.visible_dialog().and_downcast::<Preview>().is_some()
    });
    let preview = window
        .visible_dialog()
        .and_downcast::<Preview>()
        .unwrap_or_else(|| panic!("the preview closed"));
    until("the pages laid out", || preview.is_ready());
    assert!(
        !running.unhandled.get(),
        "GTK's own preview was asked for: the program did not show it"
    );
    preview
}

/// The text "Page N of M" the preview's bar shows.
fn bar_text(preview: &Preview) -> String {
    of_type::<gtk::Label>(preview)
        .into_iter()
        .map(|label| label.label().to_string())
        .find(|text| text.starts_with("Page"))
        .unwrap_or_else(|| panic!("the preview says no page"))
}

/// What the bar says of page `shown` of `count`.
fn page_of(shown: usize, count: usize) -> String {
    filled(PAGE_SHOWN, &[&shown.to_string(), &count.to_string()])
}

/// Closes `preview` and waits for `running`'s end: a preview, ended by
/// `done` as a print is.
fn end_by_closing(preview: &Preview, running: &PrintRun) {
    preview.close();
    assert_eq!(running.outcome(), Outcome::Previewed);
    assert_eq!(running.done.get(), Some(gtk::PrintOperationResult::Apply));
}

/// The window, its page holding `text`, and no print settings kept.
fn printing(text: &str) -> (Window, Page) {
    forget_settings();
    let window = window();
    let page = page(&window);
    page.document().set_text(text);
    (window, page)
}

/// Ends a test: the document left unmodified, the window gone, the kept
/// settings removed.
fn leave_test(window: &Window, page: &Page) {
    page.document().set_modified(false);
    window.destroy();
    settled();
    forget_settings();
}

/// Boundary value analysis on the page break: the number of lines one page
/// holds, `L`, is found by exporting the document as a PDF -- the oracle is
/// the page count GtkSourceView's compositor gives the print for the same
/// text and paper -- and a document of exactly `L` lines is previewed as "Page 1 of
/// 1", one of `L + 1` as "Page 1 of 2". The preview is the program's own
/// widget, and no handler GTK runs only for a preview left to it ran.
fn page_boundary() {
    let output = scratch();
    let (window, page) = printing("");
    let pages_of = |count: usize| {
        page.document().set_text(&lines(count));
        laid_out_pages(&window, &page, output.path())
    };
    // The first count of lines that needs a second page, by bisection: one
    // line fits one page, and 512 lines do not.
    let (mut fitting, mut overflowing) = (1, 512);
    assert_eq!(pages_of(fitting), 1);
    assert!(pages_of(overflowing) > 1);
    while overflowing - fitting > 1 {
        let middle = usize::midpoint(fitting, overflowing);
        if pages_of(middle) == 1 {
            fitting = middle;
        } else {
            overflowing = middle;
        }
    }
    assert_eq!(pages_of(fitting + 1), 2);
    for (count, pages) in [(fitting, 1), (fitting + 1, 2)] {
        page.document().set_text(&lines(count));
        let running = PrintRun::started(&window, &page, gtk::PrintOperationAction::Preview);
        let preview = shown_preview(&window, &running);
        assert_eq!(preview.type_().name(), "AtomosTextEditorPrintPreview");
        assert_eq!(
            (preview.shown_page(), preview.page_count()),
            (1, pages),
            "{count} lines"
        );
        assert_eq!(bar_text(&preview), page_of(1, pages));
        end_by_closing(&preview, &running);
    }
    leave_test(&window, &page);
}

/// The button of `preview` that activates `action`.
fn button_of(preview: &Preview, action: &str) -> gtk::Button {
    of_type::<gtk::Button>(preview)
        .into_iter()
        .find(|button| button.action_name().as_deref() == Some(action))
        .unwrap_or_else(|| panic!("no button activates {action}"))
}

/// Presses `key` on `preview`: the action its key binding names, activated
/// as GTK's shortcut controller activates it.
fn press_key(preview: &Preview, key: gdk::Key) {
    let controllers = preview.observe_controllers();
    let shortcut = (0..controllers.n_items())
        .filter_map(|position| {
            controllers
                .item(position)
                .and_downcast::<gtk::ShortcutController>()
        })
        .flat_map(|controller| {
            (0..controller.n_items()).filter_map(move |position| {
                controller.item(position).and_downcast::<gtk::Shortcut>()
            })
        })
        .find(|shortcut| {
            shortcut
                .trigger()
                .and_downcast::<gtk::KeyvalTrigger>()
                .is_some_and(|trigger| trigger.keyval() == key && trigger.modifiers().is_empty())
        })
        .unwrap_or_else(|| panic!("no key binding of {key:?}"));
    let action = shortcut
        .action()
        .unwrap_or_else(|| panic!("the binding of {key:?} does nothing"));
    action.activate(
        gtk::ShortcutActionFlags::empty(),
        preview,
        shortcut.arguments().as_ref(),
    );
    settled();
}

/// State transition testing of the page shown, over a document of three
/// pages or more: each button and each key moves to the page its name
/// says, the bar and the page's accessible name say "Page N of M", and at
/// the first and the last page the buttons that lead out are off and the
/// keys leave the page where it is. The oracle is the transition table:
/// previous and Page Up `N - 1` but at 1, next and Page Down `N + 1` but at
/// `M`, Home 1, End `M`.
fn turning() {
    let (window, page) = printing(&lines(400));
    let running = PrintRun::started(&window, &page, gtk::PrintOperationAction::Preview);
    let preview = shown_preview(&window, &running);
    let count = preview.page_count();
    assert!(count >= 3, "400 lines on {count} page(s)");
    let previous = button_of(&preview, "preview.previous");
    let next = button_of(&preview, "preview.next");
    let at = |shown: usize| {
        assert_eq!(preview.shown_page(), shown);
        assert_eq!(bar_text(&preview), page_of(shown, count));
        assert!(gtk::test_accessible_has_property(
            &preview.page_area(),
            gtk::AccessibleProperty::Label
        ));
        assert_eq!(previous.is_sensitive(), shown > 1, "previous at {shown}");
        assert_eq!(next.is_sensitive(), shown < count, "next at {shown}");
    };
    at(1);
    previous.emit_clicked();
    settled();
    at(1);
    press_key(&preview, gdk::Key::Page_Up);
    at(1);
    next.emit_clicked();
    settled();
    at(2);
    press_key(&preview, gdk::Key::Page_Down);
    at(3);
    press_key(&preview, gdk::Key::End);
    at(count);
    next.emit_clicked();
    settled();
    at(count);
    press_key(&preview, gdk::Key::Page_Down);
    at(count);
    press_key(&preview, gdk::Key::KP_Page_Up);
    at(count - 1);
    previous.emit_clicked();
    settled();
    at(count - 2);
    press_key(&preview, gdk::Key::Home);
    at(1);
    press_key(&preview, gdk::Key::KP_End);
    at(count);
    press_key(&preview, gdk::Key::KP_Home);
    at(1);
    press_key(&preview, gdk::Key::KP_Page_Down);
    at(2);
    end_by_closing(&preview, &running);
    leave_test(&window, &page);
}

/// The red, green and blue of the pixel at `x`, `y` of `pixels`, rows of
/// `stride` bytes of red, green, blue and alpha.
fn pixel(pixels: &[u8], stride: usize, x: usize, y: usize) -> [u8; 3] {
    let start = y * stride + x * 4;
    [pixels[start], pixels[start + 1], pixels[start + 2]]
}

/// `area` drawn as its frame draws it -- its CSS box, then the operation's
/// drawing -- into a texture of its size.
fn drawn(area: &gtk::DrawingArea) -> gdk::Texture {
    // Shown once laid out, the page is placed by the next frame.
    until("the page placed", || area.is_mapped() && area.width() > 0);
    let frame = area
        .parent()
        .unwrap_or_else(|| panic!("the page is in no frame"));
    let bounds = area
        .compute_bounds(&frame)
        .unwrap_or_else(|| panic!("the page has no place in its frame"));
    let snapshot = gtk::Snapshot::new();
    frame.snapshot_child(area, &snapshot);
    let node = snapshot
        .to_node()
        .unwrap_or_else(|| panic!("the page drew nothing"));
    let renderer = gsk::CairoRenderer::new();
    renderer
        .realize_for_display(&area.display())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let texture = renderer.render_texture(&node, Some(&bounds));
    renderer.unrealize();
    texture
}

/// A picture oracle on the page drawn: the drawing area, rendered as the
/// frame draws it, holds dark pixels -- the text the operation draws -- and
/// the right of the page's body, beyond the end of its short lines and
/// above the footer, where the compositor draws nothing, is white: the
/// paper. A page drawn blank, or on the view's background, fails
/// one or the other.
fn drawn_page() {
    let (window, page) = printing(&lines(60).replace("line", "WWWWWWWW"));
    let running = PrintRun::started(&window, &page, gtk::PrintOperationAction::Preview);
    let preview = shown_preview(&window, &running);
    let texture = drawn(&preview.page_area());
    let mut downloader = gdk::TextureDownloader::new(&texture);
    downloader.set_format(gdk::MemoryFormat::R8g8b8a8);
    let (bytes, stride) = downloader.download_bytes();
    let width = usize::try_from(texture.width()).unwrap_or_default();
    let height = usize::try_from(texture.height()).unwrap_or_default();
    assert!(width > 50 && height > 50, "a page of {width} by {height}");
    let dark = (0..height)
        .flat_map(|y| (0..width).map(move |x| (x, y)))
        .filter(|&(x, y)| pixel(&bytes, stride, x, y).iter().all(|&value| value < 128))
        .count();
    assert!(dark > 100, "{dark} dark pixels: the page is drawn blank");
    // The lines are short and the footer is at the foot: the right of the
    // page's body is paper alone.
    let margin = (width * 75 / 100)..(width * 97 / 100);
    let rows = (height * 10 / 100)..(height * 85 / 100);
    let unwhite: Vec<(usize, usize)> = rows
        .flat_map(|y| margin.clone().map(move |x| (x, y)))
        .filter(|&(x, y)| pixel(&bytes, stride, x, y).iter().any(|&value| value < 245))
        .collect();
    assert_eq!(unwhite, Vec::new(), "the margin is not white paper");
    end_by_closing(&preview, &running);
    leave_test(&window, &page);
}

/// State transition from shown to ended by the person: closing the dialog
/// ends the preview, which the operation's `done` says, with the result of
/// a print applied; the program's run returns that the document was
/// previewed, and the dialog is gone from the window.
fn closing_ends() {
    let (window, page) = printing(&lines(3));
    let running = PrintRun::started(&window, &page, gtk::PrintOperationAction::Preview);
    let preview = shown_preview(&window, &running);
    assert_eq!(running.done.get(), None, "the preview ended while shown");
    end_by_closing(&preview, &running);
    assert!(window.visible_dialog().is_none());
    leave_test(&window, &page);
}

/// State transition from shown to ended by the operation: where the
/// operation ends the preview itself -- `end_preview` called on it, as GTK
/// may -- the dialog closes, and the run returns as from a closed preview.
fn ended_closes() {
    let (window, page) = printing(&lines(3));
    let running = PrintRun::started(&window, &page, gtk::PrintOperationAction::Preview);
    let preview = shown_preview(&window, &running);
    let closings = Rc::new(Cell::new(0));
    preview.connect_closed({
        let closings = Rc::clone(&closings);
        move |_| closings.set(closings.get() + 1)
    });
    running.operation.end_preview();
    assert_eq!(running.outcome(), Outcome::Previewed);
    until("the dialog closed", || closings.get() == 1);
    assert!(window.visible_dialog().is_none());
    assert_eq!(running.done.get(), Some(gtk::PrintOperationResult::Apply));
    leave_test(&window, &page);
}

/// Runs the main context one source at a time until `done`, within an
/// answer's bound, without running what is pending after.
fn stepped_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let context = glib::MainContext::default();
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen");
        if !context.iteration(false) {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the main context turned, every 5 ms while idle, until it holds; the event it should wait on instead: iteration(true), its timeout a source of the remaining bound"
            )]
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// State transition from laying out to ended: a preview closed before its
/// pages are laid out -- a long document, closed as soon as the dialog
/// shows -- ends once they are, and the run returns. The oracle is the
/// order the test sees: closed while not laid out, then `done`.
fn closed_early() {
    let (window, page) = printing(&lines(6000));
    let running = PrintRun::started(&window, &page, gtk::PrintOperationAction::Preview);
    stepped_until("the preview", || {
        window.visible_dialog().and_downcast::<Preview>().is_some()
    });
    let preview = window
        .visible_dialog()
        .and_downcast::<Preview>()
        .unwrap_or_else(|| panic!("the preview closed"));
    let ready_when_closed = Rc::new(Cell::new(None));
    preview.connect_closed({
        let ready_when_closed = Rc::clone(&ready_when_closed);
        move |preview| ready_when_closed.set(Some(preview.is_ready()))
    });
    preview.close();
    stepped_until("the dialog closed", || ready_when_closed.get().is_some());
    assert_eq!(
        ready_when_closed.get(),
        Some(false),
        "laid out before closed"
    );
    assert_eq!(running.done.get(), None, "ended before laid out");
    assert_eq!(running.outcome(), Outcome::Previewed);
    assert!(preview.is_ready());
    assert!(!running.unhandled.get());
    leave_test(&window, &page);
}

/// Equivalence classes of the print settings' page ranges: a range that
/// selects the first of two pages or more is previewed as "Page 1 of 1",
/// both buttons off; a range past the document's pages selects none, and
/// GTK cancels the operation as it cancels such a print -- the preview
/// shown closes with it, the run returns that nothing was printed, and no
/// settings are kept.
fn selected_pages() {
    let (window, page) = printing(&lines(400));
    keep_ranges(&[gtk::PageRange::new(0, 0)]);
    let running = PrintRun::started(&window, &page, gtk::PrintOperationAction::Preview);
    let preview = shown_preview(&window, &running);
    assert_eq!((preview.shown_page(), preview.page_count()), (1, 1));
    assert_eq!(bar_text(&preview), page_of(1, 1));
    assert!(!button_of(&preview, "preview.previous").is_sensitive());
    assert!(!button_of(&preview, "preview.next").is_sensitive());
    end_by_closing(&preview, &running);
    forget_settings();
    keep_ranges(&[gtk::PageRange::new(90, 99)]);
    let running = PrintRun::started(&window, &page, gtk::PrintOperationAction::Preview);
    stepped_until("the preview", || {
        window.visible_dialog().and_downcast::<Preview>().is_some()
    });
    let kept = application::data_directory().join("print-settings");
    let written = std::fs::read(&kept).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(running.outcome(), Outcome::Cancelled);
    assert_eq!(running.done.get(), Some(gtk::PrintOperationResult::Cancel));
    until("the preview closed", || window.visible_dialog().is_none());
    assert!(!running.unhandled.get());
    assert_eq!(
        std::fs::read(&kept).unwrap_or_else(|error| panic!("{}", said(&error))),
        written,
        "a cancelled preview kept its settings"
    );
    leave_test(&window, &page);
}

/// Equivalence class of the window's size at its minimum, 360 by 294
/// pixels: with the preview open the window is drawn no larger and nothing
/// warns (the kit's layout oracle), and no control of the dialog is
/// unnamed (the kit's accessibility oracle); the turning buttons take the
/// keyboard's focus and say what they do.
fn smallest_window() {
    let (window, page) = printing(&lines(100));
    let running = PrintRun::started(&window, &page, gtk::PrintOperationAction::Preview);
    let preview = shown_preview(&window, &running);
    assert_eq!(layout::fits(&window, 360, 294), Vec::<String>::new());
    assert_eq!(accessibility::unnamed(&preview), Vec::<String>::new());
    for action in ["preview.previous", "preview.next"] {
        let button = button_of(&preview, action);
        assert!(
            button.is_focusable() && button.tooltip_text().is_some(),
            "{action}"
        );
    }
    end_by_closing(&preview, &running);
    leave_test(&window, &page);
}
