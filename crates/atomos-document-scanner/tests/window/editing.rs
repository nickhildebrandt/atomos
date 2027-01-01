// SPDX-License-Identifier: GPL-3.0-or-later

//! The pages edited: turned left and right, cropped to each paper of the
//! crop menu or a crop of the person's own, the crop turned, dragged by
//! its middle, its edges and its corners; moved, deleted and reordered in
//! each of the five ways of the reordering dialog. A page's view alone:
//! what it draws of a page without its picture, turned, cropped and
//! selected, and the size it asks.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::picture;
use atomos_document_scanner::messages;
use atomos_document_scanner::page_item::PageItem;
use atomos_document_scanner::page_view::{self, Edge, Grip, PageView};
use atomos_document_scanner::scanning;
use atomos_document_scanner::window::Window;
use atomos_document_scanner_model::book::{Book, Every};
use atomos_document_scanner_model::page::{self, CropChoice, Page};
use atomos_document_scanner_model::pixels::Rotation;
use atomos_quantity_notation::paper::PAPERS;

use super::service::{
    PAPER_DPI, PAPER_HEIGHT, PAPER_WIDTH, ScanService, Script, Shade, Step, paper, photo_jpeg,
    png_of,
};
use super::{
    act, catalogued, descendants, dialog_of, drained, enabled, page_views, respond, said, scanned,
    select, selected, text, until,
};

/// The tests of this module.
pub(crate) fn editing_tests() -> Vec<Test> {
    vec![
        Test::new("pages_are_turned_left_and_right", turned),
        Test::new("every_crop_of_the_menu_is_set_and_shown", crops),
        Test::new("the_crop_is_turned_about_its_centre", crop_turned),
        Test::new(
            "without_its_crop_action_the_page_actions_still_follow",
            crop_action_gone,
        ),
        Test::new("a_crop_dragged_follows_the_pointer", dragged),
        Test::new(
            "a_drag_begun_outside_the_crop_moves_nothing",
            dragged_outside,
        ),
        Test::new(
            "a_drag_whose_page_goes_away_moves_nothing",
            dragged_page_gone,
        ),
        Test::new(
            "a_crop_said_of_no_page_of_the_document_changes_none",
            dragged_astray,
        ),
        Test::new("a_drag_moves_the_edges_it_holds", drag_arithmetic),
        Test::new("pages_are_moved_within_the_document", moved),
        Test::new("the_page_selected_is_deleted", deleted),
        Test::new("every_reordering_is_offered_and_done", reordered),
        Test::new("without_a_page_selected_no_edit_is_made", unselected),
        Test::new(
            "the_list_s_factory_passes_over_other_objects",
            factory_guarded,
        ),
        Test::new("a_page_view_alone_draws_what_it_holds", view_alone),
        Test::new("a_page_item_tells_each_change_once", told),
    ]
}

/// A window of `service`'s scanner with one page of each of `shades`, and a
/// photograph after them where `photo`.
pub(crate) fn with_pages(service: &ScanService, shades: &[Shade], photo: bool) -> Window {
    with_pages_by(service, shades, photo, super::clock())
}

/// [`with_pages`], its window dating a document saved by `clock`.
pub(crate) fn with_pages_by(
    service: &ScanService,
    shades: &[Shade],
    photo: bool,
    clock: atomos_system_clock::SystemClock,
) -> Window {
    service.script(|script| {
        let mut steps: Vec<Step> = shades
            .iter()
            .map(|shade| Step::Page("image/png", paper(*shade)))
            .collect();
        if photo {
            steps.push(Step::Page("image/jpeg", photo_jpeg()));
        }
        steps.push(Step::Finished(false));
        script.scans.push_back(steps);
    });
    let window = super::opened_by(service, &super::fresh_settings(), clock);
    scanned(&window, "adf");
    window
}

/// The page at `index` of `window`'s document.
#[track_caller]
fn page_at(window: &Window, index: usize) -> Page {
    window
        .pages()
        .get(index)
        .cloned()
        .unwrap_or_else(|| panic!("no page {index}"))
}

/// Whether each item of `window` shows its page of the document.
fn items_follow(window: &Window) -> bool {
    let shown: Vec<Option<Page>> = window.items().iter().map(PageItem::page).collect();
    let pages: Vec<Option<Page>> = window.pages().into_iter().map(Some).collect();
    shown == pages
}

/// Turned right, the page and its picture are a quarter turned; turned left
/// twice, a quarter the other way; only the page selected turns.
fn turned() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue, Shade::Green], false);
    // Laid out upright first, so that the turn has a measure to undo: a
    // turn its view was never told of left the page in its upright cell.
    let shape = || {
        page_views(&window).first().map_or_else(
            || panic!("no page shown"),
            |view| (view.width(), view.height()),
        )
    };
    let upright = shape();
    assert!(upright.0 < upright.1, "{upright:?}");
    select(&window, 0);
    act(&window, "win.rotate-right", None);
    assert_eq!(page_at(&window, 0).rotation(), Rotation::Right);
    assert_eq!(window.items().first().map(PageItem::rotation), Some(90));
    // The list lays the page out turned, in the next frame: wider than
    // high, as a page upright is higher than wide.
    assert_eq!(landscape(&window), [true, false]);
    act(&window, "win.rotate-left", None);
    assert_eq!(landscape(&window), [false, false]);
    act(&window, "win.rotate-left", None);
    assert_eq!(page_at(&window, 0).rotation(), Rotation::Left);
    assert_eq!(window.items().first().map(PageItem::rotation), Some(270));
    assert_eq!(landscape(&window), [true, false]);
    assert_eq!(page_at(&window, 1).rotation(), Rotation::Upright);
    assert!(items_follow(&window));
    window.destroy();
}

/// Whether each page of `window` is laid out wider than it is high, in the
/// order the list shows them, once the window is drawn.
fn landscape(window: &Window) -> Vec<bool> {
    page_views(window)
        .iter()
        .map(|view| view.width() > view.height())
        .collect()
}

/// Verifies: a page item tells each property that changes as a page is
/// shown on it, once each, so that its view measures and draws again on
/// what it is told. Technique: a scenario, a page decoded by the decode
/// helper shown turned and cropped in turn. Oracle: the names of the
/// properties notified.
fn told() {
    let (scan, _) = page::Scan::taken(
        &crate::decode_helper(),
        "image/png",
        paper(Shade::Blue),
        PAPER_DPI,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut page = Page::new(scan);
    let item = PageItem::new(page.clone());
    let names = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
    item.connect_notify_local(None, {
        let names = std::rc::Rc::clone(&names);
        move |_, property| names.borrow_mut().push(property.name().to_owned())
    });
    item.show(page.clone());
    assert_eq!(names.take(), Vec::<String>::new(), "nothing changed");
    page.rotate_right();
    item.show(page.clone());
    assert_eq!(names.take(), ["rotation"]);
    page.set_crop(CropChoice::Paper(catalogued("iso_a6_105x148mm")));
    item.show(page.clone());
    assert_eq!(
        names.take(),
        ["has-crop", "crop-x", "crop-y", "crop-width", "crop-height"]
    );
    item.show(page.clone());
    assert_eq!(names.take(), Vec::<String>::new(), "nothing changed");
    page.set_crop(CropChoice::None);
    item.show(page);
    assert_eq!(names.take(), ["has-crop"]);
}

/// Each crop of the menu crops the page selected as the model crops it,
/// the menu's state and the item following; a word the menu does not name
/// changes nothing; none takes the crop away.
fn crops() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue], false);
    let state = || {
        window
            .action_state("crop")
            .and_then(|state| state.get::<String>())
    };
    assert_eq!(state().as_deref(), Some("none"));
    // The menu offers None, the one catalogue's papers in its order by
    // their names, and Custom (§5d rule 55).
    let notation = atomos_desktop_kit::numbers::notation();
    let choices = crop_choices(&window);
    let targets: Vec<&str> = choices.iter().map(|(_, target)| target.as_str()).collect();
    let mut expected = vec!["none"];
    expected.extend(PAPERS.iter().map(|paper| paper.name));
    expected.push("custom");
    assert_eq!(targets, expected);
    for (paper, (label, _)) in PAPERS.iter().zip(&choices[1..]) {
        assert_eq!(label, &paper.titled(&notation));
    }
    let words = PAPERS.iter().map(|paper| paper.name).chain(["custom"]);
    for word in words {
        act(&window, "win.crop", Some(&word.to_variant()));
        let mut expected = page_at(&window, 0);
        let choice = CropChoice::of(word).unwrap_or_else(|| panic!("{word} is a crop"));
        expected.set_crop(choice);
        assert_eq!(page_at(&window, 0), expected, "{word}");
        assert_eq!(page_at(&window, 0).crop_choice(), choice, "{word}");
        assert_eq!(state().as_deref(), Some(word));
        let item = window
            .items()
            .first()
            .cloned()
            .unwrap_or_else(|| panic!("an item"));
        let rectangle = expected
            .crop()
            .unwrap_or_else(|| panic!("{word} crops"))
            .rectangle;
        assert!(item.has_crop());
        assert!(
            (item.crop_width() - f64::from(rectangle.width) / f64::from(expected.width())).abs()
                < 1e-9,
            "{word}"
        );
    }
    act(&window, "win.crop", Some(&"sideways".to_variant()));
    assert_eq!(page_at(&window, 0).crop_choice(), CropChoice::Custom);
    act(&window, "win.crop", Some(&"none".to_variant()));
    assert_eq!(page_at(&window, 0).crop(), None);
    assert!(!window.items().iter().any(PageItem::has_crop));
    assert_eq!(state().as_deref(), Some("none"));
    window.destroy();
}

/// The crop turned is the model's turned crop, and the page stays as it
/// was turned.
fn crop_turned() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Green], false);
    act(&window, "win.crop", Some(&"iso_a5_148x210mm".to_variant()));
    let mut expected = page_at(&window, 0);
    expected.rotate_crop();
    act(&window, "win.rotate-crop", None);
    assert_eq!(page_at(&window, 0), expected);
    let rectangle = expected
        .crop()
        .unwrap_or_else(|| panic!("a crop"))
        .rectangle;
    assert!(rectangle.width > rectangle.height);
    window.destroy();
}

/// The drag gesture of `view`.
fn drag_of(view: &PageView) -> gtk::GestureDrag {
    view.observe_controllers()
        .iter::<glib::Object>()
        .flatten()
        .find_map(|controller| controller.downcast::<gtk::GestureDrag>().ok())
        .unwrap_or_else(|| panic!("a page view follows drags"))
}

/// Drags the crop of `view` from `(x, y)` by `(dx, dy)`, as GTK says a
/// drag: begun, moved, ended.
fn drag(view: &PageView, (x, y): (f64, f64), (dx, dy): (f64, f64)) {
    let gesture = drag_of(view);
    gesture.emit_by_name::<()>("drag-begin", &[&x, &y]);
    gesture.emit_by_name::<()>("drag-update", &[&(dx / 2.0), &(dy / 2.0)]);
    gesture.emit_by_name::<()>("drag-update", &[&dx, &dy]);
    gesture.emit_by_name::<()>("drag-end", &[&dx, &dy]);
    drained();
}

/// Where in `view` the crop's left, top, right and bottom edges are drawn.
fn crop_edges(view: &PageView) -> (f64, f64, f64, f64) {
    let item = view.item().unwrap_or_else(|| panic!("a page shown"));
    let (left, top, width, height) = view.placed(f64::from(view.width()), f64::from(view.height()));
    let crop_left = left + item.crop_x() * width;
    let crop_top = top + item.crop_y() * height;
    (
        crop_left,
        crop_top,
        crop_left + item.crop_width() * width,
        crop_top + item.crop_height() * height,
    )
}

/// The page shown's width and height in `view`.
fn shown_size(view: &PageView) -> (f64, f64) {
    let (_, _, width, height) = view.placed(f64::from(view.width()), f64::from(view.height()));
    (width, height)
}

/// A crop dragged by its middle moves whole; by its right edge, that edge
/// moves, held within the page; by its top left corner, both those edges.
/// A paper's crop moved whole stays the paper; one whose edge moved is the
/// person's own. The page is changed as its view showed it.
fn dragged() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue], false);
    act(&window, "win.crop", Some(&"iso_a6_105x148mm".to_variant()));
    let view = page_views(&window)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("a page drawn"));
    let (width, height) = shown_size(&view);
    let before = page_at(&window, 0)
        .crop()
        .unwrap_or_else(|| panic!("a crop"));
    let (left, top, right, bottom) = crop_edges(&view);
    let middle = (f64::midpoint(left, right), f64::midpoint(top, bottom));
    assert_eq!(
        view.grip_at(middle.0, middle.1),
        Some(Grip {
            across: Edge::Neither,
            down: Edge::Neither
        })
    );
    drag(&view, middle, (-width * 0.05, height * 0.05));
    let moved = page_at(&window, 0)
        .crop()
        .unwrap_or_else(|| panic!("a crop"));
    assert_eq!(
        page_at(&window, 0).crop_choice(),
        CropChoice::Paper(catalogued("iso_a6_105x148mm"))
    );
    assert!(moved.rectangle.x < before.rectangle.x);
    assert!(moved.rectangle.y > before.rectangle.y);
    assert_eq!(
        (moved.rectangle.width, moved.rectangle.height),
        (before.rectangle.width, before.rectangle.height)
    );
    let (_, top, right, bottom) = crop_edges(&view);
    let edge = (right, f64::midpoint(top, bottom));
    assert_eq!(
        view.grip_at(edge.0, edge.1),
        Some(Grip {
            across: Edge::End,
            down: Edge::Neither
        })
    );
    drag(&view, edge, (width, 0.0));
    let page = page_at(&window, 0);
    let widened = page.crop().unwrap_or_else(|| panic!("a crop")).rectangle;
    assert_eq!(widened.x + widened.width, page.width());
    assert_eq!(page.crop_choice(), CropChoice::Custom);
    let (left, top, _, bottom) = crop_edges(&view);
    assert_eq!(
        view.grip_at(left, bottom).map(|grip| grip.down),
        Some(Edge::End)
    );
    drag(&view, (left, top), (-width, -height));
    let page = page_at(&window, 0);
    let cornered = page.crop().unwrap_or_else(|| panic!("a crop")).rectangle;
    assert_eq!((cornered.x, cornered.y), (0, 0));
    assert_eq!(cornered.x + cornered.width, page.width());
    assert!(items_follow(&window));
    window.destroy();
}

/// A drag begun outside the crop, or on a page without one, moves no crop.
fn dragged_outside() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Red], false);
    let view = page_views(&window)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("a page drawn"));
    let (left, top, _, _) = view.placed(f64::from(view.width()), f64::from(view.height()));
    assert_eq!(view.grip_at(left + 2.0, top + 2.0), None);
    drag(&view, (left + 2.0, top + 2.0), (20.0, 20.0));
    assert_eq!(page_at(&window, 0).crop(), None);
    act(&window, "win.crop", Some(&"iso_a6_105x148mm".to_variant()));
    let before = page_at(&window, 0);
    assert_eq!(view.grip_at(left + 2.0, top + 2.0), None);
    drag(&view, (left + 2.0, top + 2.0), (20.0, 20.0));
    assert_eq!(page_at(&window, 0), before);
    window.destroy();
}

/// A drag whose page the view stops showing while it is under way moves
/// no crop and says none.
fn dragged_page_gone() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue], false);
    act(&window, "win.crop", Some(&"iso_a6_105x148mm".to_variant()));
    let before = window.pages();
    let view = page_views(&window)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("a page drawn"));
    let item = view.item().unwrap_or_else(|| panic!("a page shown"));
    let crop = item.crop_x();
    let (left, top, right, bottom) = crop_edges(&view);
    let middle = (f64::midpoint(left, right), f64::midpoint(top, bottom));
    let said = std::rc::Rc::new(std::cell::Cell::new(0_u32));
    let counted = said.clone();
    let handler = view.connect_closure(
        "crop-dragged",
        false,
        glib::closure_local!(move |_: PageView, _: f64, _: f64, _: f64, _: f64| {
            counted.set(counted.get() + 1);
        }),
    );
    let gesture = drag_of(&view);
    gesture.emit_by_name::<()>("drag-begin", &[&middle.0, &middle.1]);
    view.show(None);
    gesture.emit_by_name::<()>("drag-update", &[&10.0_f64, &10.0_f64]);
    gesture.emit_by_name::<()>("drag-end", &[&10.0_f64, &10.0_f64]);
    view.disconnect(handler);
    view.show(Some(&item));
    drained();
    assert_eq!(said.get(), 0);
    assert!((item.crop_x() - crop).abs() < f64::EPSILON);
    assert_eq!(window.pages(), before);
    window.destroy();
}

/// A crop said by a view that shows no page, or a page not the document's,
/// changes no page.
fn dragged_astray() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue], false);
    act(&window, "win.crop", Some(&"custom".to_variant()));
    let before = window.pages();
    let view = page_views(&window)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("a page drawn"));
    let item = view.item().unwrap_or_else(|| panic!("a page shown"));
    let crop = (0.0_f64, 0.0_f64, 0.5_f64, 0.5_f64);
    view.show(None);
    view.emit_by_name::<()>("crop-dragged", &[&crop.0, &crop.1, &crop.2, &crop.3]);
    let stranger = PageItem::new(page_at(&window, 0));
    view.show(Some(&stranger));
    view.emit_by_name::<()>("crop-dragged", &[&crop.0, &crop.1, &crop.2, &crop.3]);
    view.show(Some(&item));
    drained();
    assert_eq!(window.pages(), before);
    window.destroy();
}

/// The crop a drag leaves: moved whole, held within the page; an edge
/// moved, held within the page and never smaller than a fiftieth of it.
fn drag_arithmetic() {
    let whole = Grip {
        across: Edge::Neither,
        down: Edge::Neither,
    };
    assert!(whole.whole());
    let start = (0.25, 0.25, 0.5, 0.5);
    assert_eq!(
        page_view::dragged(start, whole, (0.1, -0.1)),
        (0.35, 0.15, 0.5, 0.5)
    );
    assert_eq!(
        page_view::dragged(start, whole, (1.0, -1.0)),
        (0.5, 0.0, 0.5, 0.5)
    );
    let right = Grip {
        across: Edge::End,
        down: Edge::Neither,
    };
    assert!(!right.whole());
    assert_eq!(
        page_view::dragged(start, right, (1.0, 1.0)),
        (0.25, 0.25, 0.75, 0.5)
    );
    let (_, _, width, _) = page_view::dragged(start, right, (-1.0, 0.0));
    assert!((width - 0.02).abs() < 1e-9);
    let corner = Grip {
        across: Edge::Start,
        down: Edge::Start,
    };
    let (x, y, width, height) = page_view::dragged(start, corner, (1.0, -1.0));
    assert!((x - 0.73).abs() < 1e-9);
    assert!((width - 0.02).abs() < 1e-9);
    assert_eq!((y, height), (0.0, 0.75));
    let bottom = Grip {
        across: Edge::Neither,
        down: Edge::End,
    };
    assert_eq!(
        page_view::dragged(start, bottom, (0.5, 0.1)),
        (0.25, 0.25, 0.5, 0.6)
    );
    // A crop already thinner than the smallest -- a turned crop or a
    // draft's -- keeps its size at the page's edges, and the page's whole
    // width moves nowhere.
    let thin = (0.0, 0.0, 1.0, 0.01);
    let top = Grip {
        across: Edge::Neither,
        down: Edge::Start,
    };
    assert_eq!(page_view::dragged(thin, top, (0.0, 0.5)), thin);
    let low = (0.0, 0.995, 1.0, 0.005);
    assert_eq!(
        page_view::dragged(low, bottom, (0.0, -0.5)),
        (0.0, 0.995, 1.0, 1.0 - 0.995)
    );
    assert_eq!(
        page_view::dragged(thin, whole, (0.3, 0.2)),
        (0.0, 0.2, 1.0, 0.01)
    );
}

/// The page selected moves left and right with its picture and stays
/// selected; at either end, it stays.
fn moved() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue, Shade::Green, Shade::Red], false);
    let original = window.pages();
    select(&window, 0);
    act(&window, "win.move-left", None);
    assert_eq!(window.pages(), original);
    act(&window, "win.move-right", None);
    assert_eq!(
        window.pages(),
        [
            original[1].clone(),
            original[0].clone(),
            original[2].clone()
        ]
    );
    assert_eq!(selected(&window), 1);
    select(&window, 2);
    act(&window, "win.move-right", None);
    assert_eq!(selected(&window), 2);
    act(&window, "win.move-left", None);
    assert_eq!(
        window.pages(),
        [
            original[1].clone(),
            original[2].clone(),
            original[0].clone()
        ]
    );
    assert_eq!(selected(&window), 1);
    assert!(items_follow(&window));
    window.destroy();
}

/// The page selected is deleted with its picture; once the last is gone,
/// no page can be edited or saved.
fn deleted() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue, Shade::Green], false);
    let original = window.pages();
    select(&window, 0);
    act(&window, "win.delete-page", None);
    assert_eq!(window.pages(), [original[1].clone()]);
    assert!(items_follow(&window));
    act(&window, "win.delete-page", None);
    assert_eq!(window.pages(), []);
    assert_eq!(
        window.items(),
        Vec::<atomos_document_scanner::page_item::PageItem>::new()
    );
    for action in [
        "win.save",
        "win.delete-page",
        "win.rotate-left",
        "win.new-document",
    ] {
        assert!(!super::enabled(&window, action), "{action}");
    }
    window.destroy();
}

/// A reordering of the model's.
type Reordering = fn(&mut Book);

/// The labels of the reordering dialog's buttons, and the model's
/// reordering each does.
fn reorderings() -> [(atomos_desktop_kit::label::Label, Reordering); 5] {
    [
        (messages::COMBINE_SIDES, Book::combine_sides),
        (messages::COMBINE_SIDES_REVERSE, Book::combine_sides_reverse),
        (messages::FLIP_ODD, |book| {
            book.flip_every_second(Every::Odd);
        }),
        (messages::FLIP_EVEN, |book| {
            book.flip_every_second(Every::Even);
        }),
        (messages::REVERSE, Book::reverse),
    ]
}

/// `pages` reordered by `reordering`.
fn reordered_as(pages: &[Page], reordering: Reordering) -> Vec<Page> {
    let mut book = Book::new();
    for page in pages {
        book.append(page.clone());
    }
    reordering(&mut book);
    book.pages().to_vec()
}

/// The reordering dialog offers the five reorderings and Cancel; each
/// reorders the pages as the model does, every picture with its page;
/// Cancel, or a reordering not named, changes nothing.
fn reordered() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue, Shade::Green, Shade::Red], true);
    for (label, reordering) in reorderings() {
        let before = window.pages();
        act(&window, "win.reorder", None);
        let dialog = dialog_of::<adw::AlertDialog>(&window);
        assert_eq!(
            dialog.heading().as_deref(),
            Some(text(messages::REORDER_TITLE).as_str())
        );
        respond(&window, &text(label.message()));
        assert_eq!(
            window.pages(),
            reordered_as(&before, reordering),
            "{label:?}"
        );
        assert!(items_follow(&window), "{label:?}");
        assert!(window.items().iter().all(|item| item.texture().is_some()));
    }
    let before = window.pages();
    act(&window, "win.reorder", None);
    respond(&window, &text(messages::CANCEL.message()));
    window.reorder("sideways");
    assert_eq!(window.pages(), before);
    window.reorder("reverse");
    assert_eq!(window.pages(), reordered_as(&before, Book::reverse));
    window.destroy();
}

/// Without a page selected -- an empty document, as an edit enabled a
/// moment too long would ask it -- no page is turned, cropped, moved or
/// deleted, no page's menu opens, and nothing fails.
fn unselected() {
    let service = ScanService::serving(Script::one_scanner());
    let window = super::opened(&service);
    assert_eq!(selected(&window), gtk::INVALID_LIST_POSITION);
    for action in ["win.rotate-left", "win.rotate-right", "win.delete-page"] {
        assert!(!super::enabled(&window, action), "{action}");
    }
    for action in [
        "win.rotate-left",
        "win.rotate-right",
        "win.rotate-crop",
        "win.delete-page",
        "win.move-left",
        "win.move-right",
        "win.page-menu",
    ] {
        window.action_set_enabled(action, true);
        act(&window, action, None);
    }
    act(&window, "win.crop", Some(&"iso_a4_210x297mm".to_variant()));
    assert_eq!(window.pages(), []);
    assert!(atomos_desktop_kit::menu::shown(&super::page_menu::menu_host(&window)).is_none());
    assert!(!window.changed());
    window.destroy();
}

/// The window's crop action taken away, the page actions still follow the
/// selection.
fn crop_action_gone() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue, Shade::Green], false);
    window.remove_action("crop");
    select(&window, 1);
    select(&window, 0);
    assert_eq!(selected(&window), 0);
    assert!(enabled(&window, "win.rotate-left"));
    assert!(enabled(&window, "win.delete-page"));
    window.destroy();
}

/// The factory of the pages' list sets up and binds list items only: any
/// other object it is handed is passed over, and so is a list item it did
/// not set up.
fn factory_guarded() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue], false);
    let factory = super::page_list(&window)
        .factory()
        .and_downcast::<gtk::SignalListItemFactory>()
        .unwrap_or_else(|| panic!("the pages are made by signals"));
    let stranger = glib::Object::new::<glib::Object>();
    for signal in ["setup", "bind", "unbind"] {
        factory.emit_by_name::<()>(signal, &[&stranger]);
    }
    // An item of no child of the factory's is bound to nothing.
    let childless = glib::Object::new::<gtk::ListItem>();
    factory.emit_by_name::<()>("bind", &[&childless]);
    assert_eq!(childless.child(), None);
    drained();
    assert_eq!(page_views(&window).len(), 1);
    window.destroy();
}

/// The sample at `(x, y)` of `texture`, its blue, green, red and alpha.
fn sample(texture: &gtk::gdk::Texture, x: i32, y: i32) -> [u8; 4] {
    let width = usize::try_from(texture.width()).unwrap_or_default();
    let height = usize::try_from(texture.height()).unwrap_or_default();
    let mut bytes = vec![0; width * height * 4];
    texture.download(&mut bytes, width * 4);
    let at = (usize::try_from(y).unwrap_or_default() * width
        + usize::try_from(x).unwrap_or_default())
        * 4;
    let mut found = [0; 4];
    found.copy_from_slice(&bytes[at..at + 4]);
    found
}

/// Verifies: REQ-SEC-183: a page view alone draws an empty view before it
/// holds a page, white of A4's shape for a page whose picture is still to
/// come, and its picture -- the page decoded in a process of its own
/// through the decode helper's protocol, by the helper's stand-in --
/// turned, what its crop cuts away dimmed, with a border while selected;
/// it asks a fifth of a screen's height, and the page's width at a
/// height. Technique: a scenario on the headless display. Oracle: the
/// drawn pixels sampled and the sizes from A4's proportions.
fn view_alone() {
    let view = PageView::default();
    let holder = gtk::Window::new();
    holder.set_default_size(300, 300);
    holder.set_child(Some(&view));
    picture::presented(&holder).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        picture::rendered(&view).is_err(),
        "nothing is drawn of no page"
    );
    assert_eq!(view.grip_at(10.0, 10.0), None);
    let white = vec![255; usize::try_from(PAPER_WIDTH * PAPER_HEIGHT * 3).unwrap_or_default()];
    let (scan, pixels) = page::Scan::taken(
        &crate::decode_helper(),
        "image/png",
        png_of(PAPER_WIDTH, PAPER_HEIGHT, &white),
        PAPER_DPI,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut cropped = Page::new(scan.clone());
    let item = PageItem::new(Page::new(scan.clone()));
    view.show(Some(&item));
    assert_eq!(view.item().as_ref(), Some(&item));
    assert_eq!(view.grip_at(150.0, 150.0), None);
    picture::presented(&holder).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&view).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(sample(&drawn, 150, 150), [255, 255, 255, 255]);
    let (_, natural, _, _) = view.measure(gtk::Orientation::Vertical, -1);
    assert_eq!(natural, 200);
    let (_, natural, _, _) = view.measure(gtk::Orientation::Horizontal, -1);
    assert_eq!(natural, 141);
    let (_, natural, _, _) = view.measure(gtk::Orientation::Vertical, 210);
    assert_eq!(natural, 297);
    cropped.rotate_right();
    cropped.set_crop(CropChoice::Paper(catalogued("iso_a6_105x148mm")));
    let turned = PageItem::new(cropped);
    turned.set_texture(Some(scanning::texture(&pixels)));
    view.show(Some(&turned));
    view.set_selected(true);
    view.set_selected(true);
    picture::presented(&holder).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (_, natural, _, _) = view.measure(gtk::Orientation::Horizontal, 413);
    assert_eq!(natural, 585);
    let drawn = picture::rendered(&view).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (left, top, width, height) = view.placed(f64::from(view.width()), f64::from(view.height()));
    assert!(width > height, "the page is drawn turned");
    let inside = |fraction: f64, from: f64, length: f64| {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a place in a window of 300 pixels"
        )]
        let at = (from + fraction * length) as i32;
        at
    };
    let cut_away = sample(&drawn, inside(0.02, left, width), inside(0.5, top, height));
    let kept = sample(
        &drawn,
        inside(turned.crop_x() + turned.crop_width() / 2.0, left, width),
        inside(turned.crop_y() + 0.02, top, height),
    );
    assert!(
        cut_away[1] < 200,
        "what is cut away is dimmed: {cut_away:?}"
    );
    assert_eq!(kept, [255, 255, 255, 255], "what is kept is not");
    view.set_selected(false);
    item.set_rotation(90);
    view.show(None);
    assert_eq!(view.item(), None);
    holder.destroy();
    until("the view's window is gone", || !holder.is_visible());
}

/// The label and the target of each item of the crop menu's choices, its
/// first section, as the window offers them.
fn crop_choices(window: &Window) -> Vec<(String, String)> {
    let attribute = |menu: &gio::MenuModel, item: i32, name: &str| {
        menu.item_attribute_value(item, name, Some(glib::VariantTy::STRING))
            .and_then(|value| value.get::<String>())
    };
    let section = descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::MenuButton>().ok())
        .filter_map(|button| button.menu_model())
        .filter_map(|menu| menu.item_link(0, gio::MENU_LINK_SECTION))
        .find(|section| {
            attribute(section, 0, gio::MENU_ATTRIBUTE_ACTION).as_deref() == Some("win.crop")
        })
        .unwrap_or_else(|| panic!("the window has no crop menu"));
    (0..section.n_items())
        .map(|item| {
            (
                attribute(&section, item, gio::MENU_ATTRIBUTE_LABEL).unwrap_or_default(),
                attribute(&section, item, gio::MENU_ATTRIBUTE_TARGET).unwrap_or_default(),
            )
        })
        .collect()
}
