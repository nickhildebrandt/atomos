// SPDX-License-Identifier: GPL-3.0-or-later

//! The window at the kit's smallest height, 294 (the rulebook, R23.7), in
//! every view: the expression and its result stay in sight while the keys
//! scroll below them, every key at the size it has in a window of the
//! opening height and reached by the focus; the header keeps the view's
//! title whole at the compact width; a view chosen in a small window
//! keeps the window's height; and a window the person has not sized is as
//! tall as its content.

use adw::prelude::*;
use atomos_calculator::session::Session;
use atomos_calculator::settings::View;
use atomos_calculator::window::Window;
use atomos_calculator_model::workspace::worksheet::{KeptWindow, Worksheet};
use atomos_desktop_testkit::{layout, picture};
use gtk::graphene;

use super::{descendants, drained, fresh_settings, on, part, registered, said, window};

/// The kit's smallest height.
const SMALLEST: i32 = atomos_desktop_kit::layout::MINIMUM_HEIGHT;

/// Upstream's height, the window's smallest there: what a window is held
/// to have room for every mode's parts at, where a test sizes it so.
const OPENING: i32 = 616;

/// The widths the smallest height is held at: the wide views' keys as
/// pages, and in two columns beside the history pane.
const WIDTHS: [i32; 2] = [360, 1020];

/// Where a widget is drawn in `within`.
fn bounds(widget: &impl IsA<gtk::Widget>, within: &impl IsA<gtk::Widget>) -> graphene::Rect {
    widget.compute_bounds(within).unwrap_or_else(|| {
        panic!(
            "{} is not drawn in {}",
            widget.type_().name(),
            within.type_().name()
        )
    })
}

/// What a view keeps in sight: the expression and its result -- the
/// display, or the converter's two values in the conversion view.
fn kept_in_sight(window: &Window) -> Vec<gtk::Widget> {
    if window.view() == View::Conversion {
        let converter = on(window).converter();
        ["from_entry", "to_entry"]
            .into_iter()
            .map(|identifier| part::<gtk::TextView>(&converter, identifier).upcast())
            .collect()
    } else {
        vec![on(window).display().upcast()]
    }
}

/// The window, laid out at `width` by `height`: nothing drawn beyond it,
/// nothing warned of.
fn fitted(window: &Window, width: i32, height: i32) {
    assert_eq!(
        layout::fits(window, width, height),
        Vec::<String>::new(),
        "{} at {width} by {height}",
        window.view().word()
    );
}

/// The keys of the panel shown, on its page in sight: their buttons, in
/// the panel's order. The programming view's bits are not keys: they are
/// the answer's bits, drawn as small as their row asks.
fn keys(window: &Window, scrolled: &gtk::ScrolledWindow) -> Vec<gtk::Widget> {
    let panel = on(window)
        .visible_panel()
        .unwrap_or_else(|| panic!("{}: no panel", window.view().word()));
    let width = f64::from(scrolled.width());
    descendants(&panel)
        .into_iter()
        .filter(|widget| {
            widget.is::<gtk::Button>()
                && widget.is_drawable()
                && !widget.has_css_class("bit-toggle-button")
        })
        .filter(|widget| {
            let place = bounds(widget, scrolled);
            f64::from(place.x()) >= 0.0 && f64::from(place.x() + place.width()) <= width
        })
        .collect()
}

/// At 294 high, at both widths, every view keeps the expression and its
/// result in sight above the keys, each as tall as in a window of the
/// opening height.
pub(crate) fn in_sight() {
    for view in View::ALL {
        let window = window(view);
        let scrolled = part::<gtk::ScrolledWindow>(&window, "keys");
        for width in WIDTHS {
            fitted(&window, width, OPENING);
            let whole: Vec<i32> = kept_in_sight(&window)
                .iter()
                .map(WidgetExt::height)
                .collect();
            fitted(&window, width, SMALLEST);
            let keys_top = scrolled
                .is_drawable()
                .then(|| f64::from(bounds(&scrolled, &window).y()));
            for (widget, whole) in kept_in_sight(&window).into_iter().zip(whole) {
                let place = bounds(&widget, &window);
                let word = format!("{} at {width}: {}", view.word(), widget.type_().name());
                let (top, bottom) = (f64::from(place.y()), f64::from(place.y() + place.height()));
                assert!(top > 0.0, "{word} is under the header: {place:?}");
                assert!(
                    bottom <= f64::from(SMALLEST),
                    "{word} is below the window: {place:?}"
                );
                assert_eq!(widget.height(), whole, "{word} is cut");
                if let Some(keys) = keys_top {
                    assert!(
                        bottom <= keys,
                        "{word} is under the keys: {place:?}, the keys at {keys}"
                    );
                }
            }
        }
        window.destroy();
    }
}

/// The smallest key of a basic window of the opening size: the
/// Calculator's key, which no key is drawn smaller than.
fn key_height() -> i32 {
    let window = window(View::Basic);
    let scrolled = part::<gtk::ScrolledWindow>(&window, "keys");
    fitted(&window, 360, OPENING);
    let height = keys(&window, &scrolled)
        .iter()
        .map(WidgetExt::height)
        .min()
        .unwrap_or_else(|| panic!("a basic window has no keys"));
    window.destroy();
    height
}

/// At 294 high, at both widths, the keys of every view that has keys
/// scroll below the display: no key is smaller than a basic window's at
/// the opening size, the last row is out of sight at first, and the focus
/// moved to it scrolls it into sight.
pub(crate) fn keys_reached() {
    let key = key_height();
    assert!(key >= 40, "a basic window's keys are {key} high");
    for view in View::ALL {
        let window = window(view);
        let word = view.word();
        let scrolled = part::<gtk::ScrolledWindow>(&window, "keys");
        for width in WIDTHS {
            fitted(&window, width, SMALLEST);
            let shown = keys(&window, &scrolled);
            for button in &shown {
                assert!(
                    button.height() >= key,
                    "{word} at {width}: {:?} is {} high, less than {key}",
                    button.css_classes(),
                    button.height()
                );
            }
            let adjustment = scrolled.vadjustment();
            assert!(
                adjustment.upper() > adjustment.page_size(),
                "{word} at {width}: the keys fit, {} in {}",
                adjustment.upper(),
                adjustment.page_size()
            );
            let bottom = |button: &gtk::Widget| {
                let place = bounds(button, &scrolled);
                f64::from(place.y() + place.height())
            };
            let last = shown
                .iter()
                .max_by(|one, other| bottom(one).total_cmp(&bottom(other)))
                .unwrap_or_else(|| panic!("{word}: no keys"));
            let height = f64::from(scrolled.height());
            assert!(
                bottom(last) > height,
                "{word} at {width}: the last row is in sight at first"
            );
            assert!(last.grab_focus(), "{word}: the last row takes no focus");
            drained();
            picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
            let place = bounds(last, &scrolled);
            assert!(
                place.y() >= 0.0 && bottom(last) <= height,
                "{word} at {width}: the focused last row is out of sight: {place:?} in {height}"
            );
            adjustment.set_value(0.0);
            GtkWindowExt::set_focus(&window, None::<&gtk::Widget>);
        }
        window.destroy();
    }
}

/// A view chosen in a small window keeps the window's height, in every
/// view, and the narrow views keep its width too; nothing is then drawn
/// beyond the window. The window of the review: the conversion view chosen
/// in a basic window 450 high.
pub(crate) fn mode_keeps_the_size() {
    let window = window(View::Basic);
    for height in [450, SMALLEST] {
        fitted(&window, 360, height);
        for view in [View::Conversion]
            .into_iter()
            .chain(View::ALL)
            .chain([View::Basic])
        {
            window.set_view(view);
            picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
            drained();
            let word = view.word();
            assert_eq!(window.height(), height, "{word}");
            if matches!(view, View::Basic | View::Conversion) {
                assert_eq!(window.width(), 360, "{word}");
            }
            fitted(&window, window.width(), height);
        }
    }
    window.destroy();
}

/// Whether the header's title, the view menu's label, is drawn cut.
fn title_cut(window: &Window) -> bool {
    let button = part::<gtk::MenuButton>(window, "view_button");
    descendants(button.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .find(|label| label.label() == button.label().unwrap_or_default())
        .unwrap_or_else(|| panic!("the view menu has no label"))
        .layout()
        .is_ellipsized()
}

/// At the compact width, 360 by 294, the header keeps its start action,
/// Undo, its title whole and its menu: Redo and the history's toggle leave
/// it, in every view. Above the compact width the toggle is back, and
/// above the narrow width Redo, in every view that has them -- the
/// conversion view has neither -- the title whole at each.
pub(crate) fn compact_header() {
    for view in View::ALL {
        let window = window(view);
        let word = view.word();
        let undo = part::<gtk::Button>(&window, "undo_button");
        let redo = part::<gtk::Button>(&window, "redo_button");
        let history = part::<gtk::ToggleButton>(&window, "history_button");
        let edits = view != View::Conversion;
        fitted(&window, 360, SMALLEST);
        assert!(!title_cut(&window), "{word}: the title is cut at 360");
        assert_eq!(undo.is_drawable(), edits, "{word}: Undo at 360");
        assert!(!redo.is_drawable(), "{word}: Redo at 360");
        assert!(
            !history.is_drawable(),
            "{word}: the history's toggle at 360"
        );
        for width in [420, 600, 610, 740] {
            fitted(&window, width, SMALLEST);
            assert!(!title_cut(&window), "{word}: the title is cut at {width}");
            assert_eq!(
                redo.is_drawable(),
                edits && width > 600,
                "{word}: Redo at {width}"
            );
            assert_eq!(
                history.is_drawable(),
                edits,
                "{word}: the history's toggle at {width}"
            );
        }
        window.destroy();
    }
}

/// The content's natural height at the window's width: the header, the
/// display or the converter, and the keys, as tall as they are drawn.
fn content_height(window: &Window) -> i32 {
    let (_, natural, _, _) = window.measure(gtk::Orientation::Vertical, window.width());
    natural
}

/// The window drawn and settled after a change of its view or size.
fn shown(window: &Window) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
}

/// A window the person has not sized is as tall as its content: it opens
/// so, with nothing empty below the keys, and takes each view's content's
/// height, its keys whole, back to the first height in the basic view. A
/// window the person sized, and one the session opened at its kept size,
/// keep their height through every view. The demonstration's defect
/// (2026-12-21): a basic window opened at upstream's 616, a quarter of it
/// empty below the keys, which upstream's history tape fills.
pub(crate) fn fitted_to_its_content() {
    let window = window(View::Basic);
    let first = window.height();
    assert_eq!(first, content_height(&window), "the basic window opens");
    assert!(first < OPENING, "the basic window opens {first} high");
    let scrolled = part::<gtk::ScrolledWindow>(&window, "keys");
    for view in View::ALL.into_iter().chain([View::Basic]) {
        window.set_view(view);
        shown(&window);
        let word = view.word();
        assert_eq!(window.height(), content_height(&window), "{word}");
        let adjustment = scrolled.vadjustment();
        assert!(
            adjustment.upper() <= adjustment.page_size(),
            "{word}: the keys scroll, {} in {}",
            adjustment.upper(),
            adjustment.page_size()
        );
    }
    assert_eq!(window.height(), first, "back in the basic view");
    // Sized by the person: every view keeps the height.
    fitted(&window, 360, 450);
    for view in [View::Scientific, View::Basic] {
        window.set_view(view);
        shown(&window);
        assert_eq!(window.height(), 450, "{} after sizing", view.word());
    }
    window.destroy();

    // Opened by the session at its kept size, which it keeps.
    let kept = KeptWindow {
        width: 360,
        height: 500,
        maximised: false,
        selected: 0,
        sheets: vec![Worksheet::default()],
    };
    let window = Window::restored(
        &registered(),
        &fresh_settings(),
        &Session::detached(),
        &kept,
    );
    shown(&window);
    assert_eq!(window.height(), 500, "kept");
    window.set_view(View::Programming);
    shown(&window);
    assert_eq!(window.height(), 500, "kept, in the programming view");
    window.destroy();
}

/// A window opens at the height it settles at, in every view it can be
/// opened in: the height it asks for as it is mapped is the one its first
/// frame is drawn at, and the frame a compositor places it by -- centred,
/// as atomos's and Mutter's place a new window. One that took another
/// height a frame later stood off the centre by half the difference, or
/// not, as the frames fell. The defect (develop 6843dfc89's effect lane,
/// effectred's cause G): a Basic window asked for its content's height
/// before its parts had taken the style of its width, 12 higher than they
/// then needed, and was drawn 6 above its place.
pub(crate) fn opens_at_its_settled_height() {
    for view in View::ALL {
        let word = view.word();
        let window = Window::new(&registered(), &fresh_settings(), &Session::detached());
        // As the command line's `--view` opens it.
        window.show_view(Some(view));
        let asked = std::rc::Rc::new(std::cell::Cell::new(None));
        window.connect_map(glib::clone!(
            #[strong]
            asked,
            move |window| asked.set(Some(window.default_height()))
        ));
        shown(&window);
        assert_eq!(window.height(), content_height(&window), "{word}: settled");
        assert_eq!(
            asked.get(),
            Some(window.height()),
            "{word}: as it was mapped"
        );
        window.destroy();
    }
}
