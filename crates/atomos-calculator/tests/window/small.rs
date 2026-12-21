// SPDX-License-Identifier: GPL-3.0-or-later

//! The window at the kit's smallest height, 294 (the rulebook, R23.7), in
//! every mode: the expression and its result stay in sight while the keys
//! scroll below them, every key at the size it has in a window of the
//! opening height and reached by the focus; the header keeps the mode's
//! title whole at the compact width; a mode chosen in a small window
//! keeps the window's height; and a window the person has not sized is as
//! tall as its content.

use adw::prelude::*;
use atomos_calculator::settings::Mode;
use atomos_calculator::window::Window;
use atomos_desktop_testkit::{layout, picture};
use gtk::graphene;

use super::{descendants, fresh_settings, part, registered, said, settled, window};

/// The kit's smallest height.
const SMALLEST: i32 = atomos_desktop_kit::layout::MINIMUM_HEIGHT;

/// Upstream's height, the window's smallest there: what a window is held
/// to have room for every mode's parts at, where a test sizes it so.
const OPENING: i32 = 616;

/// The widths the smallest height is held at: the wide modes' keys as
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

/// What a mode keeps in sight: the expression and its result -- the
/// display, or the converter's two values in the conversion mode.
fn kept_in_sight(window: &Window) -> Vec<gtk::Widget> {
    if window.mode() == Mode::Conversion {
        let converter = window.converter();
        ["from_entry", "to_entry"]
            .into_iter()
            .map(|identifier| part::<gtk::TextView>(&converter, identifier).upcast())
            .collect()
    } else {
        vec![window.display().upcast()]
    }
}

/// The window, laid out at `width` by `height`: nothing drawn beyond it,
/// nothing warned of.
fn fitted(window: &Window, width: i32, height: i32) {
    assert_eq!(
        layout::fits(window, width, height),
        Vec::<String>::new(),
        "{} at {width} by {height}",
        window.mode().word()
    );
}

/// The keys of the panel shown, on its page in sight: their buttons, in
/// the panel's order. The programming mode's bits are not keys: they are
/// the answer's bits, drawn as small as their row asks.
fn keys(window: &Window, scrolled: &gtk::ScrolledWindow) -> Vec<gtk::Widget> {
    let panel = window
        .visible_panel()
        .unwrap_or_else(|| panic!("{}: no panel", window.mode().word()));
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

/// At 294 high, at both widths, every mode keeps the expression and its
/// result in sight above the keys, each as tall as in a window of the
/// opening height.
pub(crate) fn in_sight() {
    for mode in Mode::ALL {
        let window = window(mode);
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
                let word = format!("{} at {width}: {}", mode.word(), widget.type_().name());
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
    let window = window(Mode::Basic);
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

/// At 294 high, at both widths, the keys of every mode that has keys
/// scroll below the display: no key is smaller than a basic window's at
/// the opening size, the last row is out of sight at first, and the focus
/// moved to it scrolls it into sight.
pub(crate) fn keys_reached() {
    let key = key_height();
    assert!(key >= 40, "a basic window's keys are {key} high");
    for mode in Mode::ALL.into_iter().filter(|mode| *mode != Mode::Keyboard) {
        let window = window(mode);
        let word = mode.word();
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
            settled();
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

/// A mode chosen in a small window keeps the window's height, in every
/// mode, and the narrow modes keep its width too; nothing is then drawn
/// beyond the window. The window of the review: the conversion mode chosen
/// in a basic window 450 high.
pub(crate) fn mode_keeps_the_size() {
    let window = window(Mode::Basic);
    for height in [450, SMALLEST] {
        fitted(&window, 360, height);
        for mode in [Mode::Conversion]
            .into_iter()
            .chain(Mode::ALL)
            .chain([Mode::Basic])
        {
            window.set_mode(mode);
            picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
            settled();
            let word = mode.word();
            assert_eq!(window.height(), height, "{word}");
            if matches!(mode, Mode::Basic | Mode::Conversion) {
                assert_eq!(window.width(), 360, "{word}");
            }
            fitted(&window, window.width(), height);
        }
    }
    window.destroy();
}

/// Whether the header's title, the mode menu's label, is drawn cut.
fn title_cut(window: &Window) -> bool {
    let button = part::<gtk::MenuButton>(window, "menu_button");
    descendants(button.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .find(|label| label.label() == button.label().unwrap_or_default())
        .unwrap_or_else(|| panic!("the mode menu has no label"))
        .layout()
        .is_ellipsized()
}

/// At the compact width, 360 by 294, the header keeps its start action,
/// Undo, its title whole and its menu: Redo and the history's toggle leave
/// it, in every mode. Above the compact width the toggle is back, and
/// above the narrow width Redo, in every mode that has them -- the
/// conversion mode has neither -- the title whole at each.
pub(crate) fn compact_header() {
    for mode in Mode::ALL {
        let window = window(mode);
        let word = mode.word();
        let undo = part::<gtk::Button>(&window, "undo_button");
        let redo = part::<gtk::Button>(&window, "redo_button");
        let history = part::<gtk::ToggleButton>(&window, "history_button");
        let edits = mode != Mode::Conversion;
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

/// The window drawn and settled after a change of its mode or size.
fn shown(window: &Window) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
}

/// A window the person has not sized is as tall as its content: it opens
/// so, with nothing empty below the keys, and takes each mode's content's
/// height, its keys whole, back to the first height in the basic mode. A
/// window the person sized, and one that opened at its remembered size,
/// keep their height through every mode. The demonstration's defect
/// (2026-12-21): a basic window opened at upstream's 616, a quarter of it
/// empty below the keys, which upstream's history tape fills.
pub(crate) fn fitted_to_its_content() {
    let window = window(Mode::Basic);
    let first = window.height();
    assert_eq!(first, content_height(&window), "the basic window opens");
    assert!(first < OPENING, "the basic window opens {first} high");
    let scrolled = part::<gtk::ScrolledWindow>(&window, "keys");
    for mode in Mode::ALL.into_iter().chain([Mode::Basic]) {
        window.set_mode(mode);
        shown(&window);
        let word = mode.word();
        assert_eq!(window.height(), content_height(&window), "{word}");
        if mode != Mode::Keyboard {
            let adjustment = scrolled.vadjustment();
            assert!(
                adjustment.upper() <= adjustment.page_size(),
                "{word}: the keys scroll, {} in {}",
                adjustment.upper(),
                adjustment.page_size()
            );
        }
    }
    assert_eq!(window.height(), first, "back in the basic mode");
    // Sized by the person: every mode keeps the height.
    fitted(&window, 360, 450);
    for mode in [Mode::Advanced, Mode::Basic] {
        window.set_mode(mode);
        shown(&window);
        assert_eq!(window.height(), 450, "{} after sizing", mode.word());
    }
    window.destroy();

    // Opened at its remembered size, which it keeps.
    let settings = fresh_settings();
    for (key, value) in [
        (atomos_desktop_kit::window_state::WIDTH, 360),
        (atomos_desktop_kit::window_state::HEIGHT, 500),
    ] {
        settings
            .set_int(key, value)
            .unwrap_or_else(|error| panic!("{key}: {}", said(&error)));
    }
    let window = Window::new(
        &registered(),
        &settings,
        &atomos_calculator::names::Names::detached(),
    );
    shown(&window);
    assert_eq!(window.height(), 500, "remembered");
    window.set_mode(Mode::Programming);
    shown(&window);
    assert_eq!(window.height(), 500, "remembered, in the programming mode");
    window.destroy();
}
