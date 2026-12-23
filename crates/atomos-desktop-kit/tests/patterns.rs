// SPDX-License-Identifier: Apache-2.0

//! The patterns an app's views are made of, on a headless display: the
//! empty state -- its icon, title and button, the action the button runs,
//! the focus it takes, its picture and its accessibility tree, and what
//! each of its kinds shows -- and the
//! label colours, drawn in libadwaita's standalone form of each accent
//! colour in the light and the dark style, a title at a contrast of 4.5:1
//! at least and a swatch at 3:1 against the backgrounds they are drawn on.

#[path = "common/app.rs"]
mod app;
#[path = "common/pictures.rs"]
mod pictures;
#[path = "common/widgets.rs"]
mod widgets;

use std::cell::Cell;
use std::process::ExitCode;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::colour::{self, PALETTE};
use atomos_desktop_kit::empty_state::{EmptyState, Kind, SEARCH_ICON};
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::{accessibility, layout, picture};
use atomos_error::said;

use app::{drained, eventually, in_window, unwarned};
use pictures::golden;
use widgets::descendants;

/// The program the tests make an app of, whose start puts the kit's
/// stylesheet on the display.
static PROGRAM: Program = Program {
    identifier: "de.ts13.atomos.PatternsTest",
    name: "Patterns Test",
    summary: "Tests the kit's patterns",
    about: "_About Patterns Test",
    domain: "atomos-patterns-test",
    stylesheet: "",
    licence: Licence::Apache20,
    origin: Origin {
        project: "libadwaita",
        version: "1.7",
        copyright: "Copyright The libadwaita Authors",
        authors: &["Alice Mikhaylenko"],
        licence: Licence::Lgpl21OrLater,
    },
    libraries: &[],
    sources: &[],
    manual: "desktop/patterns-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
};

/// The contrast WCAG 2.2 asks of text of normal size (1.4.3, AA).
const TEXT_CONTRAST: f64 = 4.5;

/// The contrast WCAG 2.2 asks of a graphical object such as the swatch
/// (1.4.11, AA).
const MARK_CONTRAST: f64 = 3.0;

/// libadwaita 1.7's backgrounds a row or a title sits on in the light
/// style, as its `defaults-light.css` defines them (`window_bg_color` and
/// `dialog_bg_color` #fafafb; `view_bg_color`, `card_bg_color` and
/// `popover_bg_color` #ffffff), each red, green and blue of 255.
const LIGHT: [[u8; 3]; 2] = [[0xfa, 0xfa, 0xfb], [0xff, 0xff, 0xff]];

/// libadwaita 1.7's backgrounds in the dark style, its `defaults-dark.css`:
/// `window_bg_color` #222226, `view_bg_color` #1d1d20, `dialog_bg_color`
/// and `popover_bg_color` #36363a; `card_bg_color`, white at 8 %, laid
/// over the window's and, for the swatch alone, the dialog's.
const DARK: [[u8; 3]; 3] = [[0x22, 0x22, 0x26], [0x1d, 0x1d, 0x20], [0x36, 0x36, 0x3a]];

/// The opacity of the dark style's card over what it lies on.
const DARK_CARD: f64 = 0.08;

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "the_empty_state_shows_its_icon_title_and_button",
            empty_state_shown,
        ),
        Test::new(
            "the_empty_state_s_button_runs_its_action",
            empty_state_acted,
        ),
        Test::new(
            "the_empty_state_gives_the_focus_to_its_button",
            empty_state_focused,
        ),
        Test::new(
            "the_empty_state_is_drawn_and_named_in_the_smallest_window",
            empty_state_drawn,
        ),
        Test::new(
            "each_kind_shows_its_own_icon_and_a_button_only_where_it_acts",
            kinds_shown,
        ),
        Test::new(
            "the_kind_and_the_hint_are_written_in_an_interface_definition",
            kinds_built,
        ),
        Test::new(
            "the_hint_is_shown_as_text_and_never_read_as_markup",
            hint_as_text,
        ),
        Test::new(
            "a_compact_state_takes_libadwaita_s_compact_style",
            compact_state,
        ),
        Test::new(
            "every_colour_is_drawn_in_libadwaita_s_standalone_form_in_both_styles",
            colours_drawn,
        ),
        Test::new(
            "a_widget_keeps_the_class_of_one_colour_at_most",
            colours_applied,
        ),
    ];
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The empty state of a list of alarms, as an app's interface definition
/// writes it: the type made by GtkBuilder from its name.
fn alarms_state() -> EmptyState {
    EmptyState::ensure_type();
    let builder = gtk::Builder::from_string(
        r#"<interface>
             <object class="AtomosKitEmptyState" id="state">
               <property name="icon-name">alarm-symbolic</property>
               <property name="title">No Alarms</property>
               <property name="label">_Add Alarm</property>
               <property name="action-name">win.new</property>
             </object>
           </interface>"#,
    );
    builder
        .object::<EmptyState>("state")
        .unwrap_or_else(|| panic!("the interface makes the state"))
}

fn empty_state_shown() {
    let state = glib::Object::builder::<EmptyState>()
        .property("icon-name", "timer-symbolic")
        .property("title", "No Timers")
        .property("label", "_Add Timer")
        .property("action-name", "win.new")
        .build();
    let page = state.status_page();
    let button = state.button();
    assert_eq!(page.icon_name().as_deref(), Some("timer-symbolic"));
    assert_eq!(page.title(), "No Timers");
    assert_eq!(button.label().as_deref(), Some("_Add Timer"));
    assert!(button.uses_underline());
    assert!(button.can_shrink());
    assert_eq!(button.halign(), gtk::Align::Center);
    assert_eq!(button.action_name().as_deref(), Some("win.new"));
    for class in ["pill", "suggested-action"] {
        assert!(button.has_css_class(class), "{class}");
    }
    assert_eq!(page.child().as_ref(), Some(button.upcast_ref()));
    // Each property is read back, and followed as it changes.
    assert_eq!(
        (
            state.icon_name(),
            state.title(),
            state.label(),
            state.action_name()
        ),
        (
            "timer-symbolic".to_owned(),
            "No Timers".to_owned(),
            "_Add Timer".to_owned(),
            Some("win.new".to_owned())
        )
    );
    state.set_icon_name("stopwatch-symbolic");
    state.set_title("No Stopwatches");
    state.set_label("_Add Stopwatch");
    state.set_action_name(None::<&str>);
    assert_eq!(page.icon_name().as_deref(), Some("stopwatch-symbolic"));
    assert_eq!(page.title(), "No Stopwatches");
    assert_eq!(button.label().as_deref(), Some("_Add Stopwatch"));
    assert_eq!(button.action_name(), None);
    // Made by GtkBuilder from an interface definition, alike.
    let built = alarms_state();
    assert_eq!(built.status_page().title(), "No Alarms");
    assert_eq!(built.button().label().as_deref(), Some("_Add Alarm"));
    assert_eq!(built.button().action_name().as_deref(), Some("win.new"));
    unwarned();
}

fn empty_state_acted() {
    let state = alarms_state();
    let window = in_window(&PROGRAM, &state, 360, 294);
    let added = Rc::new(Cell::new(0));
    let action = gio::SimpleAction::new("new", None);
    let count = Rc::clone(&added);
    action.connect_activate(move |_, _| count.set(count.get() + 1));
    window.add_action(&action);
    drained();
    assert!(state.button().is_sensitive(), "the action is found");
    state.button().emit_clicked();
    assert_eq!(added.get(), 1);
    // Enter and Space activate it, as every button: GTK shows it pressed
    // a moment and then clicks it.
    assert!(state.button().activate());
    assert!(
        eventually(|| added.get() == 2),
        "activated: {}",
        added.get()
    );
    window.destroy();
    unwarned();
}

fn empty_state_focused() {
    let state = alarms_state();
    let window = in_window(&PROGRAM, &state, 360, 294);
    // A button whose action is not found is insensitive, and takes no
    // focus: the window's action first.
    assert!(!state.grab_focus());
    window.add_action(&gio::SimpleAction::new("new", None));
    drained();
    assert!(state.grab_focus());
    // The window's focus, whether the headless display made it active or
    // not.
    assert!(state.button().is_focus());
    window.destroy();
    unwarned();
}

fn empty_state_drawn() {
    let state = alarms_state();
    let window = in_window(&PROGRAM, &state, 360, 294);
    // Drawn as an app shows it: its action there, the button sensitive.
    window.add_action(&gio::SimpleAction::new("new", None));
    drained();
    assert!(state.button().is_sensitive());
    assert_eq!(layout::fits(&window, 360, 294), Vec::<String>::new());
    let tree = accessibility::tree(&window);
    accessibility::compare(&tree, &golden("empty-state", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(tree.contains("No Alarms"), "{tree}");
    assert_eq!(accessibility::unnamed(&window), Vec::<String>::new());
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("empty-state", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    unwarned();
}

/// The kinds of R23.6 (the brief's item 1, decision 0267): an empty view
/// shows the app's icon and its add button; a search without results the
/// search's icon and never a button, whatever the app gave; a failed view
/// what failed, what to do, and the button that mends it where it has one.
/// Oracle: the rulebook's R23.6; technique: equivalence partitioning over
/// the three kinds crossed with an action given or not.
fn kinds_shown() {
    let state = glib::Object::builder::<EmptyState>()
        .property("icon-name", "folder-symbolic")
        .property("title", "No Files")
        .property("label", "_Add Files")
        .property("action-name", "win.add")
        .build();
    let page = state.status_page();
    let button = state.button();
    assert_eq!(state.kind(), Kind::Empty, "the kind an app writes least");
    assert_eq!(page.icon_name().as_deref(), Some("folder-symbolic"));
    assert!(button.is_visible());
    // An empty view a person adds nothing to: no action, no button.
    state.set_action_name(None::<&str>);
    assert!(!button.is_visible());
    state.set_action_name(Some("win.add"));
    state.set_label("");
    assert!(!button.is_visible(), "a button without words is not shown");
    state.set_label("_Add Files");
    assert!(button.is_visible());
    // A search without results: the search's icon, whatever the app's is,
    // and no button, whatever it gave.
    state.set_kind(Kind::NoResults);
    assert_eq!(page.icon_name().as_deref(), Some(SEARCH_ICON));
    assert!(!button.is_visible());
    state.set_icon_name("user-trash-symbolic");
    assert_eq!(page.icon_name().as_deref(), Some(SEARCH_ICON));
    // A failed view: the app's icon again, and its button that mends.
    state.set_kind(Kind::Failed);
    assert_eq!(page.icon_name().as_deref(), Some("user-trash-symbolic"));
    assert!(button.is_visible());
    for kind in [Kind::Empty, Kind::Failed] {
        assert!(kind.has_button(), "{kind:?}");
    }
    assert!(!Kind::NoResults.has_button());
    // The two kinds without an add button, set as the state is made.
    let none = glib::Object::builder::<EmptyState>()
        .property("kind", Kind::NoResults)
        .property("title", "No Results")
        .build();
    assert_eq!(
        (none.kind(), none.status_page().title().to_string()),
        (Kind::NoResults, "No Results".to_owned())
    );
    assert_eq!(none.status_page().icon_name().as_deref(), Some(SEARCH_ICON));
    assert!(!none.button().is_visible());
    let failed = glib::Object::builder::<EmptyState>()
        .property("kind", Kind::Failed)
        .property("icon-name", "camera-disabled-symbolic")
        .property("title", "No Camera Found")
        .property("description", "Connect a camera.")
        .build();
    let page = failed.status_page();
    assert_eq!(failed.kind(), Kind::Failed);
    assert_eq!(
        page.icon_name().as_deref(),
        Some("camera-disabled-symbolic")
    );
    assert_eq!(page.title(), "No Camera Found");
    assert_eq!(page.description().as_deref(), Some("Connect a camera."));
    assert!(!failed.button().is_visible(), "no action given");
    assert!(!failed.grab_focus(), "nothing to focus without a button");
    unwarned();
}

/// An interface definition writes the kind by its nick and the hint as a
/// property, as the apps' templates do (R23.6).
fn kinds_built() {
    EmptyState::ensure_type();
    let builder = gtk::Builder::from_string(
        r#"<interface>
             <object class="AtomosKitEmptyState" id="none">
               <property name="kind">no-results</property>
               <property name="title">No Results Found</property>
               <property name="description">Try a different search</property>
               <property name="compact">true</property>
             </object>
             <object class="AtomosKitEmptyState" id="failed">
               <property name="kind">failed</property>
               <property name="icon-name">dialog-error-symbolic</property>
               <property name="title">Unable to Access the Folder</property>
             </object>
           </interface>"#,
    );
    let none = builder
        .object::<EmptyState>("none")
        .unwrap_or_else(|| panic!("the interface makes the state"));
    assert_eq!(none.kind(), Kind::NoResults);
    assert_eq!(none.status_page().icon_name().as_deref(), Some(SEARCH_ICON));
    assert_eq!(none.description(), "Try a different search");
    assert_eq!(
        none.status_page().description().as_deref(),
        Some("Try a different search")
    );
    assert!(none.compact());
    let failed = builder
        .object::<EmptyState>("failed")
        .unwrap_or_else(|| panic!("the interface makes the state"));
    assert_eq!(failed.kind(), Kind::Failed);
    assert_eq!(
        failed.status_page().icon_name().as_deref(),
        Some("dialog-error-symbolic")
    );
    assert_eq!(failed.status_page().title(), "Unable to Access the Folder");
    unwarned();
}

/// A hint may hold a name or a reason the app did not write -- a folder's
/// name, an error's words -- and shows them as they are: Pango markup in
/// one would end the hint or change it (R13.2's "said as it is").
fn hint_as_text() {
    let state = glib::Object::builder::<EmptyState>()
        .property("kind", Kind::Failed)
        .property("icon-name", "dialog-error-symbolic")
        .property("title", "Unable to Access \u{201c}Tom & Jerry\u{201d}")
        .property(
            "description",
            "The folder <b>Tom & Jerry</b> could not be read",
        )
        .build();
    let window = in_window(&PROGRAM, &state, 360, 294);
    assert_eq!(
        state.description(),
        "The folder <b>Tom & Jerry</b> could not be read"
    );
    let shown: Vec<String> = descendants(state.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .filter(WidgetExt::is_visible)
        .map(|label| label.text().to_string())
        .collect();
    assert!(
        shown.contains(&"The folder <b>Tom & Jerry</b> could not be read".to_owned()),
        "{shown:?}"
    );
    // No hint, no line for one: the title alone is shown.
    state.set_description("");
    let shown: Vec<String> = descendants(state.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .filter(WidgetExt::is_visible)
        .map(|label| label.text().to_string())
        .collect();
    assert_eq!(shown, ["Unable to Access \u{201c}Tom & Jerry\u{201d}"]);
    window.destroy();
    unwarned();
}

/// A state in a popover, a sidebar or a dialog's list is drawn in
/// libadwaita's compact style of the status page, and in the full one
/// again once it is not.
fn compact_state() {
    let state = glib::Object::builder::<EmptyState>()
        .property("kind", Kind::NoResults)
        .property("title", "No Results")
        .build();
    assert!(!state.compact());
    assert!(!state.status_page().has_css_class("compact"));
    state.set_compact(true);
    assert!(state.status_page().has_css_class("compact"));
    state.set_compact(false);
    assert!(!state.status_page().has_css_class("compact"));
    unwarned();
}

/// A colour's channels of 255, as a screen shows them: GTK's CSS keeps a
/// colour that Oklab put beyond sRGB's gamut as it is (a channel below 0
/// or above 1), which is drawn clipped to the gamut, as libadwaita clips
/// its own.
fn channels(colour: &gtk::gdk::RGBA) -> [f64; 3] {
    [colour.red(), colour.green(), colour.blue()]
        .map(|channel| f64::from(channel.clamp(0.0, 1.0)) * 255.0)
}

/// The relative luminance of a colour given in channels of 255 (WCAG 2.2,
/// "relative luminance").
fn luminance(colour: [f64; 3]) -> f64 {
    let [red, green, blue] = colour.map(|channel| {
        let channel = channel / 255.0;
        if channel <= 0.040_45 {
            channel / 12.92
        } else {
            ((channel + 0.055) / 1.055).powf(2.4)
        }
    });
    0.2126 * red + 0.7152 * green + 0.0722 * blue
}

/// The contrast ratio of two colours (WCAG 2.2, "contrast ratio").
fn contrast(one: [f64; 3], other: [f64; 3]) -> f64 {
    let (one, other) = (luminance(one), luminance(other));
    (one.max(other) + 0.05) / (one.min(other) + 0.05)
}

/// The backgrounds of a style a coloured title is written on, each in
/// channels of 255: the opaque ones, and in the dark style the card laid
/// over the window. A card inside a dialog has no coloured title: there
/// libadwaita's red reaches 4.1:1 alone (R23.16).
fn text_backgrounds(dark: bool) -> Vec<[f64; 3]> {
    let mut all = opaque(dark);
    if dark {
        all.push(card_over(DARK[0]));
    }
    all
}

/// The backgrounds a swatch is drawn on: every one, the card in a dialog
/// too.
fn mark_backgrounds(dark: bool) -> Vec<[f64; 3]> {
    let mut all = text_backgrounds(dark);
    if dark {
        all.push(card_over(DARK[2]));
    }
    all
}

/// A style's opaque backgrounds, in channels of 255.
fn opaque(dark: bool) -> Vec<[f64; 3]> {
    if dark { DARK.to_vec() } else { LIGHT.to_vec() }
        .into_iter()
        .map(|colour| colour.map(f64::from))
        .collect()
}

/// The dark style's card laid over `under`.
fn card_over(under: [u8; 3]) -> [f64; 3] {
    under.map(|channel| f64::from(channel) * (1.0 - DARK_CARD) + 255.0 * DARK_CARD)
}

/// Each colour's title and swatch drawn in `scheme`'s style: libadwaita's
/// standalone form of the colour, within a step of 255, the title at a
/// contrast of 4.5:1 at least on every background it is written on, the
/// swatch at 3:1 at least on every background.
fn drawn_in(scheme: adw::ColorScheme, dark: bool) {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(scheme);
    drained();
    assert_eq!(styles.is_dark(), dark);
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let swatch = gtk::Box::builder().css_classes(["colour-swatch"]).build();
    let title = gtk::Label::builder()
        .label("Tea")
        .css_classes(["coloured"])
        .build();
    row.append(&swatch);
    row.append(&title);
    let window = in_window(&PROGRAM, &row, 360, 294);
    for colour in PALETTE {
        colour::apply(&row, Some(colour));
        picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
        let expected = channels(&colour.to_standalone_rgba(dark));
        let written = channels(&title.color());
        for (drawn, wanted) in written.iter().zip(expected) {
            assert!(
                (drawn - wanted).abs() <= 1.0,
                "{colour:?}, dark {dark}: drawn {written:?}, libadwaita's {expected:?}"
            );
        }
        for background in text_backgrounds(dark) {
            let ratio = contrast(written, background);
            assert!(
                ratio >= TEXT_CONTRAST,
                "{colour:?}, dark {dark}: the title {ratio:.2}:1 on {background:?}"
            );
        }
        for background in mark_backgrounds(dark) {
            let ratio = contrast(written, background);
            assert!(
                ratio >= MARK_CONTRAST,
                "{colour:?}, dark {dark}: the swatch {ratio:.2}:1 on {background:?}"
            );
        }
        // The swatch is a round mark of 12 pixels, filled in the colour.
        assert!(swatch.width() >= 12 && swatch.height() >= 12);
        let filled = picture::rendered(&swatch).unwrap_or_else(|error| panic!("{}", said(&error)));
        let mut downloader = gtk::gdk::TextureDownloader::new(&filled);
        downloader.set_format(gtk::gdk::MemoryFormat::R8g8b8a8);
        let (bytes, stride) = downloader.download_bytes();
        let centre = usize::try_from(filled.height() / 2).unwrap_or_default() * stride
            + usize::try_from(filled.width() / 2).unwrap_or_default() * 4;
        let [red, green, blue, alpha] = [0, 1, 2, 3].map(|channel| bytes[centre + channel]);
        assert_eq!(alpha, 255, "{colour:?}: the swatch's centre is filled");
        for (drawn, wanted) in [red, green, blue].into_iter().zip(expected) {
            assert!(
                (f64::from(drawn) - wanted).abs() <= 1.0,
                "{colour:?}, dark {dark}: the swatch is {:?}",
                [red, green, blue]
            );
        }
    }
    window.destroy();
    styles.set_color_scheme(adw::ColorScheme::Default);
    drained();
    unwarned();
}

fn colours_drawn() {
    drawn_in(adw::ColorScheme::ForceLight, false);
    drawn_in(adw::ColorScheme::ForceDark, true);
}

/// The colour classes of a widget.
fn colour_classes(widget: &gtk::Widget) -> Vec<String> {
    widget
        .css_classes()
        .iter()
        .filter(|class| class.starts_with("colour-"))
        .map(ToString::to_string)
        .collect()
}

fn colours_applied() {
    let widget: gtk::Widget = gtk::Label::builder()
        .css_classes(["title"])
        .build()
        .upcast();
    colour::apply(&widget, Some(adw::AccentColor::Teal));
    assert_eq!(colour_classes(&widget), ["colour-teal"]);
    colour::apply(&widget, Some(adw::AccentColor::Slate));
    assert_eq!(colour_classes(&widget), ["colour-slate"]);
    colour::apply(&widget, None);
    assert_eq!(colour_classes(&widget), Vec::<String>::new());
    // A colour of a later libadwaita, which the palette lacks, marks
    // nothing; the widget's own classes are left alone throughout.
    colour::apply(&widget, Some(adw::AccentColor::__Unknown(99)));
    assert_eq!(colour_classes(&widget), Vec::<String>::new());
    assert!(widget.has_css_class("title"));
    unwarned();
}
