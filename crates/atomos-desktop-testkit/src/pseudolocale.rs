// SPDX-License-Identifier: Apache-2.0

//! An app's main window drawn in the two pseudo-locales (the rulebook's
//! R9.8, decision 0259's M0.141): its template's catalogue made by
//! `atomos_gettext::Pseudolocale` -- every message lengthened by at least
//! 40 % in `en-XA`, written from right to left in `ar-XB` -- compiled and
//! bound as the app's domain, and the window made again in each. In each
//! drawing:
//!
//! - no label is [`cut`]: ellipsized, or drawn past a widget that clips
//!   what it holds;
//! - no label shows a message of the app's template in English ([`unmarked`]):
//!   a message the code does not look up in the app's domain, or looks up
//!   by another identifier or context than the template's;
//! - and in `ar-XB` the window is laid out [`unmirrored`] nowhere: every
//!   widget lies where the drawing from left to right puts it, mirrored
//!   within its parent, as GTK lays out a window in a language written from
//!   right to left.
//!
//! The catalogue's directory is made in the display's runtime directory,
//! which the display removes with it; the domain is bound back to the
//! installed catalogues and the text direction set back afterwards, as
//! R9.6 asks of a test that shows an app in a language.
//!
//! What the window draws itself, in a drawing area or a snapshot of its
//! own, is not read: only a label's text is. What GTK and libadwaita write
//! in their own domains stays English in a pseudo-locale, as it does in
//! the tests' own locale, and is no message of the app's.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use atomos_desktop_kit::program;
use atomos_desktop_kit::translation;
use atomos_gettext::{Catalogue, Pseudolocale};
use atomos_testkit::timeout::Timeout;
use gtk::prelude::*;

use crate::translations;
use crate::widgets::{all, named};
use crate::{picture, wait};

/// How far a widget may lie from where mirroring puts it, or a label's
/// room from what it needs, in pixels: what a sub-pixel position rounds.
const SLACK: f32 = 1.0;

/// The value a template's placeholder stands for when its English is
/// matched with a text a window shows.
const VALUE: &str = "\u{1}";

/// What breaks R9.8 in the app whose messages are the domain `domain`,
/// whose crate is `crate_directory` -- its template is `po/<domain>.pot`
/// there -- and whose main window `made` makes as it first opens: one sentence each,
/// each naming the pseudo-locale it was drawn in; empty where nothing does.
/// A window is given [`Timeout::Answer`] to settle.
#[must_use]
pub fn violations(
    domain: &str,
    crate_directory: &Path,
    made: &dyn Fn() -> gtk::Window,
) -> Vec<String> {
    violations_within(domain, crate_directory, made, Timeout::Answer.duration())
}

/// [`violations`], each window given `bound` to settle.
#[must_use]
pub fn violations_within(
    domain: &str,
    crate_directory: &Path,
    made: &dyn Fn() -> gtk::Window,
    bound: Duration,
) -> Vec<String> {
    let path = crate_directory.join("po").join(format!("{domain}.pot"));
    let template = match translations::read(&path) {
        Ok(template) => template,
        Err(error) => {
            return vec![format!(
                "the template could not be read: {}",
                atomos_error::said(&error)
            )];
        }
    };
    // Each drawing's catalogue is a TempDir in the harness's runtime
    // directory, the display's own (`Display::start`, the shallow directory
    // of rule 31 of CONTRIBUTING.md's section 5d, made for the run and gone
    // with it): the kit is a library, given no CARGO_TARGET_TMPDIR by cargo.
    let runtime = gtk::glib::user_runtime_dir();
    let began = gtk::Widget::default_direction();
    let mut found = Vec::new();
    for pseudolocale in Pseudolocale::ALL {
        let drawing = Drawing {
            pseudolocale,
            domain,
            template: &template,
            made,
            bound,
        };
        found.extend(
            drawing
                .violations(&runtime)
                .into_iter()
                .map(|finding| format!("in {}, {finding}", pseudolocale.tag())),
        );
    }
    gtk::Widget::set_default_direction(began);
    found.extend(rebound(domain));
    found
}

/// Binds `domain` back to the installed catalogues; why it could not be,
/// where it could not.
fn rebound(domain: &str) -> Option<String> {
    translation::bind(domain, Path::new(program::LOCALE_DIRECTORY))
        .err()
        .map(|error| {
            format!(
                "the installed catalogues could not be bound again: {}",
                atomos_error::said(&error)
            )
        })
}

/// A window drawn in one pseudo-locale.
struct Drawing<'a> {
    /// The pseudo-locale.
    pseudolocale: Pseudolocale,
    /// The app's domain, bound to the pseudo-locale's catalogue.
    domain: &'a str,
    /// The app's template, the pseudo-locale's catalogue made from it.
    template: &'a Catalogue,
    /// What makes the window.
    made: &'a dyn Fn() -> gtk::Window,
    /// How long the window may take to settle.
    bound: Duration,
}

impl Drawing<'_> {
    /// What breaks R9.8 in the window drawn, its catalogue compiled under
    /// `under`.
    fn violations(&self, under: &Path) -> Vec<String> {
        let catalogue = self.pseudolocale.catalogue(self.template);
        let compiled = match translations::compiled_from(&catalogue, self.domain, under) {
            Ok(compiled) => compiled,
            Err(error) => {
                return vec![format!(
                    "its catalogue could not be compiled: {}",
                    atomos_error::said(&error)
                )];
            }
        };
        if let Err(error) = translation::bind(self.domain, compiled.path()) {
            return vec![format!(
                "its catalogue could not be bound: {}",
                atomos_error::said(&error)
            )];
        }
        let mut found = Vec::new();
        let right_to_left = self.pseudolocale.right_to_left();
        // The same window from left to right first, which the one from
        // right to left is held to, mirrored.
        let left_to_right = if right_to_left {
            gtk::Widget::set_default_direction(gtk::TextDirection::Ltr);
            match self.settled() {
                Ok(window) => {
                    let placed = placements(&window);
                    self.closed(&window);
                    Some(placed)
                }
                Err(error) => {
                    found.push(undrawn(&error));
                    None
                }
            }
        } else {
            None
        };
        gtk::Widget::set_default_direction(if right_to_left {
            gtk::TextDirection::Rtl
        } else {
            gtk::TextDirection::Ltr
        });
        match self.settled() {
            Ok(window) => {
                found.extend(cut(&window));
                found.extend(unmarked(&window, self.pseudolocale, self.template));
                if let Some(left_to_right) = left_to_right {
                    found.extend(unmirrored(&left_to_right, &placements(&window)));
                }
                self.closed(&window);
            }
            Err(error) => found.push(undrawn(&error)),
        }
        found
    }

    /// Closes `window` as a person does -- by its close request, which an
    /// app may answer only once it has let go of what it holds, a camera's
    /// stream -- and destroys it once it is hidden, once it asks the person
    /// first in a dialog (a document with changes), or after the bound.
    fn closed(&self, window: &gtk::Window) {
        window.close();
        let context = gtk::glib::MainContext::default();
        let bound = wait::Bound::on(&context, self.bound);
        // Closed in time or not, the window goes.
        wait::held(&context, &bound, || !window.is_visible() || asking(window));
        window.destroy();
    }

    /// The window made, presented and settled, or why not, the window
    /// destroyed.
    fn settled(&self) -> Result<gtk::Window, picture::Error> {
        let window = (self.made)();
        picture::presented_within(&window, self.bound)
            .inspect_err(|_| window.destroy())
            .map(|()| window)
    }
}

/// What is said of a window that was not drawn, for `error`.
fn undrawn(error: &picture::Error) -> String {
    format!("the window was not drawn: {}", atomos_error::said(error))
}

/// Whether `window` shows a dialog, which asks the person before it
/// closes.
fn asking(window: &gtk::Window) -> bool {
    window
        .downcast_ref::<adw::ApplicationWindow>()
        .and_then(adw::prelude::AdwApplicationWindowExt::visible_dialog)
        .or_else(|| {
            window
                .downcast_ref::<adw::Window>()
                .and_then(adw::prelude::AdwWindowExt::visible_dialog)
        })
        .is_some()
}

/// The labels under `root` that are cut, one sentence each: drawn, with a
/// text, and ellipsized, or drawn past a widget between them and `root`
/// that clips what it holds -- `root` itself among them, and none beyond a
/// scrollable widget or a scrolled window, whose content is reached by
/// scrolling. GTK gives a label at least the room its text needs and clips
/// what does not fit: a pane shrunk below its child, a stack, a window's
/// edge.
#[must_use]
pub fn cut(root: &impl IsA<gtk::Widget>) -> Vec<String> {
    let root = root.as_ref();
    all::<gtk::Label>(root)
        .into_iter()
        .filter(|label| label.is_drawable() && !label.text().is_empty())
        .filter_map(|label| {
            let how = if label.layout().is_ellipsized() {
                "is ellipsized".to_owned()
            } else {
                format!("is cut by {}", clipped_by(&label, root)?)
            };
            Some(format!(
                "{} {:?} {how}",
                named(&label),
                Pseudolocale::plain(&label.text())
            ))
        })
        .collect()
}

/// The widget between `label` and `root`, `root` included, that clips
/// what it holds and that `label` is drawn past, named; none where every
/// one holds it whole, or a scrollable widget or a scrolled window comes
/// first.
fn clipped_by(label: &gtk::Label, root: &gtk::Widget) -> Option<String> {
    let bounds = label.compute_bounds(root)?;
    let mut current = label.parent()?;
    loop {
        if current.is::<gtk::ScrolledWindow>() || current.is::<gtk::Scrollable>() {
            return None;
        }
        let clips = current == *root || current.overflow() == gtk::Overflow::Hidden;
        if clips
            && current
                .compute_bounds(root)
                .is_some_and(|room| !holds(&room, &bounds))
        {
            return Some(named(&current));
        }
        if current == *root {
            return None;
        }
        current = current.parent()?;
    }
}

/// Whether `room` holds `bounds` whole, but for [`SLACK`].
fn holds(room: &gtk::graphene::Rect, bounds: &gtk::graphene::Rect) -> bool {
    bounds.x() >= room.x() - SLACK
        && bounds.y() >= room.y() - SLACK
        && bounds.x() + bounds.width() <= room.x() + room.width() + SLACK
        && bounds.y() + bounds.height() <= room.y() + room.height() + SLACK
}

/// The labels under `root` that show a message of `template` in English
/// in `pseudolocale`: drawn, with no message of the pseudo-locale in their
/// text, and that text the English of one of the template's messages, its
/// placeholders filled with anything, its access keys and markup as a
/// label shows them -- one sentence each, naming the message.
#[must_use]
pub fn unmarked(
    root: &impl IsA<gtk::Widget>,
    pseudolocale: Pseudolocale,
    template: &Catalogue,
) -> Vec<String> {
    let english: Vec<(&str, Vec<String>)> = template
        .entries
        .iter()
        .flat_map(|entry| std::iter::once(&entry.identifier).chain(&entry.plural))
        .map(|identifier| (identifier.as_str(), shown_parts(identifier)))
        .filter(|(_, parts)| {
            parts
                .iter()
                .any(|part| part.chars().any(char::is_alphabetic))
        })
        .collect();
    all::<gtk::Label>(root.as_ref())
        .into_iter()
        .filter(gtk::prelude::WidgetExt::is_drawable)
        .filter_map(|label| {
            let text = label.text();
            if pseudolocale.marked(&text) {
                return None;
            }
            let (identifier, _) = english
                .iter()
                .find(|(_, parts)| matches_parts(&text, parts))?;
            Some(format!(
                "{} shows {:?} in English: the message {identifier:?} is not looked up in the app's domain",
                named(&label),
                Pseudolocale::plain(&text)
            ))
        })
        .collect()
}

/// The parts of `message`'s English as a label shows it -- its access
/// keys' underscores, its markup tags and its character references as
/// GTK draws them -- between its placeholders.
fn shown_parts(message: &str) -> Vec<String> {
    let values = [VALUE; 9];
    let filled = atomos_gettext::filled(message, &values);
    let mut shown = String::with_capacity(filled.len());
    let mut characters = filled.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '_' => {
                if let Some(next) = characters.next() {
                    shown.push(next);
                }
            }
            '<' if characters
                .peek()
                .is_some_and(|next| next.is_ascii_alphabetic() || *next == '/') =>
            {
                for inside in characters.by_ref() {
                    if inside == '>' {
                        break;
                    }
                }
            }
            _ => shown.push(character),
        }
    }
    let shown = [
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&apos;", "'"),
        ("&amp;", "&"),
    ]
    .into_iter()
    .fold(shown, |shown, (reference, character)| {
        shown.replace(reference, character)
    });
    shown.split(VALUE).map(str::to_owned).collect()
}

/// Whether `text` is the English whose parts between placeholders are
/// `parts`, each placeholder filled with anything.
fn matches_parts(text: &str, parts: &[String]) -> bool {
    match parts {
        [] => text.is_empty(),
        [whole] => text == whole,
        [first, middle @ .., last] => {
            let Some(rest) = text.strip_prefix(first.as_str()) else {
                return false;
            };
            let Some(mut rest) = rest.strip_suffix(last.as_str()) else {
                return false;
            };
            for part in middle {
                match rest.find(part.as_str()) {
                    Some(at) => rest = &rest[at + part.len()..],
                    None => return false,
                }
            }
            true
        }
    }
}

/// Where a widget lies in its parent, as one drawing of a window lays it
/// out.
#[derive(Debug, Clone, PartialEq)]
pub struct Placement {
    /// The widget, named.
    name: String,
    /// Its parent, named.
    parent: String,
    /// Its bounds in its parent: left, top, width, height.
    bounds: [f32; 4],
    /// Its parent's width.
    room: f32,
    /// Whether its parent lays out from right to left in this drawing.
    right_to_left: bool,
}

/// Where every widget drawn under `root` lies, by its path from `root`:
/// the index of each widget among its parent's children, those drawn.
#[must_use]
pub fn placements(root: &impl IsA<gtk::Widget>) -> BTreeMap<Vec<usize>, Placement> {
    let mut found = BTreeMap::new();
    placed_under(root.as_ref(), &mut Vec::new(), &mut found);
    found
}

/// [`placements`] of the widgets under `parent`, its path `path`.
fn placed_under(
    parent: &gtk::Widget,
    path: &mut Vec<usize>,
    found: &mut BTreeMap<Vec<usize>, Placement>,
) {
    let mut child = parent.first_child();
    let mut index = 0;
    while let Some(widget) = child {
        child = widget.next_sibling();
        if !widget.is_drawable() {
            continue;
        }
        path.push(index);
        index += 1;
        // A widget of no size draws nothing to mirror.
        if let Some(bounds) = widget
            .compute_bounds(parent)
            .filter(|bounds| bounds.width() > 0.0 && bounds.height() > 0.0)
        {
            #[expect(
                clippy::cast_precision_loss,
                reason = "a widget's width is far below the 2^24 an f32 holds exactly"
            )]
            let room = parent.width() as f32;
            found.insert(
                path.clone(),
                Placement {
                    name: named(&widget),
                    parent: named(parent),
                    bounds: [bounds.x(), bounds.y(), bounds.width(), bounds.height()],
                    room,
                    right_to_left: parent.direction() == gtk::TextDirection::Rtl,
                },
            );
        }
        placed_under(&widget, path, found);
        path.pop();
    }
}

/// What is not mirrored in the drawing from right to left, against the one
/// from left to right of the same window: a widget whose parent lays out
/// from right to left and that does not lie mirrored within it -- its left
/// edge as far from its parent's right as it was from its left, its top
/// and size the same -- or, where its parent keeps to left to right, does
/// not lie where it was; one sentence for each parent, naming its children
/// out of place; and one where the two drawings do not draw the same
/// widgets.
#[must_use]
pub fn unmirrored(
    left_to_right: &BTreeMap<Vec<usize>, Placement>,
    right_to_left: &BTreeMap<Vec<usize>, Placement>,
) -> Vec<String> {
    let mut found = Vec::new();
    let only = left_to_right
        .keys()
        .filter(|path| !right_to_left.contains_key(*path))
        .chain(
            right_to_left
                .keys()
                .filter(|path| !left_to_right.contains_key(*path)),
        )
        .count();
    if only > 0 {
        found.push(format!(
            "the drawing from right to left draws other widgets than the one from left to right: {only} widget(s) are drawn in one of them alone"
        ));
    }
    let mut misplaced: BTreeMap<&[usize], (&str, Vec<String>)> = BTreeMap::new();
    for (path, before) in left_to_right {
        let Some(after) = right_to_left.get(path) else {
            continue;
        };
        let [left, top, width, height] = before.bounds;
        let expected = if after.right_to_left {
            after.room - left - width
        } else {
            left
        };
        let [placed, placed_top, placed_width, placed_height] = after.bounds;
        let mirrored = (placed - expected).abs() <= SLACK
            && (placed_top - top).abs() <= SLACK
            && (placed_width - width).abs() <= SLACK
            && (placed_height - height).abs() <= SLACK;
        if !mirrored {
            let parent = &path[..path.len() - 1];
            misplaced
                .entry(parent)
                .or_insert_with(|| (after.parent.as_str(), Vec::new()))
                .1
                .push(format!(
                    "{} at {placed},{placed_top} {placed_width}x{placed_height}, mirrored at {expected},{top} {width}x{height}",
                    after.name
                ));
        }
    }
    for (parent, children) in misplaced.into_values() {
        found.push(format!("{parent} does not mirror {}", children.join("; ")));
    }
    found
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use atomos_gettext::{Catalogue, Entry, Pseudolocale};

    use super::{Drawing, matches_parts, rebound, shown_parts, violations_within};

    /// A domain the C library refuses to bind: empty.
    const UNBOUND: &str = "";

    /// What a drawing that fails before any window is made is never asked
    /// for.
    fn unmade() -> gtk::Window {
        panic!("no window is made where the catalogue is not bound")
    }

    /// A template of one message.
    fn template() -> Catalogue {
        Catalogue {
            entries: vec![Entry {
                identifier: "Fits".to_owned(),
                translations: vec![String::new()],
                ..Entry::default()
            }],
        }
    }

    /// Verifies: R9.8. Technique: fault-injection. Oracle: specification.
    #[test]
    fn an_app_without_a_template_is_said_and_no_window_made() {
        let found = violations_within(
            UNBOUND,
            Path::new("/nonexistent/crate"),
            &unmade,
            Duration::ZERO,
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("the template could not be read: "),
            "{found:?}"
        );
        assert!(found[0].contains("/nonexistent/crate/po/.pot"), "{found:?}");
    }

    /// Verifies: R9.8, R9.6. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_catalogue_that_cannot_be_compiled_or_bound_is_said_and_no_window_made() {
        let template = template();
        for pseudolocale in Pseudolocale::ALL {
            let drawing = |domain: &'static str| Drawing {
                pseudolocale,
                domain,
                template: &template,
                made: &unmade,
                bound: Duration::ZERO,
            };
            // A directory under a file, which nothing can make.
            let found = drawing("atomos-testkit-unbound").violations(Path::new("/dev/null"));
            assert_eq!(found.len(), 1, "{found:?}");
            assert!(
                found[0].starts_with("its catalogue could not be compiled: "),
                "{found:?}"
            );
            let scratch = tempfile::tempdir()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let found = drawing("").violations(scratch.path());
            assert_eq!(found.len(), 1, "{found:?}");
            assert!(
                found[0].starts_with("its catalogue could not be bound: "),
                "{found:?}"
            );
        }
        let refused = rebound("").unwrap_or_else(|| panic!("an empty domain was bound"));
        assert!(
            refused.starts_with("the installed catalogues could not be bound again: "),
            "{refused}"
        );
        assert_eq!(rebound("atomos-testkit-unbound"), None);
    }

    /// Verifies: R9.8. Technique: partition. Oracle: specification.
    #[test]
    fn a_message_s_english_is_shown_as_a_label_draws_it() {
        assert_eq!(shown_parts("_Open"), ["Open"]);
        assert_eq!(shown_parts("Save %s as\u{2026}"), ["Save ", " as\u{2026}"]);
        assert_eq!(shown_parts("<b>%1$s</b> of %2$s"), ["", " of ", ""]);
        assert_eq!(shown_parts("Copy &amp; _Paste"), ["Copy & Paste"]);
        assert_eq!(shown_parts("a < b"), ["a < b"]);
        assert_eq!(shown_parts("100%%"), ["100%"]);
        assert_eq!(shown_parts("trailing _"), ["trailing "]);
    }

    /// Verifies: R9.8. Technique: partition. Oracle: specification.
    #[test]
    fn a_text_matches_a_message_whose_placeholders_take_anything() {
        let parts = shown_parts("Save %s as %s now");
        assert!(matches_parts("Save a.txt as b.txt now", &parts));
        assert!(matches_parts("Save  as  now", &parts));
        assert!(!matches_parts("Save a.txt now", &parts));
        assert!(!matches_parts("Keep a.txt as b.txt now", &parts));
        assert!(!matches_parts("Save a.txt as b.txt", &parts));
        assert!(matches_parts("Open", &shown_parts("_Open")));
        assert!(!matches_parts("Opened", &shown_parts("_Open")));
        assert!(matches_parts("3 files", &shown_parts("%d files")));
        assert!(matches_parts("", &[]));
        assert!(!matches_parts("x", &[]));
    }
}
