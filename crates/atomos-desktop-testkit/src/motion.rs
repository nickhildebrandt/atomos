// SPDX-License-Identifier: Apache-2.0

//! An app held to the desktop's one motion (the rulebook, R20.6 to
//! R20.12; `atomos_desktop_kit::motion`):
//!
//! - [`violations`]: every stack of the app's under a widget moves as the
//!   kit gave it to -- a content's crossfade, a popover's steps or a
//!   control's face at once -- and every navigation view with libadwaita's
//!   transitions;
//! - [`templates`]: no interface definition gives a stack or a revealer a
//!   motion of its own, and every stack has an identifier;
//! - [`declared`]: every stack of an app's templates is given its kind by
//!   the kit, in the code of the widget the template makes -- so that a
//!   stack in a row or a dialog no test shows is held too;
//! - [`coded`]: no Rust code of an app gives a motion, or makes a stack.
//!
//! Beneath [`coded`], Clippy refuses the types `gtk::Stack` and
//! `adw::ViewStack` by their resolved paths (`ci/owners.tsv`,
//! CONTRIBUTING.md §7a rule 17) but where a row grants a lift -- the
//! module of a template's widget's struct, which holds its stacks, the
//! kit's motion and this module, and tests -- so that every way to make
//! a stack that writes its type is refused: `new`, `builder`, `Default`,
//! `glib::Object::new::<gtk::Stack>()`. The lift of a template's widget
//! is its module's, since gtk4-macros' `CompositeTemplate` names each
//! child's type again in an impl beside the struct; there [`coded`]'s
//! words are what is read. The review holds what neither sees: a stack
//! made by `glib::Object::new` in such a module, one whose type the
//! compiler infers from a function that takes a stack
//! (`motion::content(&glib::Object::new())`, a view switcher's
//! `set_stack`), and one made from its type's name
//! (`glib::Type::from_name`) or from an interface definition written in
//! code. In Clocks' window, `let pages: adw::ViewStack =
//! glib::Object::new();` handed to `set_child` passes Clippy, [`coded`]
//! and [`violations`]; roadmap M12.106 narrows a template's lift to its
//! struct and derive. The test kit's conformance test
//! `a_stack_made_by_object_new_is_refused` is the
//! refusal's breaker.
//!
//! A stack the kit was not given -- a `GtkStack` or an `AdwViewStack` as
//! GTK and libadwaita make one -- is a violation, so that every change of
//! a view's content is one of the standard's: an app cannot switch its
//! main content without the kit's transition.
//!
//! The stacks GTK and libadwaita make inside their own widgets move as
//! their library has them, and are not the app's: the ones a library makes
//! in code have no identifier, which every stack of an app's has
//! ([`templates`], [`coded`], and the refusal above), and the ones a
//! library's template makes are [`LIBRARY_STACKS`], by their widget and
//! identifier (GTK 4.18's and libadwaita 1.7's sources). A revealer is
//! checked in the templates and the code alone: libadwaita's own differ
//! from GTK's duration (`AdwTabBar`'s, 200 ms), and an app sets none.
//!
//! And [`recorded`]: the frames a transition draws, and the app's work for
//! each, from GDK's frame clock (R20.2's measure); and [`animated`], a test
//! run with animations on, as on a desktop.

#![expect(
    clippy::disallowed_types,
    reason = "the test kit reads the kind each stack of a window was given (rulebook R20.8)"
)]

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_desktop_kit::motion::Transition;
use atomos_statistics::{Level, Sample};
use gtk::prelude::*;
use gtk::{gdk, glib};

use crate::{wait, widgets};

/// The stacks the templates of GTK and libadwaita make inside their own
/// widgets, by the widget and the stack's identifier: a view switcher's
/// button's (its label's layouts), a drop-down's button's, and the
/// preferences dialog's title, switcher, content, search and pages. A
/// stack of an app's own inside one of these widgets is still the app's.
pub const LIBRARY_STACKS: [(&str, &str); 7] = [
    ("AdwViewSwitcherButton", "stack"),
    ("GtkDropDown", "button_stack"),
    ("AdwPreferencesDialog", "title_stack"),
    ("AdwPreferencesDialog", "view_switcher_stack"),
    ("AdwPreferencesDialog", "content_stack"),
    ("AdwPreferencesDialog", "search_stack"),
    ("AdwPreferencesDialog", "pages_stack"),
];

/// What breaks the motion standard under `root`, `root` among it: a stack
/// of the app's the kit did not give a transition, a popover's steps
/// outside a popover, a navigation view whose transitions are off. One sentence each; empty where nothing does.
#[must_use]
pub fn violations(root: &impl IsA<gtk::Widget>) -> Vec<String> {
    let root = root.as_ref();
    let mut every = widgets::descendants(root);
    every.push(root.clone());
    every.iter().filter_map(violation).collect()
}

/// What breaks the standard in `widget` alone.
fn violation(widget: &gtk::Widget) -> Option<String> {
    let named = widgets::named(widget);
    let library = || {
        let identifier = widget.buildable_id();
        identifier.is_none()
            || LIBRARY_STACKS.iter().any(|(owner, stack)| {
                identifier.as_deref() == Some(*stack)
                    && glib::Type::from_name(*owner)
                        .is_some_and(|owner| widget.ancestor(owner).is_some())
            })
    };
    if (widget.is::<adw::ViewStack>() || widget.is::<gtk::Stack>()) && library() {
        return None;
    }
    if let Some(stack) = widget.downcast_ref::<adw::ViewStack>() {
        return Transition::of(widget).is_none().then(|| {
            format!(
                "{named} crossfades in no way of the kit's (transitions {}, {} ms); \
                 give it atomos_desktop_kit::motion::content",
                if stack.enables_transitions() {
                    "on"
                } else {
                    "off"
                },
                stack.transition_duration()
            )
        });
    }
    if let Some(stack) = widget.downcast_ref::<gtk::Stack>() {
        let kind = Transition::of(widget);
        if kind == Some(Transition::Steps) {
            return widget
                .ancestor(gtk::Popover::static_type())
                .is_none()
                .then(|| {
                    format!(
                        "{named} slides as a popover's steps outside a popover; a view's content \
                     is an AdwViewStack given motion::content"
                    )
                });
        }
        return kind.is_none().then(|| {
            format!(
                "{named} moves in no way of the kit's ({:?}, {} ms); a view's content is an \
                 AdwViewStack given motion::content, a popover's steps motion::steps, a \
                 control's face motion::instant",
                stack.transition_type(),
                stack.transition_duration()
            )
        });
    }
    let navigation = widget.downcast_ref::<adw::NavigationView>()?;
    (!navigation.is_animate_transitions()).then(|| {
        format!("{named} pushes and pops without libadwaita's slide; hierarchy always slides")
    })
}

/// The classes of a stack.
const STACKS: [&str; 2] = ["GtkStack", "AdwViewStack"];

/// The properties no interface definition sets: the kit gives a stack its
/// motion, and a revealer keeps GTK's duration.
const OWN_MOTION: [&str; 2] = ["transition-duration", "enable-transitions"];

/// What breaks the standard in the interface definitions in `directory`
/// (an app's `data/ui`): a stack given a motion of its own or no
/// identifier, or any widget a duration of its own. A revealer's
/// `transition-type` says from which edge it slides and stays. One
/// sentence each, by the file and what it gives; empty where nothing does.
#[must_use]
pub fn templates(directory: &Path) -> Vec<String> {
    let mut paths: Vec<_> = match std::fs::read_dir(directory) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "ui"))
            .collect(),
        Err(error) => {
            return vec![format!(
                "{} could not be read: {}",
                directory.display(),
                atomos_error::said(&error)
            )];
        }
    };
    paths.sort();
    let mut found = Vec::new();
    for path in paths {
        let name = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        match std::fs::read_to_string(&path) {
            Ok(text) => found.extend(
                own_motions(&text)
                    .into_iter()
                    .map(|what| format!("{name}: {what}; the kit gives the desktop's motion")),
            ),
            Err(error) => found.push(format!(
                "{name} could not be read: {}",
                atomos_error::said(&error)
            )),
        }
    }
    found
}

/// What gives a motion of its own in an interface definition, one phrase
/// each: `transition-duration` and `enable-transitions` set on anything,
/// `transition-type` on anything but a revealer -- as a property, or by a
/// breakpoint's setter or a binding, which name no class and are refused
/// all three -- and a stack without an identifier, which the kit cannot be
/// given. The object a property belongs to is the innermost one open where
/// it is written; a template's is its parent class.
fn own_motions(text: &str) -> Vec<String> {
    let mut open: Vec<String> = Vec::new();
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('<') {
        rest = &rest[start..];
        let end = rest.find('>').map_or(rest.len(), |end| end + 1);
        let tag = &rest[..end];
        rest = &rest[end..];
        if tag.starts_with("</object") || tag.starts_with("</template") {
            open.pop();
        } else if tag.starts_with("<object") || tag.starts_with("<template") {
            let class = if tag.starts_with("<template") {
                attribute(tag, "parent")
            } else {
                attribute(tag, "class")
            };
            let class = class.unwrap_or_default();
            if STACKS.contains(&class.as_str()) && attribute(tag, "id").is_none() {
                found.push(format!("{class} has no id"));
            }
            if !tag.ends_with("/>") {
                open.push(class);
            }
        } else if tag.starts_with("<property") {
            let property = attribute(tag, "name").unwrap_or_default();
            let class = open.last().cloned().unwrap_or_default();
            let own = OWN_MOTION.contains(&property.as_str())
                || (property == "transition-type" && class != "GtkRevealer");
            if own {
                found.push(format!("{class} sets {property}"));
            }
        } else if tag.starts_with("<setter") || tag.starts_with("<binding") {
            let (kind, property) = if tag.starts_with("<setter") {
                ("a breakpoint's setter", attribute(tag, "property"))
            } else {
                ("a binding", attribute(tag, "name"))
            };
            let property = property.unwrap_or_default();
            if OWN_MOTION.contains(&property.as_str()) || property == "transition-type" {
                found.push(format!("{kind} sets {property}"));
            }
        }
    }
    found
}

/// The value of the attribute `name` in `tag`, written in double quotes.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let marker = format!(" {name}=\"");
    let start = tag.find(&marker)? + marker.len();
    let length = tag[start..].find('"')?;
    Some(tag[start..start + length].to_owned())
}

/// The words by which Rust code gives a stack or a revealer a motion, or
/// makes a stack, which an app's templates make with an identifier. Clippy
/// refuses a stack's type outside the modules `ci/owners.tsv` grants it to;
/// in a module of a template's widget, which it grants, these words are
/// what is read.
const CODED_WORDS: [&str; 11] = [
    "set_transition_type",
    "set_transition_duration",
    "set_enable_transitions",
    "set_animate_transitions",
    "set_visible_child_full",
    "\"transition-duration\"",
    "\"transition-type\"",
    "\"enable-transitions\"",
    "Stack::new",
    "Stack::builder",
    "Stack::default",
];

/// What breaks the standard in the Rust sources under `directory` (an
/// app's `src/`): a motion given in code, which the kit alone gives, or a
/// stack made there. One sentence each, by the path under `directory` and
/// the line; empty where nothing does.
#[must_use]
pub fn coded(directory: &Path) -> Vec<String> {
    let sources = crate::layout::sources(directory);
    let mut found = sources.unread;
    for (name, text) in &sources.read {
        found.extend(
            text.lines()
                .enumerate()
                .filter(|(_, line)| CODED_WORDS.iter().any(|word| line.contains(word)))
                .map(|(number, _)| {
                    format!(
                        "{name}:{} gives a motion or makes a stack in code; the kit gives the \
                         desktop's motion to a template's stacks",
                        number + 1
                    )
                }),
        );
    }
    found
}

/// What breaks the standard between an app's templates in `templates` (its
/// `data/ui`) and its code in `sources` (its `src/`): a stack of a template
/// that no line of the code of the template's widget gives a kind of the
/// kit's -- a line that calls `motion::` on it by its identifier, as
/// `motion::instant(&self.start_stack)` does. The code of a template
/// `<name>.ui` is `<name>.rs` or the module `<name>/`, or all of `src/`
/// where neither is. One sentence each, by the file and the stack; empty
/// where nothing does. A stack no test shows -- in a row, a dialog, a page
/// made later -- is held by this where [`violations`] cannot see it.
#[must_use]
pub fn declared(templates: &Path, sources: &Path) -> Vec<String> {
    let code = crate::layout::sources(sources);
    let mut found = code.unread;
    let mut paths: Vec<_> = match std::fs::read_dir(templates) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "ui"))
            .collect(),
        Err(error) => {
            found.push(format!(
                "{} could not be read: {}",
                templates.display(),
                atomos_error::said(&error)
            ));
            return found;
        }
    };
    paths.sort();
    for path in paths {
        let stem = path
            .file_stem()
            .map_or_else(String::new, |stem| stem.to_string_lossy().into_owned());
        let Ok(text) = std::fs::read_to_string(&path) else {
            // What cannot be read is said by `templates`.
            continue;
        };
        let module = format!("{stem}/");
        let file = format!("{stem}.rs");
        let own: Vec<&str> = code
            .read
            .iter()
            .filter(|(name, _)| name.starts_with(&module) || *name == file)
            .map(|(_, text)| text.as_str())
            .collect();
        let searched: Vec<&str> = if own.is_empty() {
            code.read.iter().map(|(_, text)| text.as_str()).collect()
        } else {
            own
        };
        for (class, identifier) in stacks(&text) {
            let named = [format!(".{identifier})"), format!("&{identifier})")];
            let given = searched.iter().flat_map(|text| text.lines()).any(|line| {
                line.contains("motion::") && named.iter().any(|name| line.contains(name.as_str()))
            });
            if !given {
                found.push(format!(
                    "{stem}.ui: {class} {identifier} is given no motion of the kit's in the code \
                     of its widget; give it motion::content, motion::steps or motion::instant"
                ));
            }
        }
    }
    found
}

/// Each stack an interface definition makes with an identifier: its class
/// and its identifier, in the order written.
fn stacks(text: &str) -> Vec<(String, String)> {
    text.split('<')
        .filter(|tag| tag.starts_with("object "))
        .filter_map(|tag| {
            let tag = format!("<{tag}");
            let class = attribute(&tag, "class")?;
            let identifier = attribute(&tag, "id")?;
            STACKS
                .contains(&class.as_str())
                .then_some((class, identifier))
        })
        .collect()
}

/// Runs `test` with animations on, as on a desktop, on every display, and
/// turns them off again after it, as the harness has them, however it
/// ends -- a test that fails leaves the tests after it as they were.
pub fn animated<T>(test: impl FnOnce() -> T) -> T {
    /// Animations turned off as it is dropped.
    struct Off;
    impl Drop for Off {
        fn drop(&mut self) {
            switched(false);
        }
    }
    switched(true);
    let _off = Off;
    test()
}

/// Animations turned on or off on every display.
fn switched(on: bool) {
    for display in gdk::DisplayManager::get().list_displays() {
        gtk::Settings::for_display(&display).set_gtk_enable_animations(on);
    }
}

/// The frames a change drew while its transition ran, read from the frame
/// clock of the widget it was made in.
#[derive(Debug, Clone, Default)]
pub struct Frames {
    /// The app's work for each frame -- from the frame clock's
    /// `before-paint` to its `after-paint`: the update, the layout, the
    /// snapshot and the rendering -- in the order drawn.
    pub work: Vec<Duration>,
    /// From the change to the transition's end.
    pub span: Duration,
}

impl Frames {
    /// The frames' work at the `PERCENT`th percentile, 1 to 99 -- one
    /// outside does not compile -- by the one definition of a quantile
    /// (`atomos_statistics::Sample::quantile`, decision 0343), to the
    /// nearest nanosecond; zero where no frame was drawn.
    #[must_use]
    pub fn work_at<const PERCENT: u8>(&self) -> Duration {
        // A frame's work past i64's nanoseconds, 292 years, is held as
        // their most.
        let nanoseconds: Vec<i64> = self
            .work
            .iter()
            .map(|work| i64::try_from(work.as_nanos()).unwrap_or(i64::MAX))
            .collect();
        Sample::of_integers(&nanoseconds).map_or(Duration::ZERO, |sample| {
            let at = sample.quantile_rounded(Level::percent::<PERCENT>());
            Duration::from_nanos(at.unsigned_abs())
        })
    }

    /// The most work a frame took; zero where no frame was drawn.
    #[must_use]
    pub fn most_work(&self) -> Duration {
        self.work.iter().max().copied().unwrap_or_default()
    }
}

/// Makes `change` in `widget`'s window and runs the main context until
/// `running` says its transition ended, `limit` at most, recording each
/// frame the window's frame clock draws meanwhile; `None` where the widget
/// is not realised, so has no frame clock, or the transition was not seen
/// to end in time. The wait is the kit's ([`wait`]): the transition ends in
/// the frame clock's update, a dispatch on the main context, which wakes
/// the wait to look -- so that its end is seen at that dispatch, and a
/// transition found ended only when the bound woke the wait is not seen.
pub fn recorded(
    widget: &impl IsA<gtk::Widget>,
    change: impl FnOnce(),
    running: impl Fn() -> bool,
    limit: Duration,
) -> Option<Frames> {
    let clock = widget.as_ref().frame_clock()?;
    let started: Rc<RefCell<Option<Instant>>> = Rc::default();
    let work: Rc<RefCell<Vec<Duration>>> = Rc::default();
    let before = clock.connect_before_paint({
        let started = Rc::clone(&started);
        move |_| {
            started.replace(Some(Instant::now()));
        }
    });
    let after = clock.connect_after_paint({
        let work = Rc::clone(&work);
        move |_| {
            work.borrow_mut()
                .extend(started.take().map(|start| start.elapsed()));
        }
    });
    let context = glib::MainContext::default();
    let bound = wait::Bound::on(&context, limit);
    let began = Instant::now();
    change();
    let ended = wait::held(&context, &bound, || !running()) == wait::Waited::Held;
    let span = began.elapsed();
    drop(bound);
    clock.disconnect(before);
    clock.disconnect(after);
    let work = work.take();
    ended.then_some(Frames { work, span })
}
