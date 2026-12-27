// SPDX-License-Identifier: Apache-2.0

//! An app's layout held to the desktop's rulebook (R23.7), so that a
//! template or a window that breaks it fails a test:
//!
//! - [`conditions`]: every breakpoint of the app's interface definitions
//!   names one of the desktop's widths (`atomos_layout::Breakpoint`);
//! - [`coded`]: no breakpoint is made in the app's code, where
//!   [`conditions`] would not see it;
//! - [`fits`]: the window, made as small as the rulebook's smallest size,
//!   is given that size, and GTK and libadwaita warn of nothing on the way
//!   -- not of content wider than the window, not of a widget measured
//!   narrower than it needs.

use std::path::Path;
use std::time::Duration;

use atomos_layout::Breakpoint;
use atomos_testkit::timeout::Timeout;
use gtk::prelude::*;

use crate::{picture, warnings};

/// What breaks the rulebook in the breakpoints of the interface
/// definitions in `directory` (an app's `data/ui/`): a `<condition>` that is
/// none of `allowed` as libadwaita writes it, or a definition that could
/// not be read. One sentence each; empty where nothing does.
#[must_use]
pub fn conditions(directory: &Path, allowed: &[Breakpoint]) -> Vec<String> {
    let allowed: Vec<String> = allowed.iter().map(ToString::to_string).collect();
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
                written_conditions(&text)
                    .into_iter()
                    .filter(|condition| !allowed.contains(condition))
                    .map(|condition| {
                        format!("{name}: the breakpoint {condition:?} is none of {allowed:?}")
                    }),
            ),
            Err(error) => found.push(format!(
                "{name} could not be read: {}",
                atomos_error::said(&error)
            )),
        }
    }
    found
}

/// The text of every `<condition>` element of an interface definition,
/// trimmed.
fn written_conditions(text: &str) -> Vec<String> {
    const OPEN: &str = "<condition>";
    const CLOSE: &str = "</condition>";
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(OPEN) {
        rest = &rest[start + OPEN.len()..];
        let end = rest.find(CLOSE).unwrap_or(rest.len());
        found.push(rest[..end].trim().to_owned());
        rest = &rest[end..];
    }
    found
}

/// The words by which Rust code makes a breakpoint or its condition.
const BREAKPOINT_WORDS: [&str; 3] = ["Breakpoint::new", "BreakpointCondition::", "add_breakpoint"];

/// What breaks the rulebook in the Rust sources under `directory` (an
/// app's `src/`): a breakpoint made in code, which [`conditions`] cannot
/// read -- the rulebook's breakpoints are written in the templates (R23.7)
/// -- or a source that could not be read. One sentence each, by the path
/// under `directory` and the line; empty where nothing does.
#[must_use]
pub fn coded(directory: &Path) -> Vec<String> {
    let sources = sources(directory);
    let mut found = sources.unread;
    for (name, text) in &sources.read {
        found.extend(
            text.lines()
                .enumerate()
                .filter(|(_, line)| BREAKPOINT_WORDS.iter().any(|word| line.contains(word)))
                .map(|(number, _)| {
                    format!(
                        "{name}:{} makes a breakpoint in code; the rulebook's are written in the templates",
                        number + 1
                    )
                }),
        );
    }
    found
}

/// The Rust sources under a directory, read.
pub(crate) struct Sources {
    /// Each source's path under the directory and its text, in the order
    /// of their paths.
    pub(crate) read: Vec<(String, String)>,
    /// What could not be read -- a directory or a source -- one sentence
    /// each.
    pub(crate) unread: Vec<String>,
}

/// Every Rust source under `directory`, read.
pub(crate) fn sources(directory: &Path) -> Sources {
    let mut unread = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    let mut paths = Vec::new();
    while let Some(next) = pending.pop() {
        match std::fs::read_dir(&next) {
            Ok(entries) => {
                for path in entries.filter_map(Result::ok).map(|entry| entry.path()) {
                    if path.is_dir() {
                        pending.push(path);
                    } else if path.extension().is_some_and(|extension| extension == "rs") {
                        paths.push(path);
                    }
                }
            }
            Err(error) => unread.push(format!(
                "{} could not be read: {}",
                next.display(),
                atomos_error::said(&error)
            )),
        }
    }
    paths.sort();
    let mut read = Vec::new();
    for path in paths {
        let name = path
            .strip_prefix(directory)
            .unwrap_or(&path)
            .display()
            .to_string();
        match std::fs::read_to_string(&path) {
            Ok(text) => read.push((name, text)),
            Err(error) => {
                unread.push(format!(
                    "{name} could not be read: {}",
                    atomos_error::said(&error)
                ));
            }
        }
    }
    Sources { read, unread }
}

/// What breaks the rulebook when `window` is given `width` by `height`
/// pixels: a window drawn larger than that because its content asks for
/// more, and every warning GLib, GTK and libadwaita log while it is laid
/// out and drawn. Empty where nothing does.
#[must_use]
pub fn fits(window: &impl IsA<gtk::Window>, width: i32, height: i32) -> Vec<String> {
    fits_within(window, width, height, Timeout::Answer.duration())
}

/// [`fits`], the window given `bound` to settle in: what it was not given
/// is said as well.
#[must_use]
pub fn fits_within(
    window: &impl IsA<gtk::Window>,
    width: i32,
    height: i32,
    bound: Duration,
) -> Vec<String> {
    let window = window.as_ref();
    // What was logged before is another test's.
    let _ = warnings::taken();
    window.set_default_size(width, height);
    let mut found = Vec::new();
    // libadwaita says nothing of content wider than the window while a
    // breakpoint is being applied, which the first layout at a new size is:
    // the window is laid out once more at the size it settled at, every
    // widget of it -- a resize queued on the window alone reaches none of
    // the widgets whose size is unchanged.
    let settled = picture::presented_within(window, bound).and_then(|()| {
        resized(window.upcast_ref());
        picture::presented_within(window, bound)
    });
    if let Err(error) = settled {
        found.push(format!(
            "the window was not presented: {}",
            atomos_error::said(&error)
        ));
    }
    let (drawn_width, drawn_height) = (window.width(), window.height());
    if drawn_width > width || drawn_height > height {
        found.push(format!(
            "the window is drawn {drawn_width} by {drawn_height}, larger than {width} by {height}: its content asks for more"
        ));
    }
    found.extend(warnings::taken());
    found
}

/// Queues a resize of `widget` and of every widget under it.
fn resized(widget: &gtk::Widget) {
    widget.queue_resize();
    let mut child = widget.first_child();
    while let Some(current) = child {
        resized(&current);
        child = current.next_sibling();
    }
}

#[cfg(test)]
mod tests {
    use super::written_conditions;

    #[test]
    fn every_condition_is_read_trimmed_in_order() {
        let text = "<object class=\"AdwBreakpoint\"><condition>max-width: 600sp</condition></object>\n\
                    <object class=\"AdwBreakpoint\"><condition>\n  max-width: 699px\n</condition></object>\n\
                    <condition>unclosed";
        assert_eq!(
            written_conditions(text),
            ["max-width: 600sp", "max-width: 699px", "unclosed"]
        );
        assert_eq!(written_conditions("<interface/>"), Vec::<String>::new());
    }
}
