// SPDX-License-Identifier: Apache-2.0

//! A window's accessibility tree, as an assistive technology reads it.
//!
//! GTK keeps the tree in every process; under `GTK_A11Y=test`, as the
//! harness starts its tests, nothing else reads it. Its roles are read with
//! [`gtk::prelude::AccessibleExt`], its properties and relations asked with
//! GTK's test functions, which answer whether one is set and not what it
//! says -- GTK has no getter for them. The [`tree`] is written as text, one
//! accessible a line, and [`compare`]d with a golden of the target's (§5d
//! rule 32), blessed only by `ATOMOS_BLESS=1`; a control a person cannot
//! name to a screen reader is [`unnamed`].

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use gtk::prelude::*;

/// What went wrong holding a tree to its golden.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The golden could not be read.
    #[error("the golden tree {path} could not be read: write it with ATOMOS_BLESS=1 and read it")]
    Unreadable {
        /// The golden.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The tree could not be written as the golden.
    #[error("the tree could not be written to {path}")]
    Unwritten {
        /// Where.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The tree differs from its golden.
    #[error(
        "the tree differs from {path} first at line {line}: {written:?} where the golden has {golden:?}; \
         if the change is meant, write it with ATOMOS_BLESS=1 and read the difference"
    )]
    Differs {
        /// The golden.
        path: PathBuf,
        /// The first line that differs, counted from one.
        line: usize,
        /// The tree's line there; empty where the tree has ended.
        written: String,
        /// The golden's line there; empty where the golden has ended.
        golden: String,
    },
    /// The view could not be recorded as a reference of the look.
    #[error("the view could not be recorded as a reference of the look")]
    Reference(#[source] crate::reference::Error),
}

/// Holds a [`tree`] to its golden, or, with `ATOMOS_BLESS=1`, writes it as
/// the golden.
///
/// # Errors
///
/// When the golden cannot be read or written, or the tree differs from it.
pub fn compare(tree: &str, golden: &Path) -> Result<(), Error> {
    // A run that records the look's references judges nothing: the view is
    // recorded as the session draws it.
    if let Some(capture) = crate::reference::Capture::asked().map_err(Error::Reference)? {
        return crate::reference::tree(&capture, tree, golden).map_err(Error::Reference);
    }
    if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
        let unwritten = |source| Error::Unwritten {
            path: golden.to_owned(),
            source,
        };
        // A file's name alone has the current directory, "", as its parent.
        let directory = golden.parent().unwrap_or_else(|| Path::new(""));
        std::fs::create_dir_all(directory).map_err(unwritten)?;
        return std::fs::write(golden, tree).map_err(unwritten);
    }
    let written = std::fs::read_to_string(golden).map_err(|source| Error::Unreadable {
        path: golden.to_owned(),
        source,
    })?;
    if tree == written {
        return Ok(());
    }
    let (ours, theirs): (Vec<&str>, Vec<&str>) =
        (tree.lines().collect(), written.lines().collect());
    // Where one is the other cut short, the first line only one has; where
    // only the last line's end differs, the line after both.
    let index = ours
        .iter()
        .zip(&theirs)
        .position(|(ours, theirs)| ours != theirs)
        .unwrap_or_else(|| ours.len().min(theirs.len()));
    let line = |lines: &[&str]| lines.get(index).copied().unwrap_or_default().to_owned();
    Err(Error::Differs {
        path: golden.to_owned(),
        line: index + 1,
        written: line(&ours),
        golden: line(&theirs),
    })
}

/// The roles of the controls a person acts on, each of which needs a name.
pub const CONTROLS: [gtk::AccessibleRole; 14] = [
    gtk::AccessibleRole::Button,
    gtk::AccessibleRole::Checkbox,
    gtk::AccessibleRole::ComboBox,
    gtk::AccessibleRole::Link,
    gtk::AccessibleRole::MenuItem,
    gtk::AccessibleRole::MenuItemCheckbox,
    gtk::AccessibleRole::MenuItemRadio,
    gtk::AccessibleRole::Radio,
    gtk::AccessibleRole::SearchBox,
    gtk::AccessibleRole::Slider,
    gtk::AccessibleRole::SpinButton,
    gtk::AccessibleRole::Switch,
    gtk::AccessibleRole::TextBox,
    gtk::AccessibleRole::ToggleButton,
];

/// The tree under an accessible, one line each: its role, its type, the
/// text it shows -- quoted, every character outside printable ASCII
/// escaped as `\u{..}`, so that a golden is ASCII (§1) and a character
/// nobody can see, a direction mark, is seen -- and whether it is named or
/// described by a
/// property or a relation. A hidden widget, one its parent keeps out of
/// sight (not child-visible), and what is under either are left out, as
/// they are not drawn.
#[must_use]
pub fn tree(root: &impl IsA<gtk::Accessible>) -> String {
    let mut written = String::new();
    walk(root.as_ref(), 0, &mut |accessible, depth| {
        let _ = write!(
            written,
            "{:indent$}{:?} {}",
            "",
            accessible.accessible_role(),
            accessible.type_().name(),
            indent = depth * 2
        );
        if let Some(text) = accessible.downcast_ref::<gtk::Widget>().and_then(text_of) {
            let _ = write!(written, " \"{}\"", text.escape_default());
        }
        for (asked, mark) in [
            (labelled(accessible), " [named]"),
            (described(accessible), " [described]"),
        ] {
            if asked {
                written.push_str(mark);
            }
        }
        written.push('\n');
    });
    crate::reference::told(root.as_ref(), &written);
    written
}

/// The controls under an accessible that assistive technology would say
/// without their name (R11.1), each as its line of the [`tree`] would
/// start, with its widget's name for where it is:
///
/// - a control with no label, no labelling relation and no text of its own;
/// - the part of a composite control the focus is on -- a `GtkMenuButton`'s
///   toggle button, a `GtkColorDialogButton`'s button -- that its control
///   does not label through `LabelledBy`, where the control has a label of
///   its own (a name the part's text would replace) or the part shows no
///   text, and such a part labelled by a control that has no name; each
///   with its control's type and template identifier.
///
/// GTK tells a test whether a relation is set, not to what: the one module
/// that sets it, `atomos_desktop_kit::accessible`, sets it to the control,
/// or, for a tab overview's primary menu button, which libadwaita gives no
/// words, to the window's primary menu button.
#[must_use]
pub fn unnamed(root: &impl IsA<gtk::Accessible>) -> Vec<String> {
    let mut found = Vec::new();
    walk(root.as_ref(), 0, &mut |accessible, _| {
        let role = accessible.accessible_role();
        let widget = accessible.downcast_ref::<gtk::Widget>();
        // Written only for what is found.
        let line = || {
            let name = widget.map_or_else(String::new, |widget| {
                format!(" {} {:?}", widget.type_().name(), widget.widget_name())
            });
            format!("{role:?}{name}")
        };
        if let Some(control) =
            widget.and_then(|part| part.parent().filter(|control| composite(control, part)))
        {
            let identifier = control
                .dynamic_cast_ref::<gtk::Buildable>()
                .and_then(BuildableExt::buildable_id)
                .unwrap_or_default();
            let of = format!("of {} {identifier:?}", control.type_().name());
            let own = gtk::test_accessible_has_property(&control, gtk::AccessibleProperty::Label);
            if !gtk::test_accessible_has_relation(accessible, gtk::AccessibleRelation::LabelledBy) {
                if own || !texted(accessible) {
                    found.push(format!("{} {of}: not labelled by it", line()));
                }
            } else if !labelled(control.upcast_ref()) {
                found.push(format!(
                    "{} {of}: labelled by it, which has no name",
                    line()
                ));
            }
        } else if CONTROLS.contains(&role) && !labelled(accessible) && !texted(accessible) {
            found.push(line());
        }
    });
    found
}

/// Whether `part` is the part of `control`, its parent, that GTK leaves
/// unnamed.
fn composite(control: &gtk::Widget, part: &gtk::Widget) -> bool {
    (control.is::<gtk::MenuButton>() && part.is::<gtk::ToggleButton>())
        || (control.is::<gtk::ColorDialogButton>() && part.is::<gtk::Button>())
}

/// Calls `visit` for an accessible and, depth first, each one under it
/// that is shown.
pub(crate) fn walk(
    accessible: &gtk::Accessible,
    depth: usize,
    visit: &mut impl FnMut(&gtk::Accessible, usize),
) {
    // Hidden, or kept out of sight by its parent -- a stack's other page,
    // a closed revealer's child -- is not drawn, and not told.
    if accessible
        .downcast_ref::<gtk::Widget>()
        .is_some_and(|widget| !widget.is_visible() || !widget.is_child_visible())
    {
        return;
    }
    visit(accessible, depth);
    let mut child = accessible.first_accessible_child();
    while let Some(current) = child {
        walk(&current, depth + 1, visit);
        child = current.next_accessible_sibling();
    }
}

/// Whether an accessible is named by its label property or a relation.
fn labelled(accessible: &gtk::Accessible) -> bool {
    gtk::test_accessible_has_property(accessible, gtk::AccessibleProperty::Label)
        || gtk::test_accessible_has_relation(accessible, gtk::AccessibleRelation::LabelledBy)
}

/// Whether an accessible is described by its description property or a
/// relation.
fn described(accessible: &gtk::Accessible) -> bool {
    gtk::test_accessible_has_property(accessible, gtk::AccessibleProperty::Description)
        || gtk::test_accessible_has_relation(accessible, gtk::AccessibleRelation::DescribedBy)
}

/// Whether an accessible, or one shown under it, shows text, which names a
/// control that has no label of its own.
fn texted(accessible: &gtk::Accessible) -> bool {
    let mut found = false;
    walk(accessible, 0, &mut |under, _| {
        found |= under
            .downcast_ref::<gtk::Widget>()
            .and_then(text_of)
            .is_some_and(|text| !text.is_empty());
    });
    found
}

/// The text a widget shows of its own: a label's, a button's, an entry's.
pub(crate) fn text_of(widget: &gtk::Widget) -> Option<String> {
    if let Some(label) = widget.downcast_ref::<gtk::Label>() {
        return Some(label.label().into());
    }
    if let Some(button) = widget.downcast_ref::<gtk::Button>() {
        return button.label().map(Into::into);
    }
    if let Some(editable) = widget.dynamic_cast_ref::<gtk::Editable>() {
        return Some(editable.text().into());
    }
    None
}
