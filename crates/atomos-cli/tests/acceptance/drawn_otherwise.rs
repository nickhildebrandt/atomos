// SPDX-License-Identifier: Apache-2.0

//! The one failure of the desktop's test that draws every app
//! (`super::desktop::every_app_draws`): each app drawn other than its
//! reference picture, or whose picture could not be read, named in the
//! order drawn with what was found and where the picture it drew is kept,
//! once every app was drawn (roadmap M12.1).

use std::path::{Path, PathBuf};

use atomos_testkit::screen::Held;

use super::desktop::look_at;

/// An app of `super::desktop::every_app_draws` drawn other than its
/// reference picture, or whose picture could not be read.
#[derive(Debug)]
pub(crate) struct DrawnOtherwise {
    /// The app: its program's name, its picture's too.
    pub(crate) app: &'static str,
    /// What holding it to its picture found: how many of its pixels differ,
    /// or why its picture could not be read.
    pub(crate) found: String,
    /// Where the picture it drew is kept (`super::desktop::kept_picture`).
    pub(crate) kept: PathBuf,
}

/// The one failure of `super::desktop::every_app_draws`, once every app
/// was drawn and held to its picture in `references`: each app of
/// `otherwise`, in the order drawn, with what was found and where the
/// picture it drew is kept ([`look_at`]); none where every app drew its
/// picture.
pub(crate) fn drawn_otherwise(otherwise: &[DrawnOtherwise], references: &Path) -> Option<String> {
    if otherwise.is_empty() {
        return None;
    }
    let apps = otherwise
        .iter()
        .map(|app| format!("{}: {}; {}", app.app, app.found, look_at(&app.kept)))
        .collect::<Vec<_>>()
        .join("\n");
    Some(format!(
        "{} app(s) drew other than their pictures in {}:\n{apps}",
        otherwise.len(),
        references.display()
    ))
}

/// Verifies: M12.1. Technique: partition -- no app drawn otherwise, one
/// app's pixels differing, and a second app beside it whose picture could
/// not be read. Oracle: specification -- the one failure names every app
/// drawn otherwise, in the order drawn, each with what was found and where
/// the picture it drew is kept, and there is none where every app drew its
/// picture.
#[test]
fn every_app_drawn_otherwise_is_named_in_the_one_failure() {
    let references = Path::new("tests/golden/desktop");
    assert_eq!(drawn_otherwise(&[], references), None);
    let differing = DrawnOtherwise {
        app: "atomos-archive-manager",
        found: Held::Differing(Some(4859)).to_string(),
        kept: PathBuf::from("/kept/atomos-archive-manager.ppm"),
    };
    let one = format!(
        "\natomos-archive-manager: 4859 pixel(s) differ from its reference; {}",
        look_at(Path::new("/kept/atomos-archive-manager.ppm"))
    );
    assert_eq!(
        drawn_otherwise(std::slice::from_ref(&differing), references),
        Some(format!(
            "1 app(s) drew other than their pictures in tests/golden/desktop:{one}"
        ))
    );
    let unread = DrawnOtherwise {
        app: "atomos-clocks",
        found: "its reference tests/golden/desktop/atomos-clocks.ppm.gz could not be read: \
                not there"
            .to_owned(),
        kept: PathBuf::from("/kept/atomos-clocks.ppm"),
    };
    let two = format!(
        "\natomos-clocks: its reference tests/golden/desktop/atomos-clocks.ppm.gz could not be \
         read: not there; {}",
        look_at(Path::new("/kept/atomos-clocks.ppm"))
    );
    assert_eq!(
        drawn_otherwise(&[differing, unread], references),
        Some(format!(
            "2 app(s) drew other than their pictures in tests/golden/desktop:{one}{two}"
        ))
    );
}
