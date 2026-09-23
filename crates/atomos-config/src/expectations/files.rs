// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `files` block.
//!
//! Four claims per copy: the file is there, it holds what its source holds,
//! it has the permissions asked for, and it is owned by who it should be.
//!
//! A **recursive** copy claims two things instead: the destination is a
//! directory, and its contents match the source tree with the dot-file answer
//! that was given. Not one claim per file — derivation is a pure function of
//! the parsed model (§13), and naming the files would mean reading a tree,
//! which would make the expectation set depend on the machine that derived it.
//!
//! The content claim is the one that makes `from` observable at all — without
//! it, a copy that silently took the wrong source would leave no trace anyone
//! could check. It is also the only check in the project that needs something
//! outside the image, and that is stated in the check rather than hidden: run
//! against an image on a machine without the build tree, it reports as not
//! run rather than as passed.

use super::{Check, Expectation, Level, Origin};
use crate::schema::FileCopy;

/// Four claims per declared copy.
pub(super) fn derive(files: &[FileCopy]) -> Vec<Expectation> {
    let mut out = Vec::with_capacity(files.len() * 4);

    for file in files {
        let to = &file.to.value;
        let origin = Origin::declared("files.to", file.to.defined.line());

        out.push(Expectation {
            id: format!("files:present{to}"),
            level: Level::One,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: vec!["test".to_owned(), "-e".to_owned(), to.clone()],
                needle: String::new(),
            },
        });

        if file.recursive {
            let answered_on = file
                .dot_files
                .as_ref()
                .map_or(file.to.defined.line(), |a| a.defined.line());
            // A recursive copy claims that the destination is a directory and
            // that its contents match the source tree -- and nothing about
            // individual files, because derivation is a pure function of the
            // parsed model (§13) and cannot look at a tree to find out what is
            // in it. Naming the files would mean reading the filesystem here,
            // which would make the expectation set depend on the machine that
            // derived it.
            // Each claim is attributed to the field that decided it, not to
            // the block it sits in: the destination is a directory because
            // `recursive` says so, and which files are in it is what
            // `dot_files` answers. A failure then points at the line somebody
            // would have to change.
            out.push(Expectation {
                id: format!("files:directory{to}"),
                level: Level::One,
                origin: Origin::declared("files.recursive", file.to.defined.line()),
                check: Check::CommandOutputContains {
                    argv: vec!["test".to_owned(), "-d".to_owned(), to.clone()],
                    needle: String::new(),
                },
            });
            out.push(Expectation {
                id: format!("files:tree{to}"),
                level: Level::One,
                // Validation refuses `recursive` without `dot_files`, so the
                // answer is there by the time anything is derived. Its line is
                // the one somebody would change.
                origin: Origin::declared("files.dot_files", answered_on),
                check: Check::TreeMatchesSource {
                    path: to.clone(),
                    source: file.from.value.clone(),
                    dot_files: file.dot_files.as_ref().is_some_and(|answer| answer.value),
                },
            });
            continue;
        }

        out.push(Expectation {
            id: format!("files:content{to}"),
            level: Level::One,
            origin: Origin::declared("files.from", file.from.defined.line()),
            check: Check::FileMatchesSource {
                path: to.clone(),
                source: file.from.value.clone(),
            },
        });

        // With a mode declared the claim is a value; without one it is that
        // nothing changed the source's. Both are checkable, and saying which
        // is which is the difference between a default and a guess (§6a).
        out.push(Expectation {
            id: format!("files:mode{to}"),
            level: Level::Two,
            origin: file.mode.as_ref().map_or_else(
                || Origin::defaulted("files.mode"),
                |m| Origin::declared("files.mode", m.defined.line()),
            ),
            check: match file.declared_mode() {
                Some(bits) => Check::FileMode {
                    path: to.clone(),
                    bits,
                },
                None => Check::FileModeMatchesSource {
                    path: to.clone(),
                    source: file.from.value.clone(),
                },
            },
        });

        out.push(Expectation {
            id: format!("files:owner{to}"),
            level: Level::Two,
            origin: file.owner.as_ref().map_or_else(
                || Origin::defaulted("files.owner"),
                |o| Origin::declared("files.owner", o.defined.line()),
            ),
            check: Check::FileOwner {
                path: to.clone(),
                owner: file.owner_or_default().to_owned(),
            },
        });

        out.push(Expectation {
            id: format!("files:group{to}"),
            level: Level::Two,
            origin: file.group.as_ref().map_or_else(
                || Origin::defaulted("files.group"),
                |g| Origin::declared("files.group", g.defined.line()),
            ),
            check: Check::FileGroup {
                path: to.clone(),
                group: file.group_or_default().to_owned(),
            },
        });
    }

    out
}
