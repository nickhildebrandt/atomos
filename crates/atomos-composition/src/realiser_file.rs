// SPDX-License-Identifier: Apache-2.0

//! The file's realiser (decision 0275 points 1 and 2; roadmap M3.139, its
//! first part): a file whose content is lines, each ended by a line feed,
//! or a download's bytes as the lock pins them, at its path with its mode
//! and owner. A file of a project, a template or a structured value, and a
//! file that takes the place of a package's file (`replaces`, held to the
//! package's file list), this realiser makes once M3.139's rest lands;
//! until then each is refused by its form when the plan is made.
//!
//! Every read goes through the view and is one its resource's footprint
//! derives: the identifiers a line or the owner names, and the download's
//! pin, whose bytes the view holds to it on every read (Q-307, the one
//! cache).

use atomos_objects::Name;

use crate::node::ResourceKind;
use crate::realise::{Body, Entry, Patch, Refusal, View, owned};
use crate::resource::{Content, File, Piece, Value};

/// A file's content of a form this realiser makes.
enum Made<'a> {
    /// Lines, each ended by a line feed.
    Lines(&'a [Value]),
    /// A download's bytes, by its name.
    Download(&'a Name),
}

/// The form of `file`'s content, where this realiser makes it.
///
/// # Errors
///
/// [`Refusal::Form`] for a file that takes the place of a package's file,
/// and for a file of the project's, a template or a structured value,
/// which M3.139's rest makes.
fn made(file: &File) -> Result<Made<'_>, Refusal> {
    let unmade = if file.replaces {
        "file that takes the place of a package's file"
    } else {
        match &file.content {
            Content::Lines(lines) => return Ok(Made::Lines(lines)),
            Content::Download(name) => return Ok(Made::Download(name)),
            Content::Project(_) => "file of the project's",
            Content::Template { .. } => "file rendered from a template",
            Content::Structured { .. } => "file of a structured value",
        }
    };
    Err(Refusal::Form {
        kind: ResourceKind::File,
        form: unmade,
    })
}

/// Whether this realiser makes `file` in its form: asked before anything
/// is realised, so that a file of another form is refused when the plan is
/// made (`Realiser::makes` of the registry, `crate::realisers`).
///
/// # Errors
///
/// As [`made`].
pub(crate) fn makes(file: &File) -> Result<(), Refusal> {
    made(file).map(|_| ())
}

/// The entry `file` adds to the tree: its bytes, mode and owner at its
/// path.
///
/// # Errors
///
/// [`Refusal::Form`] for a file of a form this realiser does not make;
/// [`Refusal::Unmet`] for an identifier the composition does not have, or a
/// download the build does not have as it is pinned.
pub(crate) fn realise(file: &File, view: &mut dyn View) -> Result<Patch, Refusal> {
    let bytes = match made(file)? {
        Made::Lines(lines) => {
            let mut text = String::new();
            for line in lines {
                written(&mut text, line, view)?;
                text.push('\n');
            }
            text.into_bytes()
        }
        Made::Download(name) => view.download(name).ok_or_else(|| {
            Refusal::Unmet(format!(
                "the download {} is not had as the lock pins it: `atomos lock` pins it, and the \
                 build fetches what it pins",
                name.text()
            ))
        })?,
    };
    let (uid, gid) = owned(&file.owner, view)?;
    Patch::new().with(
        file.path.clone(),
        Entry {
            body: Body::File(bytes),
            mode: file.mode,
            uid,
            gid,
        },
    )
}

/// `value` written onto `text`: its text as it is, each identifier as the
/// accounts' owner gives it, in decimal.
fn written(text: &mut String, value: &Value, view: &mut dyn View) -> Result<(), Refusal> {
    for piece in &value.0 {
        match piece {
            Piece::Text(line) => text.push_str(line.text()),
            Piece::Uid(account) => {
                let identifiers = view.account(account).ok_or_else(|| {
                    Refusal::Unmet(format!(
                        "no account {} gives its identifier",
                        account.text()
                    ))
                })?;
                text.push_str(&identifiers.uid.to_string());
            }
            Piece::Gid(group) => {
                let gid = view.group(group).ok_or_else(|| {
                    Refusal::Unmet(format!("no group {} gives its identifier", group.text()))
                })?;
                text.push_str(&gid.to_string());
            }
        }
    }
    Ok(())
}
