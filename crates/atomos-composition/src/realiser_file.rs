// SPDX-License-Identifier: Apache-2.0

//! The file's realiser (decision 0275 points 1 and 2; roadmap M3.139): a
//! file, whole, at its path, with its mode and its owner's identifiers,
//! holding --
//!
//! | Content | The bytes |
//! |---|---|
//! | lines | each value's pieces -- its text, an account's uid or a group's gid as the accounts' owner gave it -- and a line feed |
//! | a structured value | the value in its format, by that format's one writer |
//! | a template | the template's lines rendered with its values (`atomos-template`), ending in a line feed |
//! | a project's file | the file of the project, byte for byte |
//! | a download | the download's bytes from the one cache, held to the SHA-256 the lock pins for its name before one byte is used (Q-307) |
//!
//! -- every one read through the view alone: an identifier as
//! `account:<name>` or `group:<name>`, a project's file by its path there,
//! a download by its pin, so that what the file is made of is exactly what
//! its footprint declares. A file in a place another kind keeps -- a
//! directory of units, of the kernel's settings, of tmpfiles lines, of PAM's
//! stacks -- is refused, naming the kind to declare instead (Q-099).
//!
//! Whether the file takes the place of one a package ships (`replaces`) is
//! not the realisation's to say: its bytes are the same either way, and the
//! composition holds the declaration to the package's list (decision 0275
//! point 5 (b), `crate::Builder`).

use std::fmt::Write as _;

use atomos_objects::Name;

use crate::node::ResourceKind;
use crate::realise::{Body, Entry, Patch, Refusal, View, owned};
use crate::resource::{Content, File, Form, Piece, Structured, Value};
use crate::{formats, tree_places};

/// The entry `file` adds to the tree: its bytes, mode and owner at its
/// path.
///
/// # Errors
///
/// [`Refusal::Unmet`] for a file in a place another kind keeps, an owner
/// or an identifier the composition does not have, a value its format
/// cannot hold, a template that does not render, a project's file the
/// project lacks, a download the build does not have as it is pinned, and
/// bytes a program action laid, which only its layer has.
pub(crate) fn realise(file: &File, view: &mut dyn View) -> Result<Patch, Refusal> {
    let path = &file.path;
    if let Some(kept) = tree_places::kept(path) {
        return Err(tree_places::refused(ResourceKind::File, path, kept));
    }
    let bytes = match &file.content {
        Content::Lines(lines) => lines_of(lines, path.text(), view)?,
        Content::Structured { format, value } => {
            formats::written(*format, value).map_err(|why| {
                Refusal::Unmet(format!(
                    "{path} cannot be written: {}",
                    atomos_error::said(&why)
                ))
            })?
        }
        Content::Template { source, values } => rendered(path.text(), source, values)?,
        Content::Project(project) => view.project(project).ok_or_else(|| {
            Refusal::Unmet(format!(
                "{path} is the project's file {project}, which the project does not have"
            ))
        })?,
        Content::Download(name) => downloaded(path.text(), name, view)?,
        Content::Laid(_) => {
            return Err(Refusal::Unmet(format!(
                "{path} is what a program action laid, known by its digest alone: its action's \
                 layer lays it, and no realiser makes it again"
            )));
        }
    };
    let (uid, gid) = owned(&file.owner, path, view)?;
    Patch::new().with(
        path.clone(),
        Entry {
            body: Body::File(bytes),
            mode: file.mode,
            uid,
            gid,
        },
    )
}

/// The lines `lines` are, each ended by a line feed, an identifier written
/// as its decimal number.
fn lines_of(lines: &[Value], path: &str, view: &mut dyn View) -> Result<Vec<u8>, Refusal> {
    let mut text = String::new();
    for line in lines {
        for piece in &line.0 {
            match piece {
                Piece::Text(said) => text.push_str(said.text()),
                Piece::Uid(account) => {
                    let identifiers = view.account(account).ok_or_else(|| {
                        Refusal::Unmet(format!(
                            "{path} names the uid of {account}, which the composition does not \
                             have"
                        ))
                    })?;
                    let _ = write!(text, "{}", identifiers.uid);
                }
                Piece::Gid(group) => {
                    let gid = view.group(group).ok_or_else(|| {
                        Refusal::Unmet(format!(
                            "{path} names the gid of {group}, which the composition does not \
                             have"
                        ))
                    })?;
                    let _ = write!(text, "{gid}");
                }
            }
        }
        text.push('\n');
    }
    Ok(text.into_bytes())
}

/// A structured value as a template's value.
fn template_value(value: &Structured) -> atomos_template::Value {
    match value.form() {
        Form::Text(line) => atomos_template::Value::Text(line.text().to_owned()),
        Form::Integer(integer) => atomos_template::Value::Number(*integer),
        Form::Boolean(truth) => atomos_template::Value::Truth(*truth),
        Form::List(items) => {
            atomos_template::Value::List(items.iter().map(template_value).collect())
        }
        Form::Map(entries) => atomos_template::Value::Table(
            entries
                .iter()
                .map(|(key, value)| (key.text().to_owned(), template_value(value)))
                .collect(),
        ),
    }
}

/// The template `source` rendered with `values`, a map of the names it
/// uses, ending in one line feed.
fn rendered(
    path: &str,
    source: &[atomos_objects::Line],
    values: &Structured,
) -> Result<Vec<u8>, Refusal> {
    let Form::Map(entries) = values.form() else {
        return Err(Refusal::Unmet(format!(
            "{path}'s template is rendered with a map of the names it uses, and its values are \
             no map"
        )));
    };
    let context = entries
        .iter()
        .fold(atomos_template::Context::new(), |context, (name, value)| {
            context.with(name.text(), template_value(value))
        });
    let template = source
        .iter()
        .map(atomos_objects::Line::text)
        .collect::<Vec<_>>()
        .join("\n");
    let mut text = atomos_template::render(path, &template, &context).map_err(|error| {
        Refusal::Unmet(format!(
            "{path}'s template does not render: {}",
            atomos_error::said(&error)
        ))
    })?;
    if !text.ends_with('\n') {
        text.push('\n');
    }
    Ok(text.into_bytes())
}

/// The bytes of the download `name` as the lock pins them, held here to
/// the pin's SHA-256 before one byte is used, whatever the view did (Q-307:
/// verified on every read).
fn downloaded(path: &str, name: &Name, view: &mut dyn View) -> Result<Vec<u8>, Refusal> {
    let pin = view.pin(name).ok_or_else(|| {
        Refusal::Unmet(format!(
            "{path} is the download {name}, which the lock pins no digest for: `atomos lock` \
             pins it"
        ))
    })?;
    let bytes = view.download(name).ok_or_else(|| {
        Refusal::Unmet(format!(
            "the download {name} is not had as the lock pins it: `atomos lock` pins it, and the \
             build fetches what it pins"
        ))
    })?;
    let held = atomos_cryptography::digest::content(&bytes);
    if held != pin {
        return Err(Refusal::Unmet(format!(
            "{path} is the download {name}, and the bytes the cache handed over are not those \
             its pin names: SHA-256 {}, pinned {}",
            atomos_hexadecimal::encode(held),
            atomos_hexadecimal::encode(pin)
        )));
    }
    Ok(bytes)
}
