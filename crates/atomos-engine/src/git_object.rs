// SPDX-License-Identifier: Apache-2.0

//! One object of a Git repository, the file a module downloads where its
//! project publishes it in its repository alone
//! ([`atomos_modulekit::download::GitObject`]; D-20261230-2239): asked by
//! Git's protocol version 2 over HTTPS, through the build's one fetcher
//! ([`crate::pool::Fetcher::exchange`]), each answer read by the one reader
//! of the protocol and its packs ([`atomos_git_object`]).
//!
//! - **The walk** ([`walked`]), once, when the file is pinned: the host's
//!   advertisement held to version 2 and a fetch that filters; the tag's
//!   reference, which is to name the commit the module pins; that commit
//!   alone, deepened to itself and its trees filtered out, then each tree
//!   on the path alone -- each object's name recomputed from its bytes and
//!   held to the one asked for -- to the path's last entry, a file, whose
//!   object is to be the one the module pins. What it found is said
//!   (`git-object-walked`).
//! - **The fetch** ([`fetched`]), whenever the file is not kept: the
//!   object by its name alone, filtered of nothing it reaches, since a blob
//!   reaches nothing, streamed into the caller's file as it is inflated and
//!   held to its name ([`atomos_git_object::pack::read`]). Its SHA-256 and
//!   size are the caller's to hold it to -- the store's, which keeps it by
//!   them.
//!
//! The commit and the trees are small, read whole within
//! [`STRUCTURE_MOST`]; the blob within the most its module takes. Git's
//! SHA-1 names find the object; atomos's SHA-256 protects it (the
//! cryptography standard of 2026-12-13).

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;

use atomos_git_object::advertisement::{self, Capabilities};
use atomos_git_object::object::{self, Mode};
use atomos_git_object::{ObjectName, answer, pack, request};
use atomos_modulekit::download::GitObject;
use atomos_oci::fetch::Exchange;

use crate::pool::Fetcher;
use crate::upstream::Unfetched;

/// The most a commit or a tree on the path may be: noto-emoji's root tree
/// is 2,419 bytes, its tag's commit 1,134 (measured 2026-12-31).
pub const STRUCTURE_MOST: u64 = 1 << 20;

/// The most the answer of `ls-refs` for one tag may be.
const REFERENCES_MOST: u64 = 1 << 20;

/// The most the advertisement may be.
const ADVERTISEMENT_MOST: u64 = 64 << 10;

/// The header that asks for Git's protocol version 2.
const VERSION_2: (&str, &str) = ("Git-Protocol", "version=2");

/// The media type of a request to `git-upload-pack`.
const REQUEST: &str = "application/x-git-upload-pack-request";

atomos_error::error! {
    /// Why an object could not be walked to or fetched.
    #[derive(Debug)]
    pub enum Error {
        /// The host was not asked, or its answer was not taken: the fetcher's
        /// reason, the protocol's refusal among them, each naming what was
        /// asked.
        #[error(transparent)]
        Unfetched(#[from] Unfetched),
        /// The repository names no such tag.
        #[error("{repository} names no tag {tag}")]
        NoTag {
            /// The repository.
            repository: String,
            /// The tag.
            tag: String,
        },
        /// The tag names another commit than its module pins.
        #[error("{repository}'s tag {tag} names the commit {found}, and its module pins {pinned}")]
        Moved {
            /// The repository.
            repository: String,
            /// The tag.
            tag: String,
            /// The commit it names.
            found: String,
            /// The commit the module pins.
            pinned: String,
        },
        /// A name on the path is no entry of its tree, or not of the kind it is
        /// to be.
        #[error("{path}, at {commit}: {at} is {what}")]
        Path {
            /// The path.
            path: String,
            /// The commit.
            commit: String,
            /// The part of the path.
            at: String,
            /// What it is.
            what: &'static str,
        },
        /// The path's file is another object than its module pins.
        #[error("{path}, at {commit}, is the object {found}, and its module pins {pinned}")]
        Object {
            /// The path.
            path: String,
            /// The commit.
            commit: String,
            /// The object the tree names.
            found: String,
            /// The object the module pins.
            pinned: String,
        },
    }
}

/// `object` of `repository`, walked to from its tag through `fetcher`:
/// the tag naming the commit the module pins, and the path leading through
/// that commit's trees to the object it pins.
///
/// # Errors
///
/// [`Error::Unfetched`] for a host not asked or an answer refused, and
/// [`Error::NoTag`], [`Error::Moved`], [`Error::Path`] and
/// [`Error::Object`] for a repository that does not hold what the module
/// pins where it pins it.
pub fn walked(fetcher: &dyn Fetcher, repository: &str, object: &GitObject) -> Result<(), Error> {
    let capabilities = advertised(fetcher, repository)?;
    let commit = commit_of(fetcher, (repository, &capabilities), object)?;
    let mut trees = Vec::new();
    let mut tree = object::tree_of(&structure(
        fetcher,
        (repository, &capabilities),
        &commit,
        true,
    )?)
    .map_err(|refused| unread(repository, &refused))?;
    let mut names = object.path.split('/').peekable();
    let mut found = None;
    while let Some(name) = names.next() {
        trees.push(tree);
        let content = structure(fetcher, (repository, &capabilities), &tree, false)?;
        let entry = object::entry(&content, name.as_bytes())
            .map_err(|refused| unread(repository, &refused))?;
        let last = names.peek().is_none();
        let path = |what| Error::Path {
            path: object.path.to_owned(),
            commit: object.commit.to_owned(),
            at: name.to_owned(),
            what,
        };
        match (entry, last) {
            (None, _) => return Err(path("no entry of its tree")),
            (Some((Mode::Tree, next)), false) => tree = next,
            (Some(_), false) => return Err(path("no directory")),
            (Some((Mode::File | Mode::Executable, file)), true) => found = Some(file),
            (Some(_), true) => return Err(path("no file")),
        }
    }
    let found = found.map_or_else(String::new, |name| name.to_string());
    if found != object.object {
        return Err(Error::Object {
            path: object.path.to_owned(),
            commit: object.commit.to_owned(),
            found,
            pinned: object.object.to_owned(),
        });
    }
    atomos_journal::event!(
        Info,
        &atomos_journal::message::build::GIT_OBJECT_WALKED,
        "{repository}: the tag {} names the commit {}, whose trees {} lead to {} as the object {found}",
        object.tag,
        object.commit,
        trees
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        object.path
    );
    Ok(())
}

/// The blob of `repository` Git names `object`, fetched by its name alone
/// through `fetcher` and written into the file `into` as it is inflated --
/// held to its name and to `most`: its size. An answer asked again where it
/// was lost is written from the file's start again.
///
/// # Errors
///
/// [`Error::Unfetched`]: the host not asked, its answer refused -- no pack
/// of one object, another object, one past `most` -- or `into` not
/// written. What was written before a refusal is no object.
pub fn fetched(
    fetcher: &dyn Fetcher,
    (repository, object): (&str, &str),
    most: u64,
    into: &mut File,
) -> Result<u64, Error> {
    let capabilities = advertised(fetcher, repository)?;
    let name = ObjectName::read(object).map_err(|refused| unread(repository, &refused))?;
    let body = request::fetch(&capabilities, &name, false);
    let mut size = 0;
    let url = upload_pack(repository);
    exchanged(
        fetcher,
        &Exchange {
            url: &url,
            headers: &[VERSION_2],
            body: Some((REQUEST, &body)),
            limit: pack::answer_most(most),
        },
        &mut |answer| {
            into.set_len(0)
                .and_then(|()| into.seek(SeekFrom::Start(0)))
                .map_err(|error| atomos_git_object::Error::Written(Arc::new(error)))?;
            let mut section = answer::packfile(answer)?;
            size = pack::read(&mut section, &name, most, into)?.size;
            section.ended()?;
            Ok(())
        },
    )?;
    Ok(size)
}

/// What the host at `repository` offers, its advertisement held to what
/// one object needs.
fn advertised(fetcher: &dyn Fetcher, repository: &str) -> Result<Capabilities, Error> {
    let url = format!("{repository}/info/refs?service=git-upload-pack");
    let mut capabilities = None;
    exchanged(
        fetcher,
        &Exchange {
            url: &url,
            headers: &[VERSION_2],
            body: None,
            limit: ADVERTISEMENT_MOST,
        },
        &mut |answer| {
            capabilities = Some(advertisement::read(answer)?);
            Ok(())
        },
    )?;
    // Had once the exchange is: its reader took the advertisement.
    capabilities.ok_or(unread(
        repository,
        &atomos_git_object::Error::Cut {
            inside: "the advertisement",
        },
    ))
}

/// The commit `object`'s tag names, held to the one its module pins.
fn commit_of(
    fetcher: &dyn Fetcher,
    (repository, capabilities): (&str, &Capabilities),
    object: &GitObject,
) -> Result<ObjectName, Error> {
    let body = request::references(capabilities, object.tag)
        .map_err(|refused| unread(repository, &refused))?;
    let url = upload_pack(repository);
    let mut references = Vec::new();
    exchanged(
        fetcher,
        &Exchange {
            url: &url,
            headers: &[VERSION_2],
            body: Some((REQUEST, &body)),
            limit: REFERENCES_MOST,
        },
        &mut |answer| {
            references = answer::references(answer)?;
            Ok(())
        },
    )?;
    let whole = format!("{}{}", request::TAGS, object.tag);
    let tag = references
        .iter()
        .find(|reference| reference.name == whole)
        .ok_or_else(|| Error::NoTag {
            repository: repository.to_owned(),
            tag: object.tag.to_owned(),
        })?;
    let commit = tag.commit();
    if commit.to_string() != object.commit {
        return Err(Error::Moved {
            repository: repository.to_owned(),
            tag: object.tag.to_owned(),
            found: commit.to_string(),
            pinned: object.commit.to_owned(),
        });
    }
    Ok(commit)
}

/// The content of the commit or tree `name`, fetched alone -- a commit
/// deepened to itself -- within [`STRUCTURE_MOST`].
fn structure(
    fetcher: &dyn Fetcher,
    (repository, capabilities): (&str, &Capabilities),
    name: &ObjectName,
    commit: bool,
) -> Result<Vec<u8>, Error> {
    let body = request::fetch(capabilities, name, commit);
    let url = upload_pack(repository);
    let mut content = Vec::new();
    exchanged(
        fetcher,
        &Exchange {
            url: &url,
            headers: &[VERSION_2],
            body: Some((REQUEST, &body)),
            limit: pack::answer_most(STRUCTURE_MOST),
        },
        &mut |answer| {
            content.clear();
            let mut section = answer::packfile(answer)?;
            pack::read(&mut section, name, STRUCTURE_MOST, &mut content)?;
            section.ended()?;
            Ok(())
        },
    )?;
    Ok(content)
}

/// `exchange` asked through `fetcher`, its answer read by `read`, whose
/// refusal of it is carried through as the fetcher's.
fn exchanged(
    fetcher: &dyn Fetcher,
    exchange: &Exchange<'_>,
    read: &mut dyn FnMut(&mut dyn Read) -> Result<(), atomos_git_object::Error>,
) -> Result<(), Error> {
    fetcher
        .exchange(exchange, &mut |answer| {
            read(answer).map_err(io::Error::from)
        })
        .map_err(Error::Unfetched)
}

/// Where a repository's `git-upload-pack` is asked.
fn upload_pack(repository: &str) -> String {
    format!("{repository}/git-upload-pack")
}

/// [`Error::Unfetched`] of what the protocol's reader refused of
/// `repository`'s answers, or of a request it could not write.
fn unread(repository: &str, refused: &atomos_git_object::Error) -> Error {
    Error::Unfetched(Unfetched::Archive(atomos_oci::fetch::Error::NotNamed {
        url: repository.to_owned(),
        why: atomos_error::said(refused),
    }))
}
