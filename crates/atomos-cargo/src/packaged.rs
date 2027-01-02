// SPDX-License-Identifier: Apache-2.0

//! What `cargo package` writes into a crate beside the sources it takes
//! from the package's directory: the manifest it rewrites ([`MANIFEST`]),
//! the one it was given, kept as it was ([`ORIGINAL_MANIFEST`]), a lock
//! ([`LOCK`]), and the commit the package was made from ([`VCS_INFO`],
//! read by [`read`]). The Cargo Book's `cargo package` says each: "The
//! original `Cargo.toml` file is rewritten and normalized", "A
//! `.cargo_vcs_info.json` file is included that contains information about
//! the current VCS checkout hash if available, as well as a flag if the
//! worktree is dirty", and the file's form, `{"git": {"sha1": ..., "dirty":
//! true}, "path_in_vcs": ...}`, `dirty` written only where it holds and
//! `path_in_vcs` the package's directory in its repository, empty at the
//! top.
//!
//! One reader of that file, for whoever finds a crate's commit by it: the
//! upstream watch, which follows the commits after it, and the build
//! facility, which holds a crate a recipe compiles to that commit's tree
//! (`atomos_engine::tagged`).
//!
//! **Strict.** The file is an object of `git` and `path_in_vcs` alone, `git`
//! of `sha1` and `dirty` alone, no member named twice, the commit forty
//! lower-case hexadecimal digits as git names one; anything else is refused
//! ([`Unread`]): a file read one way here and another way by a person who
//! reads the crate -- the first of two `sha1`s, say, where a reader of JSON
//! keeps the last -- could name a commit the crate is not held to. It is
//! read by the reader of canonical JSON's values
//! (`atomos_json::canonical::value_of`), which refuses a member named twice
//! wherever it is.

use atomos_json::Value;

/// The file `cargo package` names the commit the crate was packaged from
/// in, at the crate's top.
pub const VCS_INFO: &str = ".cargo_vcs_info.json";

/// The manifest `cargo package` rewrites: what cargo builds the crate by.
pub const MANIFEST: &str = "Cargo.toml";

/// The manifest the package's directory held, which `cargo package` keeps
/// beside the one it rewrites, byte for byte.
pub const ORIGINAL_MANIFEST: &str = "Cargo.toml.orig";

/// The lock `cargo package` writes into a crate: no build of the crate as
/// another's dependency reads it, as cargo resolves a build by its root's
/// lock alone.
pub const LOCK: &str = "Cargo.lock";

/// The files `cargo package` writes into a crate beside the manifest it
/// rewrites, which cargo's rules hold in every crate and no crate's entry
/// accounts for: the one list of them.
pub const WRITTEN: [&str; 3] = [VCS_INFO, ORIGINAL_MANIFEST, LOCK];

/// Where a crate was packaged from, as its `.cargo_vcs_info.json` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packaged {
    /// The commit, as git names it.
    pub commit: String,
    /// The package's directory in its repository: empty at its top.
    pub path_in_vcs: String,
    /// Whether the working tree held changes no commit holds when it was
    /// packaged.
    pub dirty: bool,
}

atomos_error::error! {
    /// Why a `.cargo_vcs_info.json` does not read as `cargo package` writes it.
    #[derive(Debug)]
    pub enum Unread {
        /// No JSON, or JSON that names a member twice or holds a number cargo
        /// never writes.
        #[error("it is no JSON cargo package writes")]
        Json(#[source] atomos_json::canonical::Error),
        /// A value of another form than the field's.
        #[error("{0} is not of the form cargo package writes it in")]
        Form(&'static str),
        /// A field cargo package never writes.
        #[error("{0} is no field cargo package writes")]
        Field(String),
        /// No commit.
        #[error("it names no commit (git.sha1)")]
        Uncommitted,
        /// A commit that is not one git names.
        #[error("{0} is no commit as git names one: forty lower-case hexadecimal digits")]
        Commit(String),
    }
}

/// `bytes`, a crate's `.cargo_vcs_info.json`, read.
///
/// # Errors
///
/// [`Unread`]: no JSON, a member named twice, a value of another form, a
/// field cargo never writes, or no commit as git names one.
pub fn read(bytes: &[u8]) -> Result<Packaged, Unread> {
    let value: Value = atomos_json::canonical::value_of(bytes).map_err(Unread::Json)?;
    let top = fields(&value, "the file", &["git", "path_in_vcs"])?;
    let path_in_vcs = match top.get("path_in_vcs") {
        None => String::new(),
        Some(path) => path.as_str().ok_or(Unread::Form("path_in_vcs"))?.to_owned(),
    };
    let git = fields(
        top.get("git").ok_or(Unread::Uncommitted)?,
        "git",
        &["sha1", "dirty"],
    )?;
    let commit = git
        .get("sha1")
        .ok_or(Unread::Uncommitted)?
        .as_str()
        .ok_or(Unread::Form("git.sha1"))?;
    let named = commit.len() == 40
        && commit
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !named {
        return Err(Unread::Commit(commit.to_owned()));
    }
    let dirty = match git.get("dirty") {
        None => false,
        Some(dirty) => dirty.as_bool().ok_or(Unread::Form("git.dirty"))?,
    };
    Ok(Packaged {
        commit: commit.to_owned(),
        path_in_vcs,
        dirty,
    })
}

/// `value`, the object `what` names, holding no field but `known`.
fn fields<'a>(
    value: &'a Value,
    what: &'static str,
    known: &[&str],
) -> Result<&'a atomos_json::Map<String, Value>, Unread> {
    let object = value.as_object().ok_or(Unread::Form(what))?;
    if let Some(unknown) = object.keys().find(|key| !known.contains(&key.as_str())) {
        return Err(Unread::Field(unknown.clone()));
    }
    Ok(object)
}

#[cfg(test)]
mod tests {
    use super::{Packaged, Unread, read};

    /// A commit's name, as git writes it.
    const COMMIT: &str = "a5eab581f9c9c03f29e3edd4a4d4f850d748f2e9";

    /// Verifies: M24.116. Technique: partition. Oracle: reference (libc
    /// 0.2.172's `.crate` as crates.io serves it, read 2026-12-31, and the
    /// Cargo Book's `cargo package`).
    /// A crate's file of where it was packaged is read as cargo writes it:
    /// its commit, its directory -- none at the repository's top, and none
    /// where an older cargo wrote no `path_in_vcs` -- and whether its
    /// working tree held changes.
    #[test]
    fn where_a_crate_was_packaged_is_read_as_cargo_writes_it() {
        // As libc 0.2.172's holds it: cargo's indentation, its fields in
        // its order.
        let libc = format!(
            "{{\n  \"git\": {{\n    \"sha1\": \"{COMMIT}\"\n  }},\n  {}\n}}",
            "\"path_in_vcs\": \"\""
        );
        let packaged = |commit: &str, path: &str, dirty| Packaged {
            commit: commit.to_owned(),
            path_in_vcs: path.to_owned(),
            dirty,
        };
        assert_eq!(read(libc.as_bytes()).unwrap(), packaged(COMMIT, "", false));
        let below = format!(
            "{{\"git\": {{\"sha1\": \"{COMMIT}\", \"dirty\": true}}, \"path_in_vcs\": \"libz-rs-sys\"}}"
        );
        assert_eq!(
            read(below.as_bytes()).unwrap(),
            packaged(COMMIT, "libz-rs-sys", true)
        );
        let older = format!("{{\"git\": {{\"sha1\": \"{COMMIT}\", \"dirty\": false}}}}");
        assert_eq!(read(older.as_bytes()).unwrap(), packaged(COMMIT, "", false));
    }

    /// Verifies: M24.116. Technique: partition, a breaker per rule. Oracle:
    /// specification (the form the Cargo Book gives).
    /// Anything cargo does not write is refused, saying what: no JSON, a
    /// member named twice -- at the top or in `git` --, a field of another
    /// form, a field it never writes, no commit, and a commit git would not
    /// name so.
    #[test]
    fn a_file_cargo_would_not_write_is_refused_saying_what() {
        let said = |text: &str| atomos_error::said(&read(text.as_bytes()).unwrap_err());
        for (text, refused) in [
            ("{", "it is no JSON cargo package writes".to_owned()),
            (
                &format!(
                    "{{\"git\": {{\"sha1\": \"{}\", \"sha1\": \"{COMMIT}\"}}}}",
                    "c".repeat(40)
                ),
                "it is no JSON cargo package writes: at line 1, column".to_owned(),
            ),
            (
                &format!(
                    "{{\"git\": {{\"sha1\": \"{}\"}}, \"git\": {{\"sha1\": \"{COMMIT}\"}}}}",
                    "c".repeat(40)
                ),
                "it is no JSON cargo package writes: at line 1, column".to_owned(),
            ),
            ("[]", "the file is not of the form".to_owned()),
            ("{\"git\": 1}", "git is not of the form".to_owned()),
            (
                &format!("{{\"git\": {{\"sha1\": \"{COMMIT}\"}}, \"path_in_vcs\": 1}}"),
                "path_in_vcs is not of the form".to_owned(),
            ),
            (
                &format!("{{\"git\": {{\"sha1\": \"{COMMIT}\", \"dirty\": \"no\"}}}}"),
                "git.dirty is not of the form".to_owned(),
            ),
            (
                "{\"git\": {\"sha1\": 1}}",
                "git.sha1 is not of the form".to_owned(),
            ),
            (
                &format!("{{\"git\": {{\"sha1\": \"{COMMIT}\"}}, \"hg\": {{}}}}"),
                "hg is no field cargo package writes".to_owned(),
            ),
            (
                &format!("{{\"git\": {{\"sha1\": \"{COMMIT}\", \"branch\": \"main\"}}}}"),
                "branch is no field cargo package writes".to_owned(),
            ),
            (
                "{\"path_in_vcs\": \"\"}",
                "it names no commit (git.sha1)".to_owned(),
            ),
            ("{\"git\": {}}", "it names no commit (git.sha1)".to_owned()),
            (
                &format!("{{\"git\": {{\"sha1\": \"{}\"}}}}", COMMIT.to_uppercase()),
                format!("{} is no commit as git names one", COMMIT.to_uppercase()),
            ),
            (
                &format!("{{\"git\": {{\"sha1\": \"{}\"}}}}", &COMMIT[1..]),
                format!("{} is no commit as git names one", &COMMIT[1..]),
            ),
        ] {
            assert!(said(text).starts_with(&refused), "{text}: {}", said(text));
        }
        assert!(matches!(read(b"{"), Err(Unread::Json(_))));
        let twice = format!("{{\"git\": {{\"sha1\": \"{COMMIT}\", \"sha1\": \"{COMMIT}\"}}}}");
        assert!(matches!(
            read(twice.as_bytes()),
            Err(Unread::Json(atomos_json::canonical::Error::Twice { .. }))
        ));
    }
}
