// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask format [FILE]...`: the mechanical form written into the
//! working tree rather than reported (decision 0279 rule 4) -- the order
//! of `atomos_conformance::fix`, then rustfmt over what it wrote -- in the
//! files the change touches against its base ([`crate::base`]) or, where
//! paths are given, in the files Git lists under them; and with them the
//! tables the repository generates from its sources: the width table and
//! the properties' table from the Unicode Character Database's files, the
//! terminal emulator's tables from VTE's lists and X.Org's `rgb.txt`, and
//! the entries the owner table writes into `clippy.toml` and `deny.toml`.
//!
//! The rules of `atomos_conformance::fix::RULES` hold a file to "the fixer
//! has nothing to do here": where one of them is red, its job shows the
//! patch this task writes ([`shown`]), made by the same function
//! ([`formatted`]), so that the patch a lane applies with `git apply` and
//! the file the task writes are one.
//!
//! Before it writes a file or starts rustfmt, the task looks at every
//! symbolic link of the working tree where its Rust is, whatever its name
//! and whether Git tracks it, and each is the `unsafe` rule's finding
//! (`atomos_conformance::linked_sources`): it names it and ends in 1,
//! writing nothing. It reads every file before it writes one, and opens
//! each beneath the repository's root through no link, to read it and
//! again to write it.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use atomos_conformance::{Finding, Tree};
use atomos_lexical_path::lexically_normal;
use atomos_output::Output;
use atomos_syscall_process::file::{At, OpenHow};

use crate::process::Program;
use crate::task::{Error, unmade, unread};

/// The edition rustfmt formats a file in: the workspace's, which every
/// member inherits and the fuzz project names alike (`[workspace.package]`
/// of the root manifest, `fuzz/Cargo.toml`), as `cargo fmt` hands it.
pub const EDITION: &str = "2024";

/// How long rustfmt may take over one file.
const FORMATTING: Duration = Duration::from_mins(1);

/// Which files the task writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chosen {
    /// The files the working tree changes against the change's base -- the
    /// one the variable [`crate::base::VARIABLE`] names, where it does --
    /// and those Git does not track yet.
    Touched(Option<String>),
    /// The files Git lists under these paths, tracked or not yet.
    Given(Vec<String>),
}

/// `cargo xtask format [FILE]...`, in the repository the working directory
/// is in (`run`): the paths named from the working directory, as a
/// person names them (`given`).
pub fn main(arguments: &[String], output: &Output) -> ExitCode {
    let placed = std::env::current_dir()
        .map_err(Error::Unplaced)
        .and_then(|here| Ok((crate::repository::root(&here)?, here)));
    let (root, here) = match placed {
        Ok(placed) => placed,
        Err(error) => return crate::task::failed(output, &atomos_error::said(&error)),
    };
    let chosen = if arguments.is_empty() {
        Chosen::Touched(std::env::var(crate::base::VARIABLE).ok())
    } else {
        match given(&here, &root, arguments) {
            Ok(paths) => Chosen::Given(paths),
            Err(error) => {
                output.error(&format!(
                    "{} format: {}",
                    crate::task::grammar::NAME,
                    atomos_error::said(&error)
                ));
                return ExitCode::from(crate::task::USAGE);
            }
        }
    };
    run(&root, &chosen, output)
}

/// The paths `arguments` name from the directory `here`, as Git names them
/// in the repository at `root`, the root itself `.`: each joined to `here`,
/// its `..` and `.` taken lexically.
///
/// # Errors
///
/// A path names nothing ([`Error::Unnamed`]), or lies outside the
/// repository ([`Error::Outside`]).
pub(crate) fn given(here: &Path, root: &Path, arguments: &[String]) -> Result<Vec<String>, Error> {
    arguments
        .iter()
        .map(|argument| {
            let named = here.join(argument);
            if !named.exists() {
                return Err(Error::Unnamed {
                    path: argument.clone(),
                });
            }
            // `..` and `.` taken lexically, as Git takes a path it is named:
            // by the one leaf every crate makes a path normal by (§5d rule
            // 28), a climb above the root staying at the root.
            let normal = lexically_normal(&named);
            let within = normal.strip_prefix(root).map_err(|_| Error::Outside {
                path: argument.clone(),
                root: root.to_path_buf(),
            })?;
            let within = within.to_string_lossy();
            Ok(if within.is_empty() {
                ".".to_owned()
            } else {
                within.into_owned()
            })
        })
        .collect()
}

/// The files `chosen` names of the repository at `root` put in their form
/// ([`fixed`]): each file written said, what could not be mended said, and
/// 0 where nothing is left, 1 otherwise.
pub(crate) fn run(root: &Path, chosen: &Chosen, output: &Output) -> ExitCode {
    match fixed(root, chosen) {
        Ok((written, unmended)) => {
            for path in &written {
                output.relayed(format!("fixed {path}\n"));
            }
            for finding in &unmended {
                output.error(&format!("{finding}: move it by hand"));
            }
            output.relayed(format!(
                "{} file(s) written, {} left to mend by hand\n",
                written.len(),
                unmended.len()
            ));
            if unmended.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(Error::Linked(findings)) => {
            for finding in &findings {
                output.error(&format!(
                    "{finding}; nothing is written and rustfmt is not started while it is there"
                ));
            }
            ExitCode::FAILURE
        }
        Err(Error::Unbased(baseless)) => crate::task::failed(
            output,
            &format!(
                "{}; {}, or name the files: cargo xtask format FILE...",
                atomos_error::said(&baseless),
                baseless.remedy()
            ),
        ),
        Err(error) => crate::task::failed(output, &atomos_error::said(&error)),
    }
}

/// The text the task writes into the file at `path` of the repository at
/// `root`, whose text is `text`: the order of `atomos_conformance::fix`,
/// then, for Rust, rustfmt over it -- `None` where it writes nothing --
/// and what could not be mended. rustfmt reads the text on its standard
/// input, in the repository's root, where it finds the repository's
/// configuration, and formats that file alone, never a module it declares.
///
/// # Errors
///
/// rustfmt could not be started, or refused the text ([`Error::Unformatted`]).
pub fn formatted(
    root: &Path,
    path: &str,
    text: &str,
) -> Result<(Option<String>, Vec<Finding>), Error> {
    let mended = atomos_conformance::fix::fixed(path, text);
    let Some(written) = mended.text else {
        return Ok((None, mended.unmended));
    };
    if Path::new(path)
        .extension()
        .is_none_or(|extension| extension != "rs")
    {
        return Ok((Some(written), mended.unmended));
    }
    let unformatted = |why: String| Error::Unformatted {
        path: path.to_owned(),
        why,
    };
    let said = Program::new("rustfmt")
        .args(["--edition", EDITION])
        .input(written)
        .current_dir(root)
        .output(FORMATTING)
        .map_err(|error| unformatted(atomos_error::said(&error)))?;
    if !said.exit.success() {
        return Err(unformatted(
            String::from_utf8_lossy(&said.errors).trim().to_owned(),
        ));
    }
    // UTF-8 in, UTF-8 out: rustfmt writes the text it was handed.
    let formatted = String::from_utf8_lossy(&said.output).into_owned();
    Ok(((formatted != text).then_some(formatted), mended.unmended))
}

/// The patch that turns `old`, the text of the file at `path`, into `new`,
/// in the unified format `git apply` takes from the repository's root.
#[must_use]
pub fn patch(path: &str, old: &str, new: &str) -> String {
    let labels = (format!("a/{path}"), format!("b/{path}"));
    atomos_diff::unified(
        old,
        new,
        atomos_diff::Labels {
            old: &labels.0,
            new: &labels.1,
        },
        3,
    )
}

/// What a rules job says under the findings of the rules the fixer writes
/// away, of the files at `paths` of `tree`, the index of the repository at
/// `root`: the command that writes them, and the patch it writes, for
/// `git apply`; or why a file's patch could not be made. Nothing where
/// none of them has an order to write -- a finding of those rules that
/// no fix mends, which the finding says.
#[must_use]
pub fn shown(root: &Path, tree: &Tree, paths: &BTreeSet<&str>) -> Vec<String> {
    let mut named = Vec::new();
    let mut patches = Vec::new();
    let mut refused = Vec::new();
    for path in paths {
        // A file that is no UTF-8 is its rule's finding, and has no patch.
        let Some(text) = tree
            .file(path)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
        else {
            continue;
        };
        match formatted(root, path, text) {
            Ok((Some(written), _)) => {
                named.push(*path);
                patches.extend(patch(path, text, &written).lines().map(str::to_owned));
            }
            Ok((None, _)) => {}
            Err(error) => refused.push(format!(
                "  FIX   {path}: no patch: {}",
                atomos_error::said(&error)
            )),
        }
    }
    let mut lines = Vec::new();
    if !named.is_empty() {
        lines.push(format!(
            "  FIX   {} {} writes what these rules ask; the patch it writes, for git apply in \
             the repository's root:",
            atomos_conformance::fix::COMMAND,
            named.join(" ")
        ));
        lines.extend(patches);
        lines.push("  FIX   the patch ends here".to_owned());
    }
    // Apart from the patch, which `git apply` reads whole.
    lines.extend(refused);
    lines
}

/// The files `chosen` names of the repository at `root` put in their form,
/// and the width table, the properties' table, the terminal emulator's
/// tables (`atomos_conformance::terminal_tables`) and the owner table's
/// entries generated where the tree holds their sources: the paths written
/// again, and the departures no fix mends. Nothing is written while a
/// symbolic link stands among the working tree's Rust, as the `unsafe` rule
/// finds it, nor before every file is read; and each file is opened beneath
/// `root` through no link, to be read and again to be written, so that a
/// link that comes after the look leads nowhere.
///
/// # Errors
///
/// Git could not list the files; the change has no base; a symbolic link
/// among the Rust ([`Error::Linked`]); a directory could not be looked at;
/// a file could not be opened, read or written; rustfmt refused a file;
/// the database's files make no table, or a terminal table's sources none
/// ([`Error::TerminalTable`]).
pub fn fixed(root: &Path, chosen: &Chosen) -> Result<(Vec<String>, Vec<Finding>), Error> {
    let found = atomos_conformance::linked_sources(&linked(root)?);
    if !found.is_empty() {
        return Err(Error::Linked(found));
    }
    let paths = listed(root, chosen)?;
    let directory = std::fs::File::open(root).map_err(unread(root))?;
    let mut mended_texts = Vec::new();
    let mut unmended = Vec::new();
    for path in paths {
        let read = beneath(&directory, &path, OpenHow::READ_BENEATH).and_then(|mut file| {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut file, &mut text).map(|_| text)
        });
        let text = match read {
            Ok(text) => text,
            // A file deleted and not yet staged is listed, and has nothing
            // to mend.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => return Err(unread(&root.join(&path))(source)),
        };
        let (written, left) = formatted(root, &path, &text)?;
        unmended.extend(left);
        if let Some(written) = written {
            mended_texts.push((path, written));
        }
    }
    let mut written = Vec::new();
    for (path, text) in mended_texts {
        beneath(&directory, &path, OpenHow::WRITE_BENEATH)
            .and_then(|mut file| std::io::Write::write_all(&mut file, text.as_bytes()))
            .map_err(unmade(&root.join(&path)))?;
        written.push(path);
    }
    // The tables of the Unicode Character Database: beneath the places of
    // the Rust, which hold no symbolic link (above).
    written.extend(tabled(root)?);
    written.extend(terminal_tabled(root)?);
    let owned = owned(root, &directory)?;
    written.extend(owned.0);
    unmended.extend(owned.1);
    Ok((written, unmended))
}

/// The paths `chosen` names of the repository at `root` that the fixer
/// writes, in their order, once each: Git's names, the tracked and those
/// not yet tracked alike.
///
/// # Errors
///
/// Git could not be asked, or the change has no base.
fn listed(root: &Path, chosen: &Chosen) -> Result<BTreeSet<String>, Error> {
    let untracked = ["ls-files", "-z", "--others", "--exclude-standard"];
    let mut paths = Vec::new();
    match chosen {
        Chosen::Touched(named) => {
            let base = crate::base::resolved(root, named.as_deref()).map_err(Error::Unbased)?;
            let changed = crate::repository::asked(
                root,
                &[
                    "diff",
                    "--no-renames",
                    "--name-only",
                    "--diff-filter=d",
                    "-z",
                    base.compared(),
                    "--",
                ],
                None,
            )?;
            paths.extend(crate::repository::names(&changed));
            let others = crate::repository::asked(root, &untracked, None)?;
            paths.extend(crate::repository::names(&others));
        }
        Chosen::Given(given) => {
            let mut arguments: Vec<&str> = vec!["ls-files", "-z", "--cached", "--others"];
            arguments.extend(["--exclude-standard", "--"]);
            arguments.extend(given.iter().map(String::as_str));
            let said = crate::repository::asked(root, &arguments, None)?;
            paths.extend(crate::repository::names(&said));
        }
    }
    Ok(paths
        .into_iter()
        .filter(|path| atomos_conformance::fix::writes(path))
        .collect())
}

/// The tables generated from the files of the Unicode Character Database in
/// the working tree of the repository at `root` -- the width table, under
/// the licence its crate's manifest and the workspace's publish it under
/// (where neither says one, the licence the table there names), the
/// properties' table where the tree holds a file only it is made from or
/// the table itself, and each table of another crate
/// (`character_database::tables`) where the tree holds it or a file only
/// it is made from, under its crate's licence -- each written where it
/// differs from what is there:
/// the paths written. A tree without the database has no table to make; a
/// manifest that cannot be read, or no licence said at all, is an error.
pub(crate) fn tabled(root: &Path) -> Result<Vec<String>, Error> {
    use atomos_conformance::character_database::{
        DIRECTORY, FILES, MANIFEST, TABLE, generated_under, licence, properties, tables,
    };
    let directory = root.join(DIRECTORY);
    if !directory.is_dir() {
        return Ok(Vec::new());
    }
    let read = |file: &str| {
        let path = directory.join(file);
        std::fs::read_to_string(&path).map_err(|source| Error::Unread { path, source })
    };
    let write = |path: &str, table: String| -> Result<Option<String>, Error> {
        let place = root.join(path);
        if std::fs::read(&place).is_ok_and(|held| held == table.as_bytes()) {
            return Ok(None);
        }
        std::fs::write(&place, table).map_err(unmade(&place))?;
        Ok(Some(path.to_owned()))
    };
    let mut texts = [const { String::new() }; FILES.len()];
    for (text, file) in texts.iter_mut().zip(FILES) {
        *text = read(file)?;
    }
    // What says a table's licence: the workspace's manifest and its
    // crate's, and the table as it stands.
    let saying = |files: [&str; 3]| -> Result<Tree, Error> {
        let mut saying = Tree::new();
        for file in files {
            let path = root.join(file);
            match std::fs::read(&path) {
                Ok(bytes) => saying.insert(file, bytes),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => return Err(Error::Unread { path, source }),
            }
        }
        Ok(saying)
    };
    let licence_of = |manifest: &str, table: &str| {
        licence(&saying(["Cargo.toml", manifest, table])?, table).map_err(Error::Table)
    };
    let licence = licence_of(MANIFEST, TABLE)?;
    let table =
        generated_under(texts.each_ref().map(String::as_str), &licence).map_err(Error::Table)?;
    let mut written: Vec<String> = write(TABLE, table)?.into_iter().collect();
    if properties::held(|path| root.join(path).is_file()) {
        let mut texts = [const { String::new() }; properties::FILES.len()];
        for (text, file) in texts.iter_mut().zip(properties::FILES) {
            *text = read(file)?;
        }
        let table =
            properties::generated(texts.each_ref().map(String::as_str)).map_err(Error::Table)?;
        written.extend(write(properties::TABLE, table)?);
    }
    for table in tables::TABLES {
        if !table.held(|path| root.join(path).is_file()) {
            continue;
        }
        let mut texts = Vec::with_capacity(table.files.len());
        for file in table.files {
            texts.push(read(file)?);
        }
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        let licence = licence_of(table.manifest, table.path)?;
        let made = (table.generated)(&texts, &licence).map_err(Error::Table)?;
        written.extend(write(table.path, made)?);
    }
    Ok(written)
}

/// The terminal emulator's tables made from VTE's lists and X.Org's
/// `rgb.txt` in the working tree of the repository at `root`
/// (`atomos_conformance::terminal_tables`), each written where it differs
/// from what is there: the paths written. A tree that holds neither a
/// table nor any of its sources has that table to make no more than the
/// rule reads it.
pub(crate) fn terminal_tabled(root: &Path) -> Result<Vec<String>, Error> {
    let mut written = Vec::new();
    for table in atomos_conformance::terminal_tables::TABLES {
        let place = root.join(table.path);
        if !place.exists()
            && !table
                .sources
                .iter()
                .any(|source| root.join(source).exists())
        {
            continue;
        }
        let mut texts = Vec::with_capacity(table.sources.len());
        for source in table.sources {
            let path = root.join(source);
            texts.push(
                std::fs::read_to_string(&path).map_err(|source| Error::Unread { path, source })?,
            );
        }
        let made = (table.make)(&texts.iter().map(String::as_str).collect::<Vec<_>>())
            .map_err(Error::TerminalTable)?;
        if std::fs::read(&place).is_ok_and(|held| held == made.as_bytes()) {
            continue;
        }
        std::fs::write(&place, made).map_err(unmade(&place))?;
        written.push(table.path.to_owned());
    }
    Ok(written)
}

/// The file at `path` below `directory`, opened as `how` says beneath it
/// through no symbolic link (`openat2(2)` with `RESOLVE_BENEATH` and
/// `RESOLVE_NO_SYMLINKS`): a name of the path that is a link, the file's
/// own included, or one that leads above, is refused.
fn beneath(
    directory: &std::fs::File,
    path: &str,
    how: OpenHow,
) -> Result<std::fs::File, std::io::Error> {
    use std::os::fd::AsFd as _;
    let path = std::ffi::CString::new(path)?;
    atomos_syscall_process::file::openat2(At::Directory(directory.as_fd()), &path, how)
        .map(std::fs::File::from)
        .map_err(std::io::Error::from)
}

/// Every symbolic link of the working tree of the repository at `root`
/// where its Rust is ([`atomos_conformance::RUST_SOURCES`]), whatever its
/// name, and tracked, not yet tracked or ignored alike -- as the file
/// system holds it now, not as the index does: each of those places and
/// each directory above one, and everything beneath them, a link put in
/// the tree by its path and never followed.
///
/// # Errors
///
/// A directory beneath could not be read.
fn linked(root: &Path) -> Result<Tree, Error> {
    let mut tree = Tree::new();
    let mut directories = Vec::new();
    for place in atomos_conformance::RUST_SOURCES {
        let place = place.trim_end_matches('/');
        let mut at = place;
        loop {
            if std::fs::symlink_metadata(root.join(at))
                .is_ok_and(|found| found.file_type().is_symlink())
            {
                tree.insert_link(at);
            }
            match at.rsplit_once('/') {
                Some((above, _)) => at = above,
                None => break,
            }
        }
        if std::fs::symlink_metadata(root.join(place)).is_ok_and(|found| found.is_dir()) {
            directories.push(place.to_owned());
        }
    }
    while let Some(directory) = directories.pop() {
        let place = root.join(&directory);
        for entry in std::fs::read_dir(&place).map_err(unread(&place))? {
            let entry = entry.map_err(unread(&place))?;
            let path = format!("{directory}/{}", entry.file_name().to_string_lossy());
            let kind = entry.file_type().map_err(unread(&place))?;
            if kind.is_symlink() {
                tree.insert_link(path);
            } else if kind.is_dir() {
                directories.push(path);
            }
        }
    }
    Ok(tree)
}

/// The entries the owner table generates (§7a rule 17), with the technology
/// table's (C-TECHNOLOGIES-1), written into `clippy.toml` and `deny.toml` of the
/// working tree at `root`, where they are not the tables': the paths
/// written, and what stops one. Each file is read and written beneath
/// `directory`, the tree's root opened, through no symbolic link, as the
/// Rust files are ([`beneath`]). A repository without the table has nothing
/// of it to write.
fn owned(root: &Path, directory: &std::fs::File) -> Result<(Vec<String>, Vec<Finding>), Error> {
    use atomos_conformance::owners;
    let read = |path: &str| {
        let read = beneath(directory, path, OpenHow::READ_BENEATH).and_then(|mut file| {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut file, &mut text).map(|_| text)
        });
        match read {
            Ok(text) => Ok(Some(text)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(unread(&root.join(path))(source)),
        }
    };
    let Some(table) = read(owners::TABLE)? else {
        return Ok((Vec::new(), Vec::new()));
    };
    // The technology table's libraries and replaced packages are refused in
    // deny.toml beside the owner table's crates (C-TECHNOLOGIES-1); a tree
    // without it adds none. A row of it out of its form would drop its
    // packages' refusals: nothing is written while one is.
    let (technologies, unread) = atomos_conformance::technologies::refusals(
        &read(atomos_conformance::technologies::TABLE)?.unwrap_or_default(),
        &read(atomos_conformance::technologies::DEPENDENTS)?.unwrap_or_default(),
        read("Cargo.lock")?.as_deref(),
    );
    if !unread.is_empty() {
        return Ok((Vec::new(), unread));
    }
    let mut files = Vec::new();
    for path in [owners::CLIPPY, owners::DENY] {
        // A generated file that is not there is the rule's to say.
        if let Some(text) = read(path)? {
            files.push((path, text));
        }
    }
    let borrowed: Vec<(&'static str, &str)> = files
        .iter()
        .map(|(path, text)| (*path, text.as_str()))
        .collect();
    let fixed = owners::fixed(&table, &technologies, &borrowed);
    let mut written = Vec::new();
    for (path, text) in fixed.written {
        beneath(directory, path, OpenHow::WRITE_BENEATH)
            .and_then(|mut file| std::io::Write::write_all(&mut file, text.as_bytes()))
            .map_err(unmade(&root.join(path)))?;
        written.push(path.to_owned());
    }
    Ok((written, fixed.unmended))
}

#[cfg(test)]
mod tests {
    use atomos_output::Output;

    use super::fixed;
    use crate::task::Error;
    use crate::task::tests::{every, git};

    /// Verifies: REQ-TEXT-1. Technique: state-transition (the width table's
    /// files alone, then the properties' too: the table made, nothing left to
    /// make, a file of the properties' missing). Oracle: specification -- the
    /// fix writes the properties' table where the tree holds what it is made
    /// from, and fails naming the file it misses.
    #[test]
    fn the_fix_writes_the_properties_table_where_the_tree_holds_its_files() {
        use atomos_conformance::character_database::{DIRECTORY, FILES, TABLE, properties};
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q"]);
        memberless_workspace(root);
        for place in [DIRECTORY, TABLE, properties::TABLE] {
            let place = root.join(place);
            let made = if place.extension().is_some() {
                place.parent().expect("a directory").to_owned()
            } else {
                place
            };
            std::fs::create_dir_all(made).expect("made");
        }
        // A database every property of which takes its default everywhere.
        let defaults = [
            ("BidiMirroring.txt", "# @missing: 0000..10FFFF; <none>\n"),
            (
                "DerivedBidiClass.txt",
                "# @missing: 0000..10FFFF; Left_To_Right\n",
            ),
            (
                "DerivedCombiningClass.txt",
                "# @missing: 0000..10FFFF; Not_Reordered\n",
            ),
            (
                "DerivedCoreProperties.txt",
                "# @missing: 0000..10FFFF; InCB; None\n",
            ),
            (
                "DerivedGeneralCategory.txt",
                "# @missing: 0000..10FFFF; Cn\n",
            ),
            (
                "DerivedJoiningGroup.txt",
                "# @missing: 0000..10FFFF; No_Joining_Group\n",
            ),
            ("DerivedJoiningType.txt", "# @missing: 0000..10FFFF; U\n"),
            ("EastAsianWidth.txt", "# @missing: 0000..10FFFF; N\n"),
            (
                "GraphemeBreakProperty.txt",
                "# @missing: 0000..10FFFF; Other\n",
            ),
            (
                "IndicSyllabicCategory.txt",
                "# @missing: 0000..10FFFF; Other\n",
            ),
            ("LineBreak.txt", "# @missing: 0000..10FFFF; XX\n"),
            (
                "PropertyValueAliases.txt",
                "# @missing: 0000..10FFFF; Bidi_Paired_Bracket; <none>\n\
                 # @missing: 0000..10FFFF; Bidi_Paired_Bracket_Type; n\n\
                 bc ; L ; Left_To_Right\nbpt; n ; None\nccc; 0; NR ; Not_Reordered\nea ; N ; Neutral\ngc ; Cn ; Unassigned\n\
                 GCB; XX ; Other\nInCB; None ; None\nInSC; Other ; Other\njg ; No_Joining_Group ; No_Joining_Group\n\
                 jt ; U ; Non_Joining\nlb ; XX ; Unknown\nSB ; XX ; Other\nsc ; Zzzz ; Unknown\n\
                 vo ; R ; Rotated\nWB ; XX ; Other\n",
            ),
            ("Scripts.txt", "# @missing: 0000..10FFFF; Unknown\n"),
            (
                "SentenceBreakProperty.txt",
                "# @missing: 0000..10FFFF; Other\n",
            ),
            ("VerticalOrientation.txt", "# @missing: 0000..10FFFF; R\n"),
            ("WordBreakProperty.txt", "# @missing: 0000..10FFFF; Other\n"),
        ];
        let mut files: Vec<&str> = FILES.to_vec();
        files.extend(properties::FILES);
        files.sort_unstable();
        files.dedup();
        for file in &files {
            let header = if *file == "emoji-data.txt" {
                "# emoji-data.txt\n# Version: 18.0\n".to_owned()
            } else {
                format!("# {}-18.0.0.txt\n", file.trim_end_matches(".txt"))
            };
            let body = defaults
                .iter()
                .find(|(named, _)| named == file)
                .map_or("", |(_, body)| body);
            std::fs::write(root.join(DIRECTORY).join(file), header + body).expect("written");
        }
        let (written, _) = fixed(root, &every()).expect("fixed");
        assert_eq!(written, [TABLE, properties::TABLE]);
        let texts = properties::FILES
            .map(|file| std::fs::read_to_string(root.join(DIRECTORY).join(file)).expect("laid"));
        let table = std::fs::read_to_string(root.join(properties::TABLE)).expect("written");
        assert_eq!(
            Ok(table.clone()),
            properties::generated(texts.each_ref().map(String::as_str))
        );
        assert!(table.contains("\nlb\t0000\tXX\n"), "{table}");
        assert_eq!(
            fixed(root, &every()).expect("fixed"),
            (Vec::new(), Vec::new())
        );
        std::fs::remove_file(root.join(DIRECTORY).join("LineBreak.txt")).expect("removed");
        assert!(matches!(
            fixed(root, &every()),
            Err(Error::Unread { path, .. }) if path.ends_with("LineBreak.txt")
        ));
    }

    /// Verifies: REQ-TEXT-1. Technique: state-transition (the width table's
    /// files alone; then a table of another crate there, under its crate's
    /// licence: made, nothing left to make; a table held, a file of it
    /// missing; a file that makes no table). Oracle: specification
    /// -- the fix writes each table of another crate where the tree holds it
    /// or a file only it is made from, as its generator makes it under the
    /// licence its crate's manifest says, and fails naming what keeps it.
    #[test]
    fn the_fix_writes_another_crate_s_table_under_its_crate_s_licence() {
        use atomos_conformance::character_database::{
            DIRECTORY, Error as Table, FILES, TABLE, tables,
        };
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q"]);
        let [folding, _, _, words] = tables::TABLES;
        std::fs::write(
            root.join("Cargo.toml"),
            WORKSPACE_MANIFEST.replace("MEMBERS", "\"crates/atomos-text-editor-model\""),
        )
        .expect("written");
        for place in [DIRECTORY, TABLE, words.path] {
            let place = root.join(place);
            let made = if place.extension().is_some() {
                place.parent().expect("a directory").to_owned()
            } else {
                place
            };
            std::fs::create_dir_all(made).expect("made");
        }
        std::fs::write(
            root.join(words.manifest),
            "[package]\nname = \"atomos-text-editor-model\"\nlicense = \"GPL-3.0-or-later\"\n",
        )
        .expect("written");
        for file in FILES {
            let text = match file {
                "emoji-data.txt" => "# emoji-data.txt\n# Version: 18.0\n".to_owned(),
                "DerivedGeneralCategory.txt" => {
                    "# DerivedGeneralCategory-18.0.0.txt\n# @missing: 0000..10FFFF; Cn\n0041 ; Lu\n"
                        .to_owned()
                }
                _ => format!("# {}-18.0.0.txt\n", file.trim_end_matches(".txt")),
            };
            std::fs::write(root.join(DIRECTORY).join(file), text).expect("written");
        }
        let (written, _) = fixed(root, &every()).expect("fixed");
        assert_eq!(written, [TABLE], "no table of another crate held");
        std::fs::write(root.join(words.path), "// Edited by hand.\n").expect("written");
        let (written, _) = fixed(root, &every()).expect("fixed");
        assert_eq!(written, [words.path]);
        let general =
            std::fs::read_to_string(root.join(DIRECTORY).join("DerivedGeneralCategory.txt"))
                .expect("laid");
        assert_eq!(
            std::fs::read_to_string(root.join(words.path)).expect("written"),
            (words.generated)(&[&general], "GPL-3.0-or-later").expect("a table")
        );
        assert_eq!(
            fixed(root, &every()).expect("fixed"),
            (Vec::new(), Vec::new())
        );
        // The folding table held, its own file missing.
        std::fs::create_dir_all(root.join(folding.path).parent().expect("a directory"))
            .expect("made");
        std::fs::write(root.join(folding.path), "// Edited by hand.\n").expect("written");
        assert!(matches!(
            fixed(root, &every()),
            Err(Error::Unread { path, .. }) if path.ends_with("CaseFolding.txt")
        ));
        std::fs::remove_file(root.join(folding.path)).expect("removed");
        // A General Category that leaves code points without one makes no
        // table of words.
        std::fs::write(
            root.join(DIRECTORY).join("DerivedGeneralCategory.txt"),
            "# DerivedGeneralCategory-18.0.0.txt\n0041 ; Lu\n",
        )
        .expect("written");
        assert!(matches!(
            fixed(root, &every()),
            Err(Error::Table(Table::Uncovered { code: 0, .. }))
        ));
    }

    /// Verifies: REQ-CI-28. Technique: partition. Oracle: specification.
    /// §5d rules 24 and 25: the fix writes again exactly the files out of
    /// order, tracked or not yet, leaves an ordered one and one deleted
    /// alone, says what it cannot mend, and fails on a file it cannot read,
    /// or cannot open beneath the root through no symbolic link -- a link
    /// out of the crates' sources, to one out of order outside the
    /// repository, left as it is.
    #[test]
    fn the_fix_writes_again_only_what_is_out_of_order() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &[]);
        let write = |path: &str, text: &[u8]| {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
            std::fs::write(at, text).expect("written");
        };
        write(
            "crates/a/src/ordered.rs",
            b"#[derive(Debug, Clone)]\nstruct A;\n",
        );
        write(
            "crates/a/src/tracked.rs",
            b"#[derive(Clone, Debug)]\nstruct B;\n",
        );
        write("crates/a/src/gone.rs", b"struct C;\n");
        git(root, &["add", "."]);
        std::fs::remove_file(root.join("crates/a/src/gone.rs")).expect("removed");
        write(
            "crates/a/src/untracked.rs",
            b"#[derive(PartialEq, Debug)]\nstruct D;\n",
        );
        write("crates/a/src/broken.rs", b"fn (\n");
        write("notes.txt", b"#[derive(Clone, Debug)]\n");
        let (written, unmended) = fixed(root, &every()).expect("fixed");
        assert_eq!(
            written,
            ["crates/a/src/tracked.rs", "crates/a/src/untracked.rs"]
        );
        assert_eq!(
            std::fs::read_to_string(root.join("crates/a/src/tracked.rs")).expect("read"),
            "#[derive(Debug, Clone)]\nstruct B;\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("crates/a/src/untracked.rs")).expect("read"),
            "#[derive(Debug, PartialEq)]\nstruct D;\n"
        );
        assert!(
            !unmended.is_empty()
                && unmended
                    .iter()
                    .all(|finding| finding.path == "crates/a/src/broken.rs"),
            "{unmended:?}"
        );
        // Fixed once, nothing is left to write.
        std::fs::remove_file(root.join("crates/a/src/broken.rs")).expect("removed");
        assert_eq!(
            fixed(root, &every()).expect("fixed"),
            (Vec::new(), Vec::new())
        );
        // A link the rule does not find, out of the crates' sources: not
        // opened, as no name of a path is followed.
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let outside = elsewhere.path().join("outside.rs");
        std::fs::write(&outside, b"#[derive(Clone, Debug)]\nstruct E;\n").expect("written");
        std::fs::create_dir(root.join("tools")).expect("made");
        std::os::unix::fs::symlink(&outside, root.join("tools/linked.rs")).expect("linked");
        let refused = fixed(root, &every()).expect_err("a link is opened through");
        assert!(
            matches!(&refused, Error::Unread { path, .. } if path.ends_with("tools/linked.rs")),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            std::fs::read_to_string(&outside).expect("read"),
            "#[derive(Clone, Debug)]\nstruct E;\n",
            "nothing written through a link"
        );
        std::fs::remove_file(root.join("tools/linked.rs")).expect("removed");
        write("crates/a/src/latin1.rs", b"// caf\xe9\n");
        assert!(matches!(fixed(root, &every()), Err(Error::Unread { .. })));
        assert!(fixed(&root.join("nowhere"), &every()).is_err());
    }

    /// A workspace's manifest under Apache-2.0, its members written for
    /// `MEMBERS`.
    const WORKSPACE_MANIFEST: &str =
        "[workspace]\nmembers = [MEMBERS]\n\n[workspace.package]\nlicense = \"Apache-2.0\"\n";

    /// The workspace's manifest of [`WORKSPACE_MANIFEST`] with no member
    /// written at `root`: a table no member holds carries its licence.
    fn memberless_workspace(root: &std::path::Path) {
        std::fs::write(
            root.join("Cargo.toml"),
            WORKSPACE_MANIFEST.replace("MEMBERS", ""),
        )
        .expect("written");
    }

    /// Verifies: REQ-OUT-4 and REQ-CI-41. Technique: partition (the table's
    /// crate a member under a licence of its own, the workspace's licence
    /// alone, no manifest but the table's own header, nothing that says one,
    /// a manifest that does not read). Oracle: specification (C-LICENCE-2: the
    /// table carries its crate's licence as the manifests publish it) -- the
    /// table written says it, and what keeps the fix from knowing it is its
    /// error, naming the file.
    #[test]
    fn the_fix_writes_the_width_table_under_the_licence_its_manifests_say() {
        use atomos_conformance::character_database::{
            DIRECTORY, Error as Table, FILES, MANIFEST, TABLE, generated_under,
        };
        let laid = || {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            std::fs::create_dir_all(root.join(DIRECTORY)).expect("made");
            std::fs::create_dir_all(root.join(TABLE).parent().expect("a directory")).expect("made");
            let texts = FILES.map(|file| {
                let text = if file == "emoji-data.txt" {
                    "# emoji-data.txt\n# Version: 18.0\n".to_owned()
                } else {
                    format!("# {}-18.0.0.txt\n", file.trim_end_matches(".txt"))
                };
                std::fs::write(root.join(DIRECTORY).join(file), &text).expect("written");
                text
            });
            (directory, texts)
        };
        let table = |texts: &[String; 5], licence: &str| {
            generated_under(texts.each_ref().map(String::as_str), licence).expect("a table")
        };
        let member = WORKSPACE_MANIFEST.replace("MEMBERS", "\"crates/atomos-terminal-text\"");
        for (case, workspace, own, said) in [
            (
                "the crate's own",
                Some(member.as_str()),
                Some(
                    "[package]\nname = \"atomos-terminal-text\"\nlicense = \"MIT OR Apache-2.0\"\n",
                ),
                "MIT OR Apache-2.0",
            ),
            (
                "the workspace's, the crate taking it",
                Some(member.as_str()),
                Some("[package]\nname = \"atomos-terminal-text\"\nlicense.workspace = true\n"),
                "Apache-2.0",
            ),
            (
                "the workspace's, in no member",
                Some(WORKSPACE_MANIFEST),
                None,
                "Apache-2.0",
            ),
        ] {
            let (directory, texts) = laid();
            let root = directory.path();
            if let Some(workspace) = workspace {
                std::fs::write(root.join("Cargo.toml"), workspace.replace("MEMBERS", ""))
                    .expect("written");
            }
            if let Some(own) = own {
                std::fs::write(root.join(MANIFEST), own).expect("written");
            }
            assert_eq!(
                crate::fix::tabled(root).expect("made"),
                vec![TABLE.to_owned()],
                "{case}"
            );
            assert_eq!(
                std::fs::read_to_string(root.join(TABLE)).expect("read"),
                table(&texts, said),
                "{case}"
            );
        }
        // No manifest: the licence the table there names, kept.
        let (directory, texts) = laid();
        let root = directory.path();
        std::fs::write(root.join(TABLE), "// SPDX-License-Identifier: MPL-2.0\n").expect("written");
        assert_eq!(
            crate::fix::tabled(root).expect("made"),
            vec![TABLE.to_owned()]
        );
        assert_eq!(
            std::fs::read_to_string(root.join(TABLE)).expect("read"),
            table(&texts, "MPL-2.0")
        );
        // Nothing that says one.
        std::fs::remove_file(root.join(TABLE)).expect("removed");
        assert!(matches!(
            crate::fix::tabled(root),
            Err(Error::Table(Table::Unlicensed))
        ));
        // A manifest that does not read: a directory where it is to be.
        std::fs::create_dir_all(root.join(MANIFEST)).expect("made");
        assert!(matches!(
            crate::fix::tabled(root),
            Err(Error::Unread { path, .. }) if path == root.join(MANIFEST)
        ));
    }

    /// Verifies: REQ-OUT-4. Technique: state-transition (no table, the
    /// table made, nothing left to make, a file that does not read, a file
    /// missing). Oracle: specification -- the fix writes what the files
    /// make, once, and fails naming what keeps it from making it.
    #[test]
    fn the_fix_writes_the_width_table_the_character_database_makes() {
        use atomos_conformance::character_database::{DIRECTORY, FILES, TABLE, generated_under};
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &[]);
        memberless_workspace(root);
        std::fs::create_dir_all(root.join(DIRECTORY)).expect("made");
        std::fs::create_dir_all(root.join(TABLE).parent().expect("a directory")).expect("made");
        let texts = FILES.map(|file| {
            let text = if file == "emoji-data.txt" {
                "# emoji-data.txt\n# Version: 18.0\n2764 ; Emoji\n".to_owned()
            } else {
                format!("# {}-18.0.0.txt\n", file.trim_end_matches(".txt"))
            };
            std::fs::write(root.join(DIRECTORY).join(file), &text).expect("written");
            text
        });
        let (written, unmended) = fixed(root, &every()).expect("fixed");
        assert_eq!((written, unmended), (vec![TABLE.to_owned()], Vec::new()));
        assert_eq!(
            std::fs::read_to_string(root.join(TABLE)).expect("read"),
            generated_under(texts.each_ref().map(String::as_str), "Apache-2.0").expect("a table")
        );
        assert_eq!(
            fixed(root, &every()).expect("fixed"),
            (Vec::new(), Vec::new())
        );
        std::fs::write(root.join(DIRECTORY).join(FILES[1]), "no version\n").expect("written");
        assert!(matches!(fixed(root, &every()), Err(Error::Table(_))));
        std::fs::remove_file(root.join(DIRECTORY).join(FILES[1])).expect("removed");
        assert!(matches!(fixed(root, &every()), Err(Error::Unread { .. })));
    }

    /// Verifies: REQ-TERMINAL-5. Technique: state-transition (no table nor
    /// source, every table made, nothing left to make, a table edited by
    /// hand, a source that does not read, a source missing). Oracle:
    /// specification -- the fix writes what each table's sources make, once,
    /// and fails naming what keeps it from making one.
    #[test]
    fn the_fix_writes_the_terminal_tables_their_sources_make() {
        use atomos_conformance::terminal_tables::TABLES;
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q"]);
        assert_eq!(
            fixed(root, &every()).expect("fixed"),
            (Vec::new(), Vec::new())
        );
        let sources = [
            "sequences = [\n    seq_CONTROL('NUL', 0x00, comment='nul'),\n]\n",
            "",
            "modes = [\n    mode_ECMA('IRM', 4, default=False, flags=Flags.WRITABLE),\n]\n",
            "",
            "255 250 250\t\tsnow\n",
        ];
        let mut texts = sources.iter();
        let mut made = Vec::new();
        for table in TABLES {
            let mut own = Vec::new();
            for source in table.sources {
                let text = texts.next().expect("a text of every source");
                let place = root.join(source);
                std::fs::create_dir_all(place.parent().expect("a directory")).expect("made");
                std::fs::write(place, text).expect("written");
                own.push(*text);
            }
            let place = root.join(table.path);
            std::fs::create_dir_all(place.parent().expect("a directory")).expect("made");
            made.push((table.make)(&own).expect("a table"));
        }
        let paths: Vec<String> = TABLES.iter().map(|table| table.path.to_owned()).collect();
        assert_eq!(fixed(root, &every()).expect("fixed"), (paths, Vec::new()));
        for (table, made) in TABLES.iter().zip(&made) {
            assert_eq!(
                &std::fs::read_to_string(root.join(table.path)).expect("read"),
                made
            );
        }
        assert_eq!(
            fixed(root, &every()).expect("fixed"),
            (Vec::new(), Vec::new())
        );
        let names = TABLES[2].path;
        std::fs::write(root.join(names), "// by hand\n").expect("written");
        assert_eq!(
            fixed(root, &every()).expect("fixed"),
            (vec![names.to_owned()], Vec::new())
        );
        std::fs::write(root.join(TABLES[0].sources[0]), "no list\n").expect("written");
        assert!(matches!(
            fixed(root, &every()),
            Err(Error::TerminalTable(_))
        ));
        std::fs::remove_file(root.join(TABLES[0].sources[0])).expect("removed");
        assert!(matches!(fixed(root, &every()), Err(Error::Unread { .. })));
    }

    /// Verifies: REQ-CI-57. Technique: partition. Oracle: specification.
    /// \u{a7}7a rule 17: the fix writes the owner table's entries into
    /// `deny.toml` and `clippy.toml` where they are not the table's, leaves
    /// the rest of each file as it was, says what it cannot mend, and opens
    /// each beneath the root through no symbolic link -- a linked
    /// `deny.toml` is refused, and the file it leads to left as it is.
    #[test]
    fn the_fix_writes_the_owner_table_s_entries_beneath_the_root_alone() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &[]);
        let write = |path: &str, text: &[u8]| {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
            std::fs::write(at, text).expect("written");
        };
        // The owner table's entries are written where they are not the
        // table's, and the rest of the file is left as it was (§7a rule 17).
        let begin = atomos_conformance::owners::BEGIN;
        let end = atomos_conformance::owners::END;
        write("ci/owners.tsv", b"crate\tzbus\t-\t-\tits own client\n");
        write(
            "deny.toml",
            format!("[bans]\n{begin}\ndeny = []\n{end}\n").as_bytes(),
        );
        let (written, unmended) = fixed(root, &every()).expect("fixed");
        assert_eq!(
            (written, unmended),
            (vec!["deny.toml".to_owned()], Vec::new())
        );
        assert_eq!(
            std::fs::read_to_string(root.join("deny.toml")).expect("read"),
            format!(
                "[bans]\n{begin}\ndeny = [\n    {{ crate = \"zbus\", reason = \"its own client\" }},\n]\n{end}\n"
            )
        );
        // A row of the technology table out of its form would drop its
        // packages' refusals (C-TECHNOLOGIES-1): it is said, and nothing is
        // written while it is.
        let technologies = atomos_conformance::technologies::TABLE;
        write(
            technologies,
            b"# kind: data\n\
              # columns:\ttechnology\towner\taccess\tlibraries\tfuzz\t[kind:]\t[layer:]\t[replaced:]\t[foreign:]\t[users:]\t[tests:]\t[primitives:]\t[review:]\t[standard:]\t[versions:]\t[spellings:]\t[beside:]\t[through:]\t[unreached:]\twhy\n\
              a format\tatomos-a\tsees\tpng\t-\twhy\n",
        );
        let (written, unmended) = fixed(root, &every()).expect("fixed");
        assert_eq!(written, Vec::<String>::new());
        assert!(
            !unmended.is_empty() && unmended.iter().all(|finding| finding.path == technologies),
            "{unmended:?}"
        );
        std::fs::remove_file(root.join(technologies)).expect("removed");
        // A clippy.toml without its region is what the fix cannot mend.
        write("clippy.toml", b"doc-valid-idents = []\n");
        let (written, unmended) = fixed(root, &every()).expect("fixed");
        assert_eq!(written, Vec::<String>::new());
        assert_eq!(
            unmended
                .iter()
                .map(|finding| finding.path.as_str())
                .collect::<Vec<_>>(),
            ["clippy.toml"]
        );
        std::fs::remove_file(root.join("clippy.toml")).expect("removed");
        assert_eq!(
            fixed(root, &every()).expect("fixed"),
            (Vec::new(), Vec::new())
        );
        std::fs::remove_file(root.join("deny.toml")).expect("removed");
        std::fs::create_dir(root.join("deny.toml")).expect("made");
        assert!(matches!(fixed(root, &every()), Err(Error::Unread { .. })));
        std::fs::remove_dir(root.join("deny.toml")).expect("removed");
        // A deny.toml that is a link, to a file outside the repository:
        // refused, and nothing written through it.
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let outside = elsewhere.path().join("deny.toml");
        let unmended = format!("[bans]\n{begin}\ndeny = []\n{end}\n");
        std::fs::write(&outside, &unmended).expect("written");
        std::os::unix::fs::symlink(&outside, root.join("deny.toml")).expect("linked");
        let refused = fixed(root, &every()).expect_err("a link is opened through");
        assert!(
            matches!(&refused, Error::Unread { path, .. } if path.ends_with("deny.toml")),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            std::fs::read_to_string(&outside).expect("read"),
            unmended,
            "nothing written through a link"
        );
    }

    /// A workspace of one crate, `crates/a`, its library `lib`, in a
    /// repository of its own at `root` that ignores rustfmt's backups, as
    /// atomos's does, every file staged.
    fn workspace(root: &std::path::Path, lib: &str) {
        atomos_testkit::repository::made(root, &[]);
        std::fs::create_dir_all(root.join("crates/a/src")).expect("made");
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/a\"]\n",
        )
        .expect("written");
        std::fs::write(
            root.join("crates/a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("written");
        std::fs::write(root.join("crates/a/src/lib.rs"), lib).expect("written");
        std::fs::write(root.join(".gitignore"), "*.rs.bk\n").expect("written");
        git(root, &["add", "."]);
    }

    /// Out of rustfmt's form, and of rule 24's order.
    const UNFORMED: &str = "#[derive(Clone, Debug)]\nstruct   S ;\n";

    /// Verifies: REQ-CI-28. Technique: breakers, each a symbolic link the
    /// working tree holds among a crate's sources whatever its name, red
    /// without the fix -- a directory of modules linked out of the
    /// repository (`mod part;`), and a file no `.rs` names that a `#[path]`
    /// module is, both not yet tracked; one that Git ignores; the tracked
    /// link to a Rust file.
    /// Oracle: specification -- the fix ends in 1 naming the link, and
    /// neither it nor rustfmt, which is not started, writes what the link
    /// points at.
    #[test]
    fn the_fix_writes_through_no_linked_module_and_starts_no_rustfmt() {
        for (lib, link, target) in [
            ("mod part;\n", "part", "mod.rs"),
            (
                "#[path = \"data.txt\"]\nmod data;\n",
                "data.txt",
                "data.txt",
            ),
            ("#[path = \"x.rs.bk\"]\nmod x;\n", "x.rs.bk", "x.rs.bk"),
            ("mod linked;\n", "linked.rs", "linked.rs"),
        ] {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            workspace(root, lib);
            let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
            let outside = elsewhere.path().join(target);
            std::fs::write(&outside, UNFORMED).expect("written");
            let pointed = if target == "mod.rs" {
                elsewhere.path().to_owned()
            } else {
                outside.clone()
            };
            std::os::unix::fs::symlink(&pointed, root.join("crates/a/src").join(link))
                .expect("linked");
            if link == "linked.rs" {
                git(root, &["add", "."]);
            }
            let ended = crate::fix::run(root, &every(), &Output::kept(false).0);
            assert_eq!(
                std::fs::read_to_string(&outside).expect("read"),
                UNFORMED,
                "nothing written through {link}"
            );
            assert_eq!(
                format!("{ended:?}"),
                format!("{:?}", std::process::ExitCode::FAILURE),
                "{link}"
            );
            let Err(Error::Linked(found)) = fixed(root, &every()) else {
                panic!("{link} is no finding");
            };
            assert_eq!(
                found
                    .iter()
                    .map(|finding| (finding.path.as_str(), finding.rule))
                    .collect::<Vec<_>>(),
                [(format!("crates/a/src/{link}").as_str(), "C-UNSAFE-1")]
            );
        }
    }

    /// Verifies: REQ-CI-28. Technique: equivalence partitioning over where
    /// the link stands, a fault each -- a tracked crate's source directory
    /// (beneath the crates' place), the crates' place itself, and the
    /// directory above the fuzz targets' place -- replaced in the working
    /// tree by a link to a directory outside the repository that holds a
    /// file out of order. Oracle: specification -- the fix fails naming the
    /// link, and writes nothing beneath it.
    #[test]
    fn the_fix_writes_beneath_no_linked_parent_of_a_tracked_file() {
        for (link, inside) in [
            ("crates/a/src", "lib.rs"),
            ("crates", "a/src/lib.rs"),
            ("fuzz", "targets/x.rs"),
        ] {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            workspace(root, UNFORMED);
            let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
            let outside = elsewhere.path().join(inside);
            std::fs::create_dir_all(outside.parent().expect("in a directory")).expect("made");
            std::fs::write(&outside, UNFORMED).expect("written");
            let replaced = root.join(link);
            if replaced.exists() {
                std::fs::remove_dir_all(&replaced).expect("removed");
            }
            std::os::unix::fs::symlink(elsewhere.path(), &replaced).expect("linked");
            let refused = fixed(root, &every()).expect_err("a linked parent");
            assert_eq!(
                atomos_error::said(&refused),
                format!(
                    "the working tree holds symbolic links among its Rust, which rustfmt follows to whatever they point at: {link}"
                )
            );
            let ended = crate::fix::run(root, &every(), &Output::kept(false).0);
            assert_eq!(
                format!("{ended:?}"),
                format!("{:?}", std::process::ExitCode::FAILURE),
                "{link}"
            );
            assert_eq!(
                std::fs::read_to_string(&outside).expect("read"),
                UNFORMED,
                "nothing written beneath {link}"
            );
        }
    }
}
