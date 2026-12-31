// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask fix [<path>...]`: the mechanical form written into the
//! working tree rather than reported (decision 0279 rule 4) -- the order
//! of `atomos_conformance::fix`, then rustfmt over what it wrote -- in the
//! files the change touches against its base ([`crate::base`]) or, where
//! paths are given, in the files Git lists under them; and with them the
//! tables the repository generates from its sources: the width table from
//! the Unicode Character Database's files, and the entries the owner table
//! writes into `clippy.toml` and `deny.toml`.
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

/// The task: `cargo xtask fix`.
pub const TASK: &str = "fix";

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

/// `cargo xtask fix [<path>...]`, in the repository the working directory
/// is in (`run`): the paths named from the working directory, as a
/// person names them (`given`).
pub fn main(arguments: &[String], output: &Output) -> ExitCode {
    if let Some(option) = arguments.iter().find(|word| word.starts_with('-')) {
        crate::task::usage_error(
            output,
            &format!("fix takes paths, not {option}: cargo xtask fix [<path>...]"),
        );
        return ExitCode::from(crate::task::USAGE);
    }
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
                crate::task::usage_error(output, &atomos_error::said(&error));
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
                "{}; {}, or name the files: cargo xtask fix <path>...",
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
/// and the width table and the owner table's entries generated where the
/// tree holds their sources: the paths written again, and the departures
/// no fix mends. Nothing is written while a symbolic link stands among the
/// working tree's Rust, as the `unsafe` rule finds it, nor before every
/// file is read; and each file is opened beneath `root` through no link,
/// to be read and again to be written, so that a link that comes after the
/// look leads nowhere.
///
/// # Errors
///
/// Git could not list the files; the change has no base; a symbolic link
/// among the Rust ([`Error::Linked`]); a directory could not be looked at;
/// a file could not be opened, read or written; rustfmt refused a file;
/// the database's files make no table.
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
