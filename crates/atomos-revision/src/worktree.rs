// SPDX-License-Identifier: Apache-2.0

//! Whether a working tree is the commit checked out, as `git status` judges
//! it, and what a build script is to watch to see that change.
//!
//! ## The judgement
//!
//! The index is held to the commit's tree by name: the tree it holds is
//! hashed as `git write-tree` would write it, and the name compared with the
//! commit's, so that no tree object read from the store decides anything
//! (the crate's "No object taken on its word"). Every path the index holds
//! is then held to the working tree here, byte for byte, and gitoxide's walk
//! looks for what the index does not hold and nothing ignores -- the
//! `.gitignore` of every directory, then the repository's own
//! `info/exclude`; never a user's `core.excludesFile` ([`crate::repository`]
//! takes it out). A tree is the commit where none of that finds anything.
//!
//! A tracked path is the index's where it is there of the entry's kind --
//! a regular file, or a symbolic link, reached through directories and no
//! link -- with the owner's executable bit as the entry's mode says, and its
//! bytes, or a link's target, hashed as a blob, the entry's name. Nothing a
//! clone's configuration or attributes say changes that, as Git's own
//! comparison lets them: `core.fileMode`, `core.symlinks`, `core.checkStat`
//! and `core.trustctime`, `assume-unchanged` and a file system monitor's
//! mark, `core.autocrlf`, `core.eol` and `core.safecrlf`, and the attributes
//! `text`, `eol`, `ident` and `working-tree-encoding`, each of which makes a
//! file whose bytes are not the commit's match it -- and the bytes, not
//! their conversion, are what is built. Every tracked file is read, never
//! believed by the time and size the index records, which a file changed
//! within the same tick of the clock keeps (Git's "racy" case) and
//! `touch -r` restores. What cannot be shown at all makes a tree dirty,
//! never clean: a conflict, a path to be added, one a sparse checkout leaves
//! out (`skip-worktree`), a directory a sparse index holds, and a submodule,
//! whose checkout is another repository's.
//!
//! ## The watch
//!
//! Cargo runs a build script again where a path it was told to watch has a
//! newer time than the script's last run -- a directory by the newest time
//! of anything beneath it, an ignored file a build writes among them. So no
//! directory of the working tree is watched: every regular file the commit
//! or the index tracks, and every one that counts though nothing tracks it,
//! each by its own path, and nothing ignored. Nor is the index itself:
//! `git status` writes it again, meaning the same, wherever it finds an
//! entry racily clean -- on the first status after a checkout among others --
//! and every program would be built again for nothing. A file staged and not
//! yet committed is watched by its path all the same.
//!
//! What Cargo's times cannot see, or what is not watched, is seen when the
//! script next runs, for whatever reason, and not before: a file new in the
//! working tree and not ignored, a mode changed and nothing else (`chmod`
//! changes no time Cargo reads), a file written with an older time
//! (`cp -p`, `touch -r`), a link turned, a tracked file gone and put back --
//! a path that is not there cannot be watched, as Cargo would run the script
//! on every build -- what changes the index alone (`git rm --cached`,
//! `git update-index --chmod`), and the repository's configuration or
//! `info/` changed, which change how the same bytes are judged
//! ([`crate::repository`]). The release builds from a clean checkout, and
//! the pipeline holds every program's commit to `git status`
//! (`check_version_identity`).

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use gix::bstr::{BStr, BString, ByteSlice as _};
use gix::dir::entry::Kind;
use gix::index::entry::{Flags, Mode};

use crate::directive;

/// What a tracked path whose place holds nothing, or a directory, is.
const GONE: &str = "is not there";

/// What a tracked path that is there, of another kind, is.
const OTHER_KIND: &str = "is of another kind";

/// The bit of a file's mode Git takes for its executable bit: the owner's.
const EXECUTABLE: u32 = 0o100;

/// Why the working tree of `repository`, whose index is `index`, is not the
/// commit whose tree is `tree`, or cannot be shown to be it -- none where it
/// is that commit -- with what to watch to see that change added to
/// `watched`.
pub(crate) fn judged(
    repository: &gix::Repository,
    root: &Path,
    index: gix::index::File,
    tree: gix::ObjectId,
    watched: &mut Vec<PathBuf>,
) -> Option<String> {
    let unshown = unshown(&index);
    // Held to the commit by name; a name that cannot be computed -- a
    // collision attack detected -- holds it to nothing.
    let staged = (unshown.is_none() && !written(&index).is_ok_and(|written| written == tree))
        .then(|| staged(repository, tree, &index));
    // What the commit holds and what the index does: a file staged and not
    // yet committed, and one the commit holds and the index no longer does.
    let mut tracked = committed(repository, tree);
    tracked.extend(
        index
            .entries()
            .iter()
            .filter(|entry| matches!(entry.mode, Mode::FILE | Mode::FILE_EXECUTABLE))
            .map(|entry| entry.path(&index).to_owned()),
    );
    let (changed, unread) = compared(root, &index, repository.object_hash());
    let mut index = index;
    // The flags by which the walk takes the index's kind of a path for what
    // is there, cleared: it sees each as it is.
    for entry in index.entries_mut() {
        entry.flags.remove(Flags::UPTODATE | Flags::ASSUME_VALID);
    }
    let (survey, unwalked) = match survey(repository, &index) {
        Ok(survey) => (survey, None),
        Err(error) => (
            Survey::default(),
            Some(format!(
                "the working tree cannot be walked: {}",
                atomos_journal::said(&error)
            )),
        ),
    };
    let unwatchable = watch(root, tracked.iter().chain(&survey.counted), watched);
    let unlisted = (survey.unlisted > 0).then(|| {
        format!(
            "the walk could not list {} of the working tree's directories, and what they hold \
             is not known",
            survey.unlisted
        )
    });
    unshown
        .or(staged)
        .or(changed)
        .or(survey.untracked)
        .map(|why| format!("the tree is not its commit: {why}"))
        .or_else(|| {
            unread
                .or(unwalked)
                .or(unlisted)
                .or(unwatchable.map(|why| why.to_string()))
                .map(|why| format!("the tree cannot be shown to be its commit: {why}"))
        })
}

/// The first path `index` holds that the working tree at `root` holds
/// otherwise, and how, and the first before it that cannot be read, and
/// why: each in the index's order, every name hashed as `hash`.
fn compared(
    root: &Path,
    index: &gix::index::File,
    hash: gix::hash::Kind,
) -> (Option<String>, Option<String>) {
    let mut directories = BTreeSet::new();
    let mut unread = None;
    for entry in index.entries() {
        let path = entry.path(index);
        match held(root, path, entry, hash, &mut directories) {
            Ok(None) => {}
            Ok(Some(how)) => return (Some(format!("{} {how}", path.to_str_lossy())), unread),
            Err(error) => first(
                &mut unread,
                format!(
                    "{} cannot be read: {}",
                    path.to_str_lossy(),
                    atomos_journal::said(&error)
                ),
            ),
        }
    }
    (None, unread)
}

/// How the working tree at `root` holds `entry`, at `path`, otherwise than
/// the index says -- none where it holds it so, or where it is no file nor
/// link, which [`unshown`] says -- with `directories` the directories on
/// the way already found to be directories.
fn held(
    root: &Path,
    path: &BStr,
    entry: &gix::index::Entry,
    hash: gix::hash::Kind,
    directories: &mut BTreeSet<BString>,
) -> std::io::Result<Option<&'static str>> {
    let link = match entry.mode {
        Mode::SYMLINK => true,
        Mode::FILE | Mode::FILE_EXECUTABLE => false,
        _ => return Ok(None),
    };
    // Each directory on the way one, and no link: a path Git would reach
    // through a link is not there to it.
    for at in path.find_iter("/") {
        let directory = &path[..at];
        if !directories.contains(directory) {
            if !there(&root.join(OsStr::from_bytes(directory)))?.is_some_and(|meta| meta.is_dir()) {
                return Ok(Some(GONE));
            }
            directories.insert(directory.to_owned());
        }
    }
    let file = root.join(OsStr::from_bytes(path));
    let Some(meta) = there(&file)? else {
        return Ok(Some(GONE));
    };
    if meta.is_dir() {
        return Ok(Some(GONE));
    }
    let named = if link {
        if !meta.is_symlink() {
            return Ok(Some(OTHER_KIND));
        }
        gix::objs::compute_hash(
            hash,
            gix::objs::Kind::Blob,
            std::fs::read_link(&file)?.as_os_str().as_bytes(),
        )
    } else {
        // A socket, a pipe or a device is no file, and is not read.
        if !meta.is_file() {
            return Ok(Some(OTHER_KIND));
        }
        let mut opened = std::fs::File::open(&file)?;
        let length = opened.metadata()?.len();
        gix::objs::compute_stream_hash(
            hash,
            gix::objs::Kind::Blob,
            &mut opened,
            length,
            &mut gix::progress::Discard,
            &AtomicBool::new(false),
        )
    }
    // A collision attack detected: a hash that names nothing.
    .map_err(std::io::Error::other)?;
    Ok(if named != entry.id {
        Some("has changed")
    } else if !link
        && (meta.permissions().mode() & EXECUTABLE != 0) != (entry.mode == Mode::FILE_EXECUTABLE)
    {
        Some("has another mode")
    } else {
        None
    })
}

/// What is at `path`, not followed if a link -- none where nothing is, or
/// where a file stands in the place of a directory on the way.
fn there(path: &Path) -> std::io::Result<Option<std::fs::Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// The path of every file, plain or executable, the tree `tree` of
/// `repository` holds, from its top. The trees are read as stored: what they
/// name is only watched, and decides nothing -- the script judges by hashing
/// whenever it runs -- and what cannot be read names nothing more.
pub(crate) fn committed(repository: &gix::Repository, tree: gix::ObjectId) -> BTreeSet<BString> {
    let mut recorder = gix::traverse::tree::Recorder::default();
    if let Ok(tree) = repository.find_tree(tree) {
        // A subtree that cannot be read ends the walk; what it met is kept.
        let _ = tree.traverse().breadthfirst(&mut recorder);
    }
    recorder
        .records
        .into_iter()
        .filter(|entry| entry.mode.is_blob())
        .map(|entry| entry.filepath)
        .collect()
}

/// Each of `paths`, from the top of the working tree at `root`, that is a
/// regular file there, added to `watched` -- a link Cargo would follow, and a
/// directory it would walk with everything a build writes beneath it, and a
/// path that is not there it would run the script for on every build -- and
/// the first that no directive can name, which is not.
pub(crate) fn watch<'p>(
    root: &Path,
    paths: impl IntoIterator<Item = &'p BString>,
    watched: &mut Vec<PathBuf>,
) -> Option<directive::Unsayable> {
    let mut unwatchable = None;
    for path in paths {
        let path = root.join(OsStr::from_bytes(path));
        if !std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file()) {
            continue;
        }
        if let Err(why) = directive::rerun_if_changed(&path) {
            unwatchable.get_or_insert(why);
        } else {
            watched.push(path);
        }
    }
    unwatchable
}

/// The first entry of `index` that no tree can show, and why.
fn unshown(index: &gix::index::File) -> Option<String> {
    index.entries().iter().find_map(|entry| {
        let how = if entry.stage_raw() != 0 {
            "is in conflict"
        } else if entry.flags.contains(Flags::INTENT_TO_ADD) {
            "is to be added, and not yet staged"
        } else if entry.flags.contains(Flags::SKIP_WORKTREE) {
            "is left out of the working tree by a sparse checkout"
        } else if entry.mode == Mode::COMMIT {
            "is a submodule, whose checkout is not read"
        } else if entry.mode == Mode::DIR {
            "is a directory in the index, which only a sparse one holds"
        } else {
            return None;
        };
        Some(format!("{} {how}", entry.path(index).to_str_lossy()))
    })
}

/// The name of the tree `index` holds, as `git write-tree` writes it: from
/// the entries' names and modes alone, no object read. Only an index that
/// [`unshown`] passes is a tree's: files, executables and links.
fn written(index: &gix::index::File) -> Result<gix::ObjectId, gix::Error> {
    let entries: Vec<(&BStr, gix::objs::tree::EntryMode, gix::ObjectId)> = index
        .entries()
        .iter()
        .filter_map(|entry| {
            Some((
                entry.path(index),
                entry.mode.to_tree_entry_mode()?,
                entry.id,
            ))
        })
        .collect();
    subtree(&entries)
}

/// The name of the tree `entries` make, each named from that tree's top and
/// in the index's order, which keeps a directory's together.
fn subtree(
    entries: &[(&BStr, gix::objs::tree::EntryMode, gix::ObjectId)],
) -> Result<gix::ObjectId, gix::Error> {
    use gix::objs::WriteTo as _;
    let mut tree = gix::objs::Tree::empty();
    let mut rest = entries;
    while let Some(&(path, mode, id)) = rest.first() {
        let Some(at) = path.find_byte(b'/') else {
            tree.entries.push(gix::objs::tree::Entry {
                mode,
                filename: path.to_owned(),
                oid: id,
            });
            rest = &rest[1..];
            continue;
        };
        let directory = &path[..=at];
        let held = rest
            .iter()
            .take_while(|(inner, ..)| inner.starts_with(directory))
            .count();
        let inside: Vec<_> = rest[..held]
            .iter()
            .map(|&(inner, mode, id)| (&inner[directory.len()..], mode, id))
            .collect();
        tree.entries.push(gix::objs::tree::Entry {
            mode: gix::objs::tree::EntryKind::Tree.into(),
            filename: path[..at].to_owned(),
            oid: subtree(&inside)?,
        });
        rest = &rest[held..];
    }
    // Git's order: a directory's name as if `/` followed it.
    tree.entries.sort();
    let mut bytes = Vec::new();
    tree.write_to(&mut bytes).map_err(gix::Error::from_error)?;
    gix::objs::compute_hash(gix::hash::Kind::Sha1, gix::objs::Kind::Tree, &bytes)
        .map_err(gix::Error::from_error)
}

/// How the index `index` differs from the commit's tree `tree`, which it
/// is known not to be: the first path that differs, as the commit's trees
/// say it -- read as stored, so that they word the reason and decide
/// nothing -- or, where they show none, the names alone.
fn staged(repository: &gix::Repository, tree: gix::ObjectId, index: &gix::index::File) -> String {
    let mut first = None;
    // A comparison that fails words nothing either.
    let _ = repository.tree_index_status(
        &tree,
        index,
        None,
        gix::status::tree_index::TrackRenames::Disabled,
        |change, _, _| {
            first = Some(change.location().to_str_lossy().into_owned());
            Ok(std::ops::ControlFlow::Break(()))
        },
    );
    match first {
        Some(path) => format!("{path} is staged otherwise than the commit holds it"),
        None => format!(
            "the index holds another tree than the commit's, {tree}, and the commit's trees, \
             as stored, show no path that differs"
        ),
    }
}

/// What the walk of a working tree found: the first path that counts though
/// nothing tracks it, and every one.
#[derive(Debug, Default)]
struct Survey {
    /// The first path no entry names and nothing ignores.
    untracked: Option<String>,
    /// Every path the walk met that no entry names and nothing ignores,
    /// from the top of the tree.
    counted: Vec<gix::bstr::BString>,
    /// How many directories the walk could not list.
    unlisted: u32,
}

/// The walk of `repository`'s working tree for what `index` does not hold.
fn survey(repository: &gix::Repository, index: &gix::index::File) -> Result<Survey, gix::Error> {
    // The walk as this module needs it, whatever the clone's configuration
    // says of untracked files: every one of them by its path, and nothing
    // ignored, nor any directory beneath which only that is.
    let options = repository
        .dirwalk_options()?
        .empty_patterns_match_prefix(false)
        .emit_tracked(false)
        .emit_untracked(gix::dir::walk::EmissionMode::Matching)
        .emit_empty_directories(false)
        .emit_ignored(None);
    let mut met = gix::dir::walk::delegate::Collect::default();
    let outcome = repository.dirwalk(
        index,
        std::iter::empty::<&BStr>(),
        &AtomicBool::new(false),
        options,
        &mut met,
    )?;
    let mut survey = Survey {
        // A directory the walk could not list may hold anything: gitoxide
        // counts it, and says which only to its tracing.
        unlisted: outcome.dirwalk.read_dir_errors,
        ..Survey::default()
    };
    for (entry, _) in met.into_entries_by_path() {
        survey.met(entry);
    }
    Ok(survey)
}

impl Survey {
    /// What the walk met: with nothing ignored or tracked emitted, a path
    /// that counts -- unless it is a socket, a pipe or a device, which Git
    /// can track no more than `git status` shows it.
    fn met(&mut self, entry: gix::dir::Entry) {
        let said = if entry.disk_kind == Some(Kind::Untrackable) {
            return;
        } else if entry.disk_kind == Some(Kind::Repository) {
            format!(
                "{}/ is another repository, in no commit",
                entry.rela_path.to_str_lossy()
            )
        } else {
            format!(
                "{} is in no commit, and nothing ignores it",
                entry.rela_path.to_str_lossy()
            )
        };
        first(&mut self.untracked, said);
        self.counted.push(entry.rela_path);
    }
}

/// `why`, where nothing was found before it.
fn first(found: &mut Option<String>, why: String) {
    if found.is_none() {
        *found = Some(why);
    }
}
