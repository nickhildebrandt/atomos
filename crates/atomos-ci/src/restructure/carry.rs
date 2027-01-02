// SPDX-License-Identifier: Apache-2.0

//! A branch begun before the move, carried over it by the move's own
//! transform (`cargo xtask build branch`; roadmap M3.228,
//! decemberplan §3.4 item 3), never by Git's rename detection, which loses
//! a branch far behind, leaves a new folder of a moved crate behind and
//! cannot see a leaf module made a folder.
//!
//! The move is one commit, `M`, whose one parent `P` is the tree it moved;
//! the branch `B` is first rebased onto `P`, which gives ordinary conflicts
//! alone. Each commit `C` of `P..B` is then carried as the commit whose tree
//! is `M` with every path where the move of `C` and the move of `P` differ
//! taken from the move of `C` -- `S(T(C))` less `S(T(P))` laid onto `M` -- and
//! formatted as the move formats its tree. Where `M` is exactly the move of
//! `P`, as the program alone makes it, that is the move of `C` itself:
//! every file the branch changed, made or deleted, and every crate it made,
//! placed by its declaration as the move places one. Each commit keeps its
//! message and its author's and committer's lines, so that a carry made
//! twice is the same commit; a signature, which signed another tree, does
//! not go along.
//!
//! A lane whose work is staged, not committed, is carried by its index: the
//! worktree that has the branch checked out is read, and where its index
//! holds other than its `HEAD`, the index is carried as one commit more, a
//! work-in-progress commit, which the lane takes back into its index after
//! the carry. A worktree that holds anything beside its index is refused,
//! since the carry takes the index alone.
//!
//! The carry refuses, with the reason, wherever it cannot be exact: a branch
//! not rebased onto `P`, or already past the move; a move commit of other
//! than one parent, or one that is no move of its parent (a path left where
//! the move takes it from); a tree whose move fails a check of the move's,
//! or whose map cannot be made (a crate that declares no place); a path the
//! move's commit changed beyond the transform that the branch changes too;
//! a submodule; a path that is no UTF-8 or holds a line's end; and a tree
//! rustfmt cannot read. Nothing is written but Git's
//! objects and, at the end, the ref `refs/carried/<branch>`: the branch,
//! its worktree and its index stay as they are.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

use atomos_output::Output;

use super::text::Climb;
use super::tree::{Entry, Kind, Tree};
use super::{Restructured, Steps, climbs_said, map, verify};
use crate::repository::{self, Git};

/// Where the carried branches are written: `refs/carried/<branch>`.
pub const CARRIED: &str = "refs/carried/";

/// What is carried: the branch, the move's commit, and the steps it made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The branch, as Git names it (`feat/x` or `refs/heads/feat/x`), or
    /// any commit.
    pub branch: String,
    /// The move's commit, `M`.
    pub onto: String,
    /// The steps the move's commit made.
    pub steps: Steps,
}

impl Request {
    /// The branch's name, without `refs/heads/`: the same carry whichever
    /// way the branch is named.
    #[must_use]
    pub fn name(&self) -> &str {
        self.branch
            .strip_prefix("refs/heads/")
            .unwrap_or(&self.branch)
    }

    /// The ref the carried branch is written to.
    #[must_use]
    pub fn reference(&self) -> String {
        format!("{CARRIED}{}", self.name())
    }
}

/// What a carry made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    /// The ref written.
    pub reference: String,
    /// The commit it names: the last carried, or the move's commit where
    /// the branch held nothing of its own.
    pub head: String,
    /// Each commit carried, before and after, in order; the staged work's
    /// before is the worktree it was staged in.
    pub commits: Vec<(String, String)>,
    /// The worktree whose staged work is the last commit, where there was
    /// any.
    pub staged: Option<PathBuf>,
    /// Each climb a step brought that names nothing the tree holds,
    /// rewritten root-relative and said, with the step that brought it.
    pub climbs: Vec<(String, Climb)>,
}

atomos_error::error! {
    /// Why a branch could not be carried.
    #[derive(Debug)]
    pub enum Error {
        /// Git could not be asked, refused, or answered out of its form.
        #[error("the repository could not be read or written")]
        Repository(#[from] repository::Error),
        /// The move's commit has other than one parent.
        #[error(
            "{onto} is no move's commit: the move is one commit whose one parent is the tree it moved, and it has {parents}"
        )]
        Move {
            /// The commit named.
            onto: String,
            /// How many parents it has.
            parents: usize,
        },
        /// The branch does not hold the move's parent.
        #[error(
            "{branch} does not hold {base}, the tree the move was made on: rebase it onto {base} first, which gives ordinary conflicts alone"
        )]
        Unrebased {
            /// The branch.
            branch: String,
            /// The move's parent.
            base: String,
        },
        /// The branch holds the move already.
        #[error("{branch} holds the move's commit already: it is past the move, with nothing to carry")]
        Moved {
            /// The branch.
            branch: String,
        },
        /// The branch's worktree holds what its index does not.
        #[error(
            "{} holds {path} beside its index: stage or remove it first, since the carry takes the index alone",
            worktree.display()
        )]
        Unstaged {
            /// The worktree.
            worktree: PathBuf,
            /// The first path beside the index.
            path: String,
        },
        /// The move's commit leaves a path where the move takes it from: it is
        /// no move of its parent.
        #[error("{onto} is no move of its parent: it holds {path}, which the move takes elsewhere")]
        Unmoved {
            /// The commit named.
            onto: String,
            /// The path left.
            path: String,
        },
        /// The move's commit lacks a path the move of its parent by the steps
        /// named makes: it was made by other steps.
        #[error(
            "{onto} is no move of its parent by the steps named: it lacks {path}, which they make -- name the steps it was made by"
        )]
        Unmade {
            /// The commit named.
            onto: String,
            /// The path the steps make.
            path: String,
        },
        /// A tree holds a path Git and the trees written cannot both say.
        #[error("{tree} holds a path that is no UTF-8 or holds a line's end: {path:?}")]
        Name {
            /// The commit or index.
            tree: String,
            /// The path, as far as it reads.
            path: String,
        },
        /// A tree holds an entry that is no file and no link.
        #[error("{tree} holds {path} of mode {mode}, which is no file and no link the move can carry")]
        Unread {
            /// The commit or index.
            tree: String,
            /// The entry's path.
            path: String,
            /// Its mode.
            mode: String,
        },
        /// The move's map of a tree could not be made.
        #[error("the move's map of {tree} could not be made")]
        Map {
            /// The commit or index.
            tree: String,
            /// Why.
            #[source]
            source: map::Refused,
        },
        /// The move of a tree fails its checks.
        #[error("the move of {tree} fails its checks, so it is not exact: {}", failed.join(" | "))]
        Checks {
            /// The commit or index.
            tree: String,
            /// Each check failed, with what it found.
            failed: Vec<String>,
        },
        /// The move's commit changed paths beyond the transform that a commit
        /// of the branch changes too.
        #[error(
            "the move's commit changed {} beyond the move of its parent, and {tree} changes them too: carry onto a move the program alone made",
            paths.join(", ")
        )]
        Overlap {
            /// The commit or index.
            tree: String,
            /// The paths both changed.
            paths: Vec<String>,
        },
        /// rustfmt could not format a carried tree.
        #[error("the carried tree of {tree} could not be formatted: {said}")]
        Formatted {
            /// The commit or index.
            tree: String,
            /// What was said.
            said: String,
        },
        /// The directory the carry works in could not be made or written.
        #[error("{} could not be made or written", .0.display())]
        Scratch(PathBuf, #[source] std::io::Error),
        /// A tree could not be written into the directory the carry works in.
        #[error("a carried tree could not be written")]
        Tree(#[from] super::tree::Error),
    }
}

/// Git's answer in `directory`, of the repository there alone and of the
/// index `index` where one is named ([`repository::Git::Alone`]): a
/// carry reads the repository it is asked in, whatever a hook's
/// environment names.
fn git(
    directory: &Path,
    arguments: &[&str],
    input: Option<Vec<u8>>,
    index: Option<&Path>,
) -> Result<Vec<u8>, Error> {
    Ok(repository::asked_of(
        directory,
        arguments,
        input,
        Git::Alone(index),
    )?)
}

/// Git's answer, one line, its end taken off.
fn line(said: &[u8]) -> String {
    String::from_utf8_lossy(said).trim_end().to_owned()
}

/// The commit `revision` names in the repository at `root`.
fn commit(root: &Path, revision: &str) -> Result<String, Error> {
    let named = format!("{revision}^{{commit}}");
    Ok(line(&git(
        root,
        &["rev-parse", "--verify", "--end-of-options", &named],
        None,
        None,
    )?))
}

/// Whether `older` is `newer` or one of its ancestors.
fn ancestor(root: &Path, older: &str, newer: &str) -> Result<bool, Error> {
    let arguments = ["merge-base", "--is-ancestor", older, newer];
    let (said, asked) = repository::said(root, &arguments, Git::Alone(None))?;
    match said.exit.status() {
        0 => Ok(true),
        1 => Ok(false),
        _ => Err(Error::Repository(repository::Error::Refused {
            asked,
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        })),
    }
}

/// Each commit `revisions` lists with its parents, a line each, as
/// `rev-list --parents` says them.
fn listed_commits(said: &[u8]) -> Vec<(String, Vec<String>)> {
    String::from_utf8_lossy(said)
        .lines()
        .filter_map(|line| {
            let mut words = line.split(' ').map(str::to_owned);
            words.next().map(|commit| (commit, words.collect()))
        })
        .collect()
}

/// The tree `commit` holds, in the form of `ls-files --stage -z`.
fn listing(root: &Path, commit: &str) -> Result<Vec<u8>, Error> {
    Ok(repository::listed(
        root,
        Some(commit),
        &[""],
        Git::Alone(None),
    )?)
}

/// The objects read so far, by their names: a branch's trees share most
/// of theirs, which are read once.
struct Objects<'a> {
    root: &'a Path,
    read: BTreeMap<String, Vec<u8>>,
}

impl Objects<'_> {
    /// The tree of the entries `listed` -- in the form of `ls-files --stage
    /// -z` -- of the commit or index `named`, with each file's kind and
    /// bytes and each link's target.
    fn tree(&mut self, listed: &[u8], named: &str) -> Result<Tree, Error> {
        let mut kinds = Vec::new();
        for (mode, object, path) in entries(listed, named)? {
            let kind = match mode.as_str() {
                "100644" => Kind::File,
                "100755" => Kind::Executable,
                "120000" => Kind::Link,
                _ => {
                    return Err(Error::Unread {
                        tree: named.to_owned(),
                        path,
                        mode,
                    });
                }
            };
            kinds.push((kind, object, path));
        }
        let unread: Vec<String> = kinds
            .iter()
            .map(|(_, object, _)| object.clone())
            .filter(|object| !self.read.contains_key(object))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let bytes = repository::objects_of(self.root, &unread, Git::Alone(None))?;
        self.read.extend(unread.into_iter().zip(bytes));
        let mut tree = Tree::new();
        for (kind, object, path) in kinds {
            let bytes = self.read.get(&object).cloned().unwrap_or_default();
            tree.insert(path, Entry { kind, bytes });
        }
        Ok(tree)
    }
}

/// The entries `listed` -- in the form of `ls-files --stage -z` -- of the
/// commit or index `named`, each its mode, object and path: refused where a
/// path is no UTF-8 or holds a line's end, which the trees written and
/// Git's lists of paths cannot carry.
fn entries(listed: &[u8], named: &str) -> Result<Vec<(String, String, String)>, Error> {
    if let Some(path) = listed
        .split(|byte| *byte == 0)
        .find(|entry| std::str::from_utf8(entry).is_err() || entry.contains(&b'\n'))
    {
        return Err(Error::Name {
            tree: named.to_owned(),
            path: String::from_utf8_lossy(path).into_owned(),
        });
    }
    repository::entries(listed).map_err(|source| {
        Error::Repository(repository::Error::Malformed {
            asked: format!("the tree of {named}"),
            source,
        })
    })
}

/// One step of the branch: a commit, with its parents, or the work staged
/// in the branch's worktree.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    /// A commit of `P..B`.
    Commit {
        /// Its name.
        commit: String,
        /// Its parents' names.
        parents: Vec<String>,
    },
    /// The index of the worktree that has the branch checked out, where it
    /// holds other than the branch's commit.
    Staged {
        /// The worktree.
        worktree: PathBuf,
        /// Its index, in the form of `ls-files --stage -z`.
        listed: Vec<u8>,
    },
}

impl Step {
    /// How the step is named in what the carry says.
    fn name(&self) -> String {
        match self {
            Self::Commit { commit, .. } => commit.clone(),
            Self::Staged { worktree, .. } => format!("the index of {}", worktree.display()),
        }
    }
}

/// The worktree that has `branch` checked out, among those `listed` --
/// `git worktree list --porcelain -z`'s answer -- where one has.
fn worktree_of(listed: &[u8], branch: &str) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    let wanted = format!("branch refs/heads/{branch}");
    let mut worktree = None;
    for field in listed.split(|byte| *byte == 0) {
        if let Some(path) = field.strip_prefix(b"worktree ") {
            worktree = Some(PathBuf::from(std::ffi::OsStr::from_bytes(path)));
        } else if field == wanted.as_bytes() {
            return worktree;
        }
    }
    None
}

/// The first path `git status --porcelain -z --no-renames`'s answer `said`
/// names beside the index: changed or deleted in the worktree, untracked,
/// or in conflict.
fn beside_the_index(said: &[u8]) -> Option<String> {
    said.split(|byte| *byte == 0)
        .find(|entry| entry.len() > 3 && entry[1] != b' ')
        .map(|entry| String::from_utf8_lossy(&entry[3..]).into_owned())
}

/// The work staged on `branch`, whose commit is `head`, in the worktree
/// that has it checked out: its index, where it holds other than `head`.
///
/// # Errors
///
/// Git could not be asked; the worktree holds anything beside its index.
fn staged(root: &Path, branch: &str, head: &str) -> Result<Option<Step>, Error> {
    let worktrees = git(root, &["worktree", "list", "--porcelain", "-z"], None, None)?;
    let Some(worktree) = worktree_of(&worktrees, branch) else {
        return Ok(None);
    };
    let status = git(
        &worktree,
        &[
            "--no-optional-locks",
            "status",
            "--porcelain",
            "-z",
            "--no-renames",
            "--untracked-files=all",
        ],
        None,
        None,
    )?;
    if let Some(path) = beside_the_index(&status) {
        return Err(Error::Unstaged { worktree, path });
    }
    let listed = git(&worktree, &["ls-files", "--stage", "-z"], None, None)?;
    let read = |listed: &[u8], named: &str| -> Result<BTreeSet<(String, String, String)>, Error> {
        Ok(entries(listed, named)?.into_iter().collect())
    };
    if read(&listed, "the index")? == read(&listing(root, head)?, head)? {
        Ok(None)
    } else {
        Ok(Some(Step::Staged { worktree, listed }))
    }
}

/// The commit object `original` written anew with the tree `tree` and the
/// parents `parents`: its author, committer and encoding lines and its
/// message as they are, every other header -- a signature, which signed
/// another tree -- left out.
#[must_use]
pub fn recommitted(original: &[u8], tree: &str, parents: &[String]) -> Vec<u8> {
    let at = message_at(original);
    let head = original[..at]
        .strip_suffix(b"\n\n")
        .unwrap_or(&original[..at]);
    let message = &original[at..];
    let mut written = format!("tree {tree}\n").into_bytes();
    for parent in parents {
        written.extend_from_slice(format!("parent {parent}\n").as_bytes());
    }
    let mut kept = false;
    for line in head.split(|byte| *byte == b'\n') {
        // A line that goes on the header before it goes with it.
        if !line.starts_with(b" ") {
            kept = ["author ", "committer ", "encoding "]
                .iter()
                .any(|key| line.starts_with(key.as_bytes()));
        }
        if kept {
            written.extend_from_slice(line);
            written.push(b'\n');
        }
    }
    written.push(b'\n');
    written.extend_from_slice(message);
    written
}

/// The paths where `before` and `after` differ: an entry changed, made or
/// gone.
fn differing(before: &Tree, after: &Tree) -> BTreeSet<String> {
    let mut paths: BTreeSet<String> = after
        .iter()
        .filter(|(path, entry)| before.get(path) != Some(*entry))
        .map(|(path, _)| path.to_owned())
        .collect();
    paths.extend(
        before
            .paths()
            .filter(|path| after.get(path).is_none())
            .map(str::to_owned),
    );
    paths
}

/// The climbs of a step, `step`, that none of its parents' climbs,
/// `parents`, hold: each by its file and its text before and after -- its
/// line aside, which the step's lines above it may move -- counted, so that
/// a climb written once more beside one a parent holds is the step's, and
/// one a merge takes from either side is that side's.
fn brought(step: Vec<Climb>, parents: &[&[Climb]]) -> Vec<Climb> {
    let key = |climb: &Climb| {
        (
            climb.path.clone(),
            climb.before.clone(),
            climb.after.clone(),
        )
    };
    let mut held: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    for parent in parents {
        let mut counted: BTreeMap<(String, String, String), usize> = BTreeMap::new();
        for climb in *parent {
            *counted.entry(key(climb)).or_default() += 1;
        }
        for (climb, count) in counted {
            let most = held.entry(climb).or_default();
            *most = (*most).max(count);
        }
    }
    step.into_iter()
        .filter(|climb| match held.get_mut(&key(climb)) {
            Some(count) if *count > 0 => {
                *count -= 1;
                false
            }
            _ => true,
        })
        .collect()
}

/// `tree` moved by `steps`, where every check of the move holds.
fn moved(tree: Tree, steps: Steps, named: &str) -> Result<Restructured, Error> {
    let restructured = super::restructured(tree, steps).map_err(|source| Error::Map {
        tree: named.to_owned(),
        source,
    })?;
    let failed: Vec<String> = verify::checked(&restructured)
        .into_iter()
        .filter(|check| !check.held)
        .map(|check| format!("{} {}: {}", check.name, check.holds, check.found.join("; ")))
        .collect();
    if failed.is_empty() {
        Ok(restructured)
    } else {
        Err(Error::Checks {
            tree: named.to_owned(),
            failed,
        })
    }
}

/// The directory `directory`, which holds `written`, formatted as the move
/// formats its tree: `written` with each Rust source as rustfmt left it.
fn formatted(directory: &Path, written: Tree, named: &str) -> Result<Tree, Error> {
    super::formatted(directory).map_err(|error| Error::Formatted {
        tree: named.to_owned(),
        said: atomos_error::said(&error),
    })?;
    let mut read = written;
    let sources: Vec<String> = read
        .iter()
        .filter(|(path, entry)| {
            Path::new(path).extension() == Some(std::ffi::OsStr::new("rs"))
                && entry.kind != Kind::Link
        })
        .map(|(path, _)| path.to_owned())
        .collect();
    for path in sources {
        let at = directory.join(&path);
        let bytes = std::fs::read(&at).map_err(|error| Error::Scratch(at, error))?;
        if let Some(entry) = read.get(&path).filter(|entry| entry.bytes != bytes) {
            let kind = entry.kind;
            read.insert(path, Entry { kind, bytes });
        }
    }
    Ok(read)
}

/// The index at `index` made to hold `after` where it held `before`, the
/// files of `after` read from `directory`, which holds them: what changed
/// or is new written as Git's objects, what is gone taken out.
fn reindexed(
    root: &Path,
    index: &Path,
    directory: &Path,
    before: &Tree,
    after: &Tree,
) -> Result<(), Error> {
    let changed = differing(before, after);
    let gone: Vec<u8> = changed
        .iter()
        .filter(|path| after.get(path).is_none())
        .flat_map(|path| path.bytes().chain([0]))
        .collect();
    if !gone.is_empty() {
        let arguments = ["update-index", "-z", "--force-remove", "--stdin"];
        git(root, &arguments, Some(gone), Some(index))?;
    }
    let present: Vec<(&str, &Entry)> = changed
        .iter()
        .filter_map(|path| after.get(path).map(|entry| (path.as_str(), entry)))
        .collect();
    let files: Vec<u8> = present
        .iter()
        .filter(|(_, entry)| entry.kind != Kind::Link)
        .flat_map(|(path, _)| {
            let at = directory.join(path);
            at.into_os_string()
                .into_encoded_bytes()
                .into_iter()
                .chain(*b"\n")
        })
        .collect();
    let arguments = ["hash-object", "-w", "--no-filters", "--stdin-paths"];
    let mut objects = String::from_utf8_lossy(&git(root, &arguments, Some(files), None)?)
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .into_iter();
    let mut entries = Vec::new();
    for (path, entry) in present {
        let (mode, object) = match entry.kind {
            Kind::Link => {
                let arguments = ["hash-object", "-w", "--no-filters", "--stdin"];
                let object = git(root, &arguments, Some(entry.bytes.clone()), None)?;
                ("120000", line(&object))
            }
            Kind::File => ("100644", objects.next().unwrap_or_default()),
            Kind::Executable => ("100755", objects.next().unwrap_or_default()),
        };
        entries.extend_from_slice(format!("{mode} {object}\t{path}").as_bytes());
        entries.push(0);
    }
    if !entries.is_empty() {
        let arguments = ["update-index", "-z", "--index-info"];
        git(root, &arguments, Some(entries), Some(index))?;
    }
    Ok(())
}

/// Where the message of the commit object `object` begins: after the
/// empty line that ends its headers, or at its end where it has none.
fn message_at(object: &[u8]) -> usize {
    object
        .windows(2)
        .position(|pair| pair == b"\n\n")
        .map_or(object.len(), |at| at + 2)
}

/// The move's commit, its parent, the branch's commit and the steps of the
/// branch to carry, read for `request`.
///
/// # Errors
///
/// Git could not be asked; a move's commit of other than one parent; a
/// branch past the move, or not rebased onto its parent; a worktree with
/// what its index does not hold.
fn read(root: &Path, request: &Request) -> Result<(String, String, String, Vec<Step>), Error> {
    let moved = commit(root, &request.onto)?;
    let arguments = ["rev-list", "--parents", "-n", "1", &moved];
    let parents: Vec<String> = listed_commits(&git(root, &arguments, None, None)?)
        .into_iter()
        .flat_map(|(_, parents)| parents)
        .collect();
    let [base] = parents.as_slice() else {
        return Err(Error::Move {
            onto: request.onto.clone(),
            parents: parents.len(),
        });
    };
    let head = commit(root, &request.branch)?;
    if ancestor(root, &moved, &head)? {
        return Err(Error::Moved {
            branch: request.branch.clone(),
        });
    }
    if !ancestor(root, base, &head)? {
        return Err(Error::Unrebased {
            branch: request.branch.clone(),
            base: base.clone(),
        });
    }
    let range = format!("{base}..{head}");
    let arguments = ["rev-list", "--reverse", "--topo-order", "--parents", &range];
    let mut steps: Vec<Step> = listed_commits(&git(root, &arguments, None, None)?)
        .into_iter()
        .map(|(commit, parents)| Step::Commit { commit, parents })
        .collect();
    steps.extend(staged(root, request.name(), &head)?);
    Ok((moved, base.clone(), head, steps))
}

/// The trees a carry lays each step's move onto, and where it writes them.
struct Laying<'a> {
    /// The repository.
    root: &'a Path,
    /// The steps the move made.
    steps: Steps,
    /// The directory the trees are written and formatted in.
    directory: PathBuf,
    /// The index the carried trees are made in.
    index: PathBuf,
    /// The move of the base, unformatted.
    base_moved: Tree,
    /// The move's commit's tree.
    moved: Tree,
    /// The paths where the move's commit holds other than the program
    /// makes of the base.
    own: BTreeSet<String>,
    /// What `directory` and `index` hold now.
    on_disk: Tree,
    /// The climbs ([`Climb`]) the move of the base rewrote: what a step
    /// whose parent is the base holds already.
    base_climbs: Vec<Climb>,
}

impl<'a> Laying<'a> {
    /// The laying of the move `moved_commit` of `base`, the tree of the
    /// commit `base_commit`, its trees written in `work`.
    fn new(
        root: &'a Path,
        steps: Steps,
        work: &Path,
        (base, base_commit, moved_commit): (Tree, &str, &str),
        objects: &mut Objects<'_>,
    ) -> Result<Self, Error> {
        let directory = work.join("tree");
        let index = work.join("index");
        // The move of the base, formatted: what the move's commit holds
        // where the program alone made it.
        let restructured = moved(base, steps, base_commit)?;
        let base_climbs = restructured.climbs.clone();
        // The paths T makes -- a module's new folder, a `tests.rs` it
        // writes -- where they lie after the move: what a move's commit by
        // these steps cannot lack.
        let made_by_tests: BTreeSet<String> = if steps.tests {
            restructured
                .split
                .paths()
                .filter(|path| restructured.before.get(path).is_none())
                .map(|path| restructured.structure.image(path).into_owned())
                .collect()
        } else {
            BTreeSet::new()
        };
        let base_moved = restructured.after;
        base_moved.write(&directory, &Tree::new())?;
        let base_formatted = formatted(&directory, base_moved.clone(), base_commit)?;
        let moved = objects.tree(&listing(root, moved_commit)?, moved_commit)?;
        let own = differing(&base_formatted, &moved);
        // A path where the move takes it from: the commit is no move.
        let maps = [&restructured.tests, &restructured.structure];
        if let Some(path) = own.iter().find(|path| {
            moved.get(path).is_some() && maps.iter().any(|map| map.moved(path).is_some())
        }) {
            return Err(Error::Unmoved {
                onto: moved_commit.to_owned(),
                path: path.clone(),
            });
        }
        // A path T makes that the commit lacks: it is a move by other
        // steps -- by S alone where T is named. Any other path the commit
        // lacks is a change of its own beyond the transform, which a
        // branch that leaves it alone is carried over (REQ-CI-624).
        if let Some(path) = own
            .iter()
            .find(|path| moved.get(path).is_none() && made_by_tests.contains(*path))
        {
            return Err(Error::Unmade {
                onto: moved_commit.to_owned(),
                path: path.clone(),
            });
        }
        moved.write(&directory, &base_formatted)?;
        git(root, &["read-tree", moved_commit], None, Some(&index))?;
        Ok(Self {
            root,
            steps,
            directory,
            index,
            base_moved,
            on_disk: moved.clone(),
            base_climbs,
            moved,
            own,
        })
    }

    /// The move of `tree`, the tree of the step `named`, less the move of
    /// the base, laid onto the move's commit and formatted: its tree's
    /// object, and every climb its move rewrote.
    fn laid(&mut self, tree: Tree, named: &str) -> Result<(String, Vec<Climb>), Error> {
        let restructured = moved(tree, self.steps, named)?;
        let climbs = restructured.climbs;
        let branch = restructured.after;
        let changed = differing(&self.base_moved, &branch);
        let both: Vec<String> = changed.intersection(&self.own).cloned().collect();
        if !both.is_empty() {
            return Err(Error::Overlap {
                tree: named.to_owned(),
                paths: both,
            });
        }
        let mut laid = self.moved.clone();
        for path in changed {
            match branch.get(&path) {
                Some(entry) => laid.insert(path, entry.clone()),
                None => drop(laid.remove(&path)),
            }
        }
        drop(branch);
        laid.write(&self.directory, &self.on_disk)?;
        let result = formatted(&self.directory, laid, named)?;
        reindexed(
            self.root,
            &self.index,
            &self.directory,
            &self.on_disk,
            &result,
        )?;
        self.on_disk = result;
        let tree = line(&git(self.root, &["write-tree"], None, Some(&self.index))?);
        Ok((tree, climbs))
    }
}

/// `request` carried in the repository at `root`, its trees written and
/// formatted in a directory made in `scratch`, each commit said to
/// `output`: what it made.
///
/// # Errors
///
/// What [`Error`] says; nothing is written but Git's objects, and the ref
/// only once every step is carried.
pub fn carried(
    root: &Path,
    request: &Request,
    scratch: &Path,
    output: &Output,
) -> Result<Carried, Error> {
    let (moved_commit, base, head, steps) = read(root, request)?;
    let unmade = |error| Error::Scratch(scratch.to_owned(), error);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(scratch)
        .map_err(unmade)?;
    let work = tempfile::Builder::new()
        .prefix("atomos-ci-carry-")
        .tempdir_in(scratch)
        .map_err(unmade)?;
    let mut objects = Objects {
        root,
        read: BTreeMap::new(),
    };
    let base_tree = objects.tree(&listing(root, &base)?, &base)?;
    let source = (base_tree, base.as_str(), moved_commit.as_str());
    let mut laying = Laying::new(root, request.steps, work.path(), source, &mut objects)?;
    if !laying.own.is_empty() {
        let own: Vec<&str> = laying.own.iter().map(String::as_str).collect();
        output.note(&format!(
            "the move's commit holds {} path(s) beyond the move of its parent, which no step may change: {}",
            own.len(),
            own.join(", ")
        ));
    }
    let mut carried: BTreeMap<String, String> = BTreeMap::new();
    let mut last = moved_commit.clone();
    let mut commits = Vec::new();
    let mut staged_in = None;
    let mut climbing = Climbing::new(laying.base_climbs.clone());
    for step in steps {
        let named = step.name();
        let (tree, mut original, parents) = match &step {
            Step::Commit { commit, parents } => {
                let tree = objects.tree(&listing(root, commit)?, commit)?;
                let original = git(root, &["cat-file", "commit", commit], None, None)?;
                let mut mapped: Vec<String> = Vec::new();
                for parent in parents {
                    let parent = carried.get(parent).unwrap_or(&moved_commit).clone();
                    if !mapped.contains(&parent) {
                        mapped.push(parent);
                    }
                }
                (tree, original, mapped)
            }
            Step::Staged { worktree, listed } => {
                staged_in = Some(worktree.clone());
                let mut original = git(root, &["cat-file", "commit", &head], None, None)?;
                original.truncate(message_at(&original));
                let message = format!(
                    "wip: the staged work of {}, carried over the move\n",
                    request.name()
                );
                original.extend_from_slice(message.as_bytes());
                (objects.tree(listed, &named)?, original, vec![last.clone()])
            }
        };
        let (tree, every) = laying.laid(tree, &named)?;
        let object = recommitted(&original, &tree, &parents);
        let arguments = ["hash-object", "-t", "commit", "-w", "--stdin"];
        let commit = line(&git(root, &arguments, Some(object), None)?);
        let subject = original.split_off(message_at(&original));
        let subject = subject
            .split(|byte| *byte == b'\n')
            .next()
            .unwrap_or_default();
        output.relayed(format!(
            "  {named} carried as {commit}: {}",
            String::from_utf8_lossy(subject)
        ));
        climbing.step(&step, &named, every, output);
        if let Step::Commit { commit: before, .. } = &step {
            carried.insert(before.clone(), commit.clone());
        }
        commits.push((named, commit.clone()));
        last = commit;
    }
    let reference = request.reference();
    git(root, &["update-ref", &reference, &last], None, None)?;
    Ok(Carried {
        reference,
        head: last,
        commits,
        staged: staged_in,
        climbs: climbing.said,
    })
}

/// The climbs ([`Climb`]) of a carry's steps: each commit's, by the commit
/// before it was carried, so that a step's are held to its parents' -- the
/// base's for a parent from before the move -- and those it brings said.
struct Climbing {
    /// The base's.
    base: Vec<Climb>,
    /// Each commit's carried so far.
    of: BTreeMap<String, Vec<Climb>>,
    /// The last commit carried, the staged work's parent.
    last: Option<String>,
    /// Those the steps brought, each with its step's name.
    said: Vec<(String, Climb)>,
}

impl Climbing {
    /// The climbs of a carry of a branch whose base holds `base`.
    fn new(base: Vec<Climb>) -> Self {
        Self {
            base,
            of: BTreeMap::new(),
            last: None,
            said: Vec::new(),
        }
    }

    /// `every` climb of the step `step`, named `named`: those it brings
    /// said to `output` and kept, and all of them held for its children.
    fn step(&mut self, step: &Step, named: &str, every: Vec<Climb>, output: &Output) {
        let parents: Vec<&String> = match step {
            Step::Commit { parents, .. } => parents.iter().collect(),
            Step::Staged { .. } => self.last.iter().collect(),
        };
        let mut held: Vec<&[Climb]> = parents
            .iter()
            .map(|parent| self.of.get(*parent).map_or(&self.base[..], Vec::as_slice))
            .collect();
        if held.is_empty() {
            held.push(&self.base[..]);
        }
        let climbs = brought(every.clone(), &held);
        if !climbs.is_empty() {
            let (count, each) = climbs_said(&climbs);
            output.note(&format!("{named}: {count}"));
            for climb in &each {
                output.relayed(climb);
            }
        }
        self.said
            .extend(climbs.into_iter().map(|climb| (named.to_owned(), climb)));
        if let Step::Commit { commit, .. } = step {
            self.of.insert(commit.clone(), every);
            self.last = Some(commit.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_output::Output;

    use super::{
        Error, Objects, Request, beside_the_index, carried, differing, listing, recommitted,
        worktree_of,
    };
    use crate::restructure::tests::{WORKSPACE, written};
    use crate::restructure::tree::{Entry, Kind, Tree};
    use crate::restructure::{Command, Steps, carried_out};

    const BOTH: Steps = Steps {
        structure: true,
        tests: true,
    };

    /// Git asked in `root`, as one person at one time, so that the commits
    /// made are the same in every run: what it said.
    fn git(root: &Path, arguments: &[&str]) -> String {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_WORK_TREE")
            .env("GIT_AUTHOR_NAME", "Ada")
            .env("GIT_AUTHOR_EMAIL", "ada@example.invalid")
            .env("GIT_AUTHOR_DATE", "1767225600 +0100")
            .env("GIT_COMMITTER_NAME", "Grace")
            .env("GIT_COMMITTER_EMAIL", "grace@example.invalid")
            .env("GIT_COMMITTER_DATE", "1767225600 +0100")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "git {arguments:?}: {}",
            String::from_utf8_lossy(&said.stderr)
        );
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// Everything in `root` committed with `message`: the commit.
    fn committed(root: &Path, message: &str) -> String {
        git(root, &["add", "-A"]);
        git(root, &["commit", "-q", "--allow-empty", "-m", message]);
        git(root, &["rev-parse", "HEAD"])
    }

    /// A repository whose first commit holds a `.gitignore` alone (`seed`),
    /// whose second the workspace of the move's tests (`base`, P), and the
    /// move of it made by the program, committed on it (`moved`, M): the
    /// checkout at `root` left at M.
    struct Repository {
        directory: tempfile::TempDir,
        seed: String,
        base: String,
        moved: String,
    }

    impl Repository {
        fn new() -> Self {
            let directory = tempfile::tempdir().expect("a directory");
            let root = directory.path().join("main");
            std::fs::create_dir(&root).expect("made");
            atomos_testkit::repository::made(&root, &["-b", "main"]);
            written(&root, &WORKSPACE[..1]);
            let seed = committed(&root, "seed");
            written(&root, WORKSPACE);
            let base = committed(&root, "the workspace");
            let (output, _kept) = Output::kept(false);
            assert!(carried_out(&Command::Apply(BOTH, None), &root, &output).expect("moved"));
            let moved = committed(&root, "the move");
            Self {
                directory,
                seed,
                base,
                moved,
            }
        }

        fn root(&self) -> PathBuf {
            self.directory.path().join("main")
        }

        /// A worktree of the branch `branch` begun at `at`.
        fn lane(&self, branch: &str, at: &str) -> PathBuf {
            let lane = self.directory.path().join(branch);
            let place = lane.display().to_string();
            git(
                &self.root(),
                &["worktree", "add", "-q", "-b", branch, &place, at],
            );
            lane
        }

        fn request(&self, branch: &str) -> Request {
            Request {
                branch: branch.to_owned(),
                onto: self.moved.clone(),
                steps: BOTH,
            }
        }

        fn scratch(&self) -> PathBuf {
            self.directory.path().join("scratch")
        }

        /// The tree `commit` holds.
        fn tree(&self, commit: &str) -> Tree {
            let root = self.root();
            let mut objects = Objects {
                root: &root,
                read: std::collections::BTreeMap::new(),
            };
            objects
                .tree(&listing(&root, commit).expect("listed"), commit)
                .expect("read")
        }
    }

    /// The move of the checkout `lane` as `apply` writes it, read back.
    fn applied(lane: &Path, scratch: &Path) -> Tree {
        let into = scratch.join(format!("applied-{}", git(lane, &["write-tree"])));
        let (output, _kept) = Output::kept(false);
        let apply = Command::Apply(BOTH, Some(into.clone()));
        assert!(carried_out(&apply, lane, &output).expect("applied"));
        Tree::read(&into).expect("read")
    }

    /// A lane's branch and work, made in `repository`'s worktree `lane`.
    struct Lane {
        worktree: PathBuf,
        first: String,
        at_first: Tree,
        second: String,
        at_second: Tree,
        at_staged: Tree,
    }

    /// A branch of two commits -- a module's tests and a file changed, a
    /// file deleted; a new crate placed by its declaration, an executable
    /// and a link made -- and work staged in its worktree: a file changed
    /// and the link deleted; with the move `apply` makes of the second
    /// commit and of the staged work.
    fn lane_of_three_steps(repository: &Repository) -> Lane {
        let lane = repository.lane("lane", &repository.base);
        let scratch = repository.scratch();
        written(
            &lane,
            &[
                (
                    "crates/atomos-alpha/src/leaf/mod.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! A leaf in a folder.\n\n/// One.\npub(crate) fn one() -> u8 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_is_one() {\n        assert_eq!(super::one(), 1);\n    }\n\n    #[test]\n    fn it_is_not_two() {\n        assert_ne!(super::one(), 2);\n    }\n}\n",
                ),
                ("docs/y.md", "See `crates/atomos-gamma/src/main.rs`.\n"),
            ],
        );
        std::fs::remove_file(lane.join("docs/x.md")).expect("removed");
        let first = committed(&lane, "feat: alpha's leaf is not two\n\nWith a body.");
        let at_first = applied(&lane, &scratch);
        let manifest = std::fs::read_to_string(lane.join("Cargo.toml")).expect("read");
        written(
            &lane,
            &[
                (
                    "Cargo.toml",
                    &manifest.replace(
                        "    \"crates/atomos-beta\",\n",
                        "    \"crates/atomos-beta\",\n    \"crates/atomos-delta\",\n",
                    ),
                ),
                (
                    "crates/atomos-delta/Cargo.toml",
                    "[package]\nname = \"atomos-delta\"\nversion.workspace = true\nedition.workspace = true\n\n[package.metadata.atomos]\ndomain = \"tools\"\n",
                ),
                (
                    "crates/atomos-delta/src/lib.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! Delta.\n\n/// Two.\n#[must_use]\npub fn two() -> u8 {\n    2\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_is_two() {\n        assert_eq!(super::two(), 2);\n    }\n}\n",
                ),
                ("crates/atomos-delta/run.sh", "#!/bin/sh\n"),
            ],
        );
        let run = lane.join("crates/atomos-delta/run.sh");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test makes the script it just wrote executable"
        )]
        std::fs::set_permissions(&run, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("made executable");
        std::os::unix::fs::symlink("src/lib.rs", lane.join("crates/atomos-delta/root.rs"))
            .expect("linked");
        let second = committed(&lane, "feat: delta");
        let at_second = applied(&lane, &scratch);
        written(
            &lane,
            &[(
                "crates/atomos-gamma/src/main.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\n//! Gamma, staged.\n\nfn main() {\n    println!(\"{}\", atomos_alpha::one());\n}\n",
            )],
        );
        std::fs::remove_file(lane.join("crates/atomos-delta/root.rs")).expect("removed");
        git(&lane, &["add", "-A"]);
        let at_staged = applied(&lane, &scratch);
        Lane {
            worktree: lane,
            first,
            at_first,
            second,
            at_second,
            at_staged,
        }
    }

    /// Verifies: REQ-CI-624. Technique: scenario. Oracle: relation -- each
    /// carried commit holds the tree the move's own program makes of the
    /// commit it carries.
    /// A branch of two commits and work staged in its worktree, carried:
    /// every carried tree the move of the tree it carries, each message,
    /// author and committer kept, the staged work the last commit, and the
    /// branch, its worktree and its index as they were.
    #[test]
    fn a_branch_and_its_staged_work_are_carried_as_the_move_makes_them() {
        let repository = Repository::new();
        let Lane {
            worktree: lane,
            first,
            at_first,
            second,
            at_second,
            at_staged,
        } = lane_of_three_steps(&repository);
        let scratch = repository.scratch();
        let (output, _kept) = Output::kept(false);
        let root = repository.root();
        let made = carried(&root, &repository.request("lane"), &scratch, &output).expect("carried");
        assert_eq!(made.reference, "refs/carried/lane");
        assert_eq!(git(&root, &["rev-parse", "refs/carried/lane"]), made.head);
        assert_eq!(made.staged.as_deref(), Some(lane.as_path()));
        let names: Vec<&str> = made
            .commits
            .iter()
            .map(|(before, _)| before.as_str())
            .collect();
        assert_eq!(
            names,
            [
                first.as_str(),
                second.as_str(),
                format!("the index of {}", lane.display()).as_str()
            ]
        );
        let carried_second = &made.commits[1].1;
        assert_eq!(repository.tree(&made.commits[0].1), at_first);
        assert_eq!(repository.tree(carried_second), at_second);
        assert_eq!(repository.tree(&made.head), at_staged);
        let delta = repository.tree(carried_second);
        assert_eq!(
            delta
                .get("crates/tools/atomos-delta/run.sh")
                .map(|entry| entry.kind),
            Some(Kind::Executable)
        );
        assert_eq!(
            delta.get("crates/tools/atomos-delta/root.rs"),
            Some(&Entry {
                kind: Kind::Link,
                bytes: b"src/lib.rs".to_vec()
            })
        );
        assert!(
            delta
                .get("crates/tools/atomos-delta/src/tests.rs")
                .is_some()
        );
        assert!(delta.get("docs/x.md").is_none());
        // Each commit's parent is the one carried before it, the first's the
        // move's commit; its message, author and committer its own.
        let first_carried = &made.commits[0].1;
        assert_eq!(
            git(&root, &["rev-parse", &format!("{first_carried}^")]),
            repository.moved
        );
        assert_eq!(
            git(&root, &["rev-parse", &format!("{}^", made.head)]),
            *carried_second
        );
        assert_eq!(
            git(
                &root,
                &[
                    "log",
                    "-1",
                    "--format=%B%an%ae%ad%cn%ce%cd",
                    "--date=raw",
                    first_carried.as_str()
                ]
            ),
            git(
                &root,
                &[
                    "log",
                    "-1",
                    "--format=%B%an%ae%ad%cn%ce%cd",
                    "--date=raw",
                    &first
                ]
            ),
        );
        assert_eq!(
            git(&root, &["log", "-1", "--format=%s", &made.head]),
            "wip: the staged work of lane, carried over the move"
        );
        // The branch, its worktree and its index as they were.
        assert_eq!(git(&root, &["rev-parse", "lane"]), second);
        assert_eq!(
            git(&lane, &["diff", "--cached", "--name-only"]),
            "crates/atomos-delta/root.rs\ncrates/atomos-gamma/src/main.rs"
        );
    }

    /// Verifies: REQ-CI-624. Technique: scenario. Oracle: relation -- the
    /// same request gives the same commit.
    /// A carry made again, the branch named in full, is the same commits;
    /// a branch with nothing of its own is the move's commit.
    #[test]
    fn a_carry_made_twice_is_the_same_and_a_branch_without_work_is_the_move() {
        let repository = Repository::new();
        let made_lane = lane_of_three_steps(&repository);
        let scratch = repository.scratch();
        let (output, _kept) = Output::kept(false);
        let root = repository.root();
        let made = carried(&root, &repository.request("lane"), &scratch, &output).expect("carried");
        assert!(made_lane.worktree.is_dir());
        // The same carry made again, by the task's command, the branch named
        // in full, is the same commits.
        let request = repository.request("refs/heads/lane");
        let lane_root = made_lane.worktree.clone();
        git(&root, &["update-ref", "-d", "refs/carried/lane"]);
        assert!(
            carried_out(&Command::Carry(request.clone()), &lane_root, &output).expect("carried")
        );
        assert_eq!(git(&root, &["rev-parse", "refs/carried/lane"]), made.head);
        let mut nowhere = request;
        nowhere.onto = "no-such-commit".to_owned();
        let refused = carried_out(&Command::Carry(nowhere), &lane_root, &output);
        assert!(matches!(
            &refused,
            Err(error @ crate::restructure::Error::Carry(_)) if !error.to_string().is_empty()
        ));
        // A branch with nothing staged and nothing of its own is the move,
        // by the task's command as well.
        let idle = repository.lane("idle", &repository.base);
        let none = carried(&root, &repository.request("idle"), &scratch, &output).expect("carried");
        assert_eq!(none.head, repository.moved);
        assert_eq!(none.commits, Vec::new());
        assert_eq!(none.staged, None);
        git(&root, &["update-ref", "-d", "refs/carried/idle"]);
        assert!(
            carried_out(&Command::Carry(repository.request("idle")), &idle, &output)
                .expect("carried")
        );
        assert_eq!(
            git(&root, &["rev-parse", "refs/carried/idle"]),
            repository.moved
        );
    }

    /// Verifies: REQ-CI-624. Technique: scenario. Oracle: relation.
    /// A merge is carried with each parent carried, and a parent from
    /// before the base becomes the move's commit; a branch named by its
    /// commit alone is carried without a worktree to read.
    #[test]
    fn a_merge_is_carried_with_its_parents_carried() {
        let repository = Repository::new();
        let lane = repository.lane("merged", &repository.base);
        written(&lane, &[("docs/a.md", "crates/atomos-alpha\n")]);
        let side = committed(&lane, "docs: a");
        git(&lane, &["checkout", "-q", "--detach", &repository.base]);
        written(&lane, &[("docs/b.md", "crates/atomos-beta\n")]);
        let other = committed(&lane, "docs: b");
        git(&lane, &["merge", "-q", "--no-edit", &side]);
        let merge = git(&lane, &["rev-parse", "HEAD"]);
        let (output, _kept) = Output::kept(false);
        let root = repository.root();
        let made = carried(
            &root,
            &repository.request(&merge),
            &repository.scratch(),
            &output,
        )
        .expect("carried");
        assert_eq!(made.commits.len(), 3);
        assert_eq!(made.reference, format!("refs/carried/{merge}"));
        let parents = git(&root, &["log", "-1", "--format=%P", &made.head]);
        let carried_of = |before: &str| {
            made.commits
                .iter()
                .find(|(was, _)| was == before)
                .map(|(_, is)| is.clone())
                .expect("carried")
        };
        assert_eq!(
            parents,
            format!("{} {}", carried_of(&other), carried_of(&side))
        );
        let tree = repository.tree(&made.head);
        assert_eq!(
            tree.text("docs/a.md"),
            Some("crates/foundation/atomos-alpha\n")
        );
        assert_eq!(tree.text("docs/b.md"), Some("crates/tools/atomos-beta\n"));
        assert_eq!(made.staged, None);
    }

    /// Verifies: REQ-CI-624. Technique: scenario. Oracle: relation -- the
    /// tree `apply` makes of the same commit.
    /// A source the branch left unformatted is carried as the move formats
    /// it; a merge of two commits from before the base is the move's commit,
    /// once, as its one parent, and changes nothing of its tree.
    #[test]
    fn a_source_is_formatted_and_a_merge_from_before_the_base_is_the_move_once() {
        let repository = Repository::new();
        let lane = repository.lane("unformatted", &repository.base);
        let unformatted = "// SPDX-License-Identifier: Apache-2.0\n\n//! Gamma.\n\nfn main(){println!(\"{}\",atomos_alpha::one());}\n";
        written(&lane, &[("crates/atomos-gamma/src/main.rs", unformatted)]);
        committed(&lane, "fix: gamma, unformatted");
        let (output, _kept) = Output::kept(false);
        let root = repository.root();
        let scratch = repository.scratch();
        let made =
            carried(&root, &repository.request("unformatted"), &scratch, &output).expect("carried");
        let tree = repository.tree(&made.head);
        assert_eq!(tree, applied(&lane, &scratch));
        let main = tree
            .text("crates/cli/atomos-gamma/src/main.rs")
            .expect("carried");
        assert!(main.contains("fn main() {\n"), "{main}");
        // A merge of the base and the first commit, both from before the
        // base's work: each the move's commit, which is its one parent.
        let tree_of_base = git(
            &root,
            &["rev-parse", &format!("{}^{{tree}}", repository.base)],
        );
        let merge = git(
            &root,
            &[
                "commit-tree",
                &tree_of_base,
                "-p",
                &repository.base,
                "-p",
                &repository.seed,
                "-m",
                "merge: the seed",
            ],
        );
        git(&root, &["branch", "merged", &merge]);
        let made =
            carried(&root, &repository.request("merged"), &scratch, &output).expect("carried");
        assert_eq!(made.commits.len(), 1);
        assert_eq!(
            git(&root, &["log", "-1", "--format=%P", &made.head]),
            repository.moved
        );
        assert_eq!(
            repository.tree(&made.head),
            repository.tree(&repository.moved)
        );
    }

    /// Verifies: REQ-CI-624. Technique: fault-injection. Oracle:
    /// specification -- each refusal names why, and no ref is written.
    /// A move's commit of no parent; a branch past the move, not rebased
    /// onto its parent or of no name; a worktree with what its index does
    /// not hold; a directory to work in that cannot be made: each refused.
    #[test]
    fn a_branch_is_refused_where_it_is_not_one_to_carry() {
        let repository = Repository::new();
        let root = repository.root();
        let scratch = repository.scratch();
        let (output, _kept) = Output::kept(false);
        let carry = |request: &Request| carried(&root, request, &scratch, &output);
        let mut onto_base = repository.request("main");
        onto_base.onto.clone_from(&repository.seed);
        assert!(matches!(
            carry(&onto_base),
            Err(Error::Move { parents: 0, .. })
        ));
        assert!(matches!(
            carry(&repository.request("main")),
            Err(Error::Moved { .. })
        ));
        repository.lane("early", &repository.seed);
        assert!(matches!(
            carry(&repository.request("early")),
            Err(Error::Unrebased { .. })
        ));
        assert!(matches!(
            carry(&repository.request("nothing-of-that-name")),
            Err(Error::Repository(_))
        ));
        // Untracked, then changed after it was staged.
        let unstaged = repository.lane("unstaged", &repository.base);
        written(&unstaged, &[("docs/new.md", "x\n")]);
        assert!(matches!(
            carry(&repository.request("unstaged")),
            Err(Error::Unstaged { path, .. }) if path == "docs/new.md"
        ));
        git(&unstaged, &["add", "-A"]);
        written(&unstaged, &[("docs/new.md", "y\n")]);
        assert!(matches!(
            carry(&repository.request("unstaged")),
            Err(Error::Unstaged { .. })
        ));
        // A scratch directory that cannot be made.
        repository.lane("plain", &repository.base);
        let file = repository.directory.path().join("a-file");
        std::fs::write(&file, "x").expect("written");
        assert!(matches!(
            carried(&root, &repository.request("plain"), &file, &output),
            Err(Error::Scratch(..))
        ));
        assert!(matches!(
            carried(
                &root,
                &repository.request("plain"),
                &file.join("below"),
                &output
            ),
            Err(Error::Scratch(..))
        ));
        // No refusal wrote a ref.
        assert_eq!(git(&root, &["for-each-ref", "refs/carried/"]), "");
    }

    /// Verifies: REQ-CI-597, REQ-CI-624. Technique: scenario. Oracle:
    /// specification. A climb a branch brings that names nothing the tree
    /// holds but a moved crate's folder is carried as the root-relative
    /// path it holds, and said with the commit that brought it; one the
    /// base holds already is the move's commit's, and is not said again.
    #[test]
    fn a_climb_a_branch_brings_is_carried_root_relative_and_said() {
        let repository = Repository::new();
        let root = repository.root();
        let scratch = repository.scratch();
        let (output, _kept) = Output::kept(false);
        let climbing = repository.lane("climbing", &repository.base);
        written(
            &climbing,
            &[("ci/x.sh", "set -eu\ncat ../crates/atomos-alpha/nothing\n")],
        );
        committed(&climbing, "climbing");
        let made =
            carried(&root, &repository.request("climbing"), &scratch, &output).expect("carried");
        assert_eq!(
            repository.tree(&made.head).text("ci/x.sh"),
            Some("set -eu\ncat ../crates/foundation/atomos-alpha/nothing\n")
        );
        let said: Vec<String> = made
            .climbs
            .iter()
            .map(|(step, climb)| format!("{} {climb}", step == &made.commits[0].0))
            .collect();
        assert_eq!(
            said,
            [
                "true ci/x.sh:2: ../crates/atomos-alpha/nothing -> ../crates/foundation/atomos-alpha/nothing"
            ]
        );
        // The task's command carries it as well, and says its climbs.
        git(&root, &["update-ref", "-d", "refs/carried/climbing"]);
        assert!(
            carried_out(
                &Command::Carry(repository.request("climbing")),
                &climbing,
                &output
            )
            .expect("carried by the command")
        );
        assert_eq!(
            git(&root, &["rev-parse", "refs/carried/climbing"]),
            made.head
        );
        // Work staged on a branch with no commit of its own brings its
        // climb against the move's commit alone.
        let staging = repository.lane("staging", &repository.base);
        written(
            &staging,
            &[("ci/y.sh", "set -eu\ncat ../crates/atomos-gamma/nothing\n")],
        );
        git(&staging, &["add", "-A"]);
        let staged =
            carried(&root, &repository.request("staging"), &scratch, &output).expect("staged");
        assert_eq!(staged.commits.len(), 1);
        let said: Vec<String> = staged
            .climbs
            .iter()
            .map(|(step, climb)| format!("{} {climb}", step == &staged.commits[0].0))
            .collect();
        assert_eq!(
            said,
            [
                "true ci/y.sh:2: ../crates/atomos-gamma/nothing -> ../crates/cli/atomos-gamma/nothing"
            ]
        );
        // The branch's next commit keeps the climb, and brings none.
        written(&climbing, &[("docs/z.md", "Apart.\n")]);
        let side = committed(&climbing, "apart");
        let again = carried(&root, &repository.request("climbing"), &scratch, &output)
            .expect("carried again");
        assert_eq!(again.commits.len(), 2);
        let steps: Vec<&str> = again.climbs.iter().map(|(step, _)| step.as_str()).collect();
        assert_eq!(steps, [again.commits[0].0.as_str()]);
        // A merge whose first parent holds no climb takes it from its other
        // side, which brought it: the merge brings none.
        git(&climbing, &["checkout", "-q", "--detach", &repository.base]);
        written(&climbing, &[("docs/b.md", "Beside.\n")]);
        committed(&climbing, "beside");
        git(&climbing, &["merge", "-q", "--no-edit", &side]);
        let merge = git(&climbing, &["rev-parse", "HEAD"]);
        let merged = carried(&root, &repository.request(&merge), &scratch, &output)
            .expect("the merge carried");
        assert_eq!(merged.commits.len(), 4);
        assert_eq!(merged.climbs.len(), 1, "{:?}", merged.climbs);
        assert_ne!(merged.climbs[0].0, merge);
    }

    /// Verifies: REQ-CI-624. Technique: fault-injection. Oracle:
    /// specification -- each refusal names why, and no ref is written.
    /// A crate that declares no place; a commit whose move fails a check;
    /// a source rustfmt cannot read; a submodule; and a path the move's commit changed by hand that the
    /// branch changes too: each refused, and a branch apart from the hand's
    /// edit carried with it kept.
    #[test]
    fn a_branch_is_refused_where_its_move_cannot_be_exact() {
        let repository = Repository::new();
        let root = repository.root();
        let scratch = repository.scratch();
        let (output, _kept) = Output::kept(false);
        let carry = |request: &Request| carried(&root, request, &scratch, &output);
        // A crate without its place.
        let undeclared = repository.lane("undeclared", &repository.base);
        let manifest = std::fs::read_to_string(undeclared.join("crates/atomos-beta/Cargo.toml"))
            .expect("read");
        written(
            &undeclared,
            &[(
                "crates/atomos-beta/Cargo.toml",
                &manifest.replace("domain = \"tools\"\n", ""),
            )],
        );
        committed(&undeclared, "undeclared");
        assert!(matches!(
            carry(&repository.request("undeclared")),
            Err(Error::Map { .. })
        ));
        // A library that names `src/twig/mod.rs` before T makes it, for
        // the leaf `twig.rs` whose tests T moves: the inverse reads the name
        // as the leaf joined back and cannot give the line back, so V3
        // fails and the commit is refused by its name.
        let unchecked = repository.lane("unchecked", &repository.base);
        written(
            &unchecked,
            &[
                (
                    "crates/atomos-gamma/src/lib.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! Gamma's library.\n\nmod twig;\n\n/// Where the twig would be, were it a folder.\n#[must_use]\npub fn twig() -> &'static str {\n    \"src/twig/mod.rs\"\n}\n",
                ),
                (
                    "crates/atomos-gamma/src/twig.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! A twig.\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_grows() {}\n}\n",
                ),
            ],
        );
        let twig = committed(&unchecked, "a twig");
        match carry(&repository.request("unchecked")) {
            Err(Error::Checks { tree, failed }) => {
                assert_eq!(tree, twig);
                assert_eq!(failed.len(), 1, "{failed:?}");
                assert!(
                    failed[0].starts_with("V3 ")
                        && failed[0].contains("crates/atomos-gamma/src/lib.rs:"),
                    "{failed:?}"
                );
            }
            other => panic!("{other:?}"),
        }
        // A source rustfmt cannot read.
        let broken = repository.lane("broken", &repository.base);
        written(
            &broken,
            &[("crates/atomos-gamma/src/main.rs", "fn main( {\n")],
        );
        committed(&broken, "broken");
        assert!(matches!(
            carry(&repository.request("broken")),
            Err(Error::Formatted { .. })
        ));
        // A move's commit with a hand edit: a branch that changes the same
        // path is refused, one that does not keeps the edit.
        let handmade = repository.lane("handmade", &repository.moved);
        written(&handmade, &[("docs/x.md", "By hand.\n")]);
        git(&handmade, &["add", "-A"]);
        git(
            &handmade,
            &["commit", "-q", "--amend", "-m", "the move, edited"],
        );
        let edited = git(&handmade, &["rev-parse", "HEAD"]);
        let touching = repository.lane("touching", &repository.base);
        written(&touching, &[("docs/x.md", "Changed.\n")]);
        committed(&touching, "touching");
        let mut onto_edited = repository.request("touching");
        onto_edited.onto.clone_from(&edited);
        assert!(matches!(
            carry(&onto_edited),
            Err(Error::Overlap { paths, .. }) if paths == ["docs/x.md"]
        ));
        let apart = repository.lane("apart", &repository.base);
        written(&apart, &[("docs/z.md", "Apart.\n")]);
        committed(&apart, "apart");
        let mut onto_edited = repository.request("apart");
        onto_edited.onto = edited;
        let made = carry(&onto_edited).expect("carried");
        let tree = repository.tree(&made.head);
        assert_eq!(tree.text("docs/x.md"), Some("By hand.\n"));
        assert_eq!(tree.text("docs/z.md"), Some("Apart.\n"));
        // Nothing written by a refusal: the one ref is the branch carried.
        assert_eq!(
            git(
                &root,
                &["for-each-ref", "--format=%(refname)", "refs/carried/"]
            ),
            "refs/carried/apart"
        );
    }

    /// Verifies: REQ-CI-624. Technique: fault-injection. Oracle:
    /// specification -- each refusal names why.
    /// A submodule, a path that is no UTF-8, one that holds a line's end and
    /// a move's commit that is no move of its parent: each refused.
    #[test]
    fn a_tree_git_holds_and_the_move_cannot_is_refused() {
        let repository = Repository::new();
        let root = repository.root();
        let scratch = repository.scratch();
        let (output, _kept) = Output::kept(false);
        let carry = |request: &Request| carried(&root, request, &scratch, &output);
        // A submodule.
        let submodule = repository.lane("submodule", &repository.base);
        // A submodule's commit is none of the repository's.
        let entry = "160000,1111111111111111111111111111111111111111,vendor";
        git(&submodule, &["update-index", "--add", "--cacheinfo", entry]);
        git(&submodule, &["commit", "-q", "-m", "a submodule"]);
        // Named by its commit: its worktree, where the submodule is no
        // directory, is not read.
        let with_submodule = git(&submodule, &["rev-parse", "HEAD"]);
        assert!(matches!(
            carry(&repository.request(&with_submodule)),
            Err(Error::Unread { path, mode, .. }) if path == "vendor" && mode == "160000"
        ));
        // A path that is no UTF-8, which Git keeps as its bytes.
        let named = repository.lane("named", &repository.base);
        let blob = git(&named, &["rev-parse", "HEAD:.gitignore"]);
        let entry = {
            use std::os::unix::ffi::OsStringExt as _;
            let mut entry = format!("100644,{blob},docs/").into_bytes();
            entry.extend_from_slice(b"\xff.md");
            std::ffi::OsString::from_vec(entry)
        };
        let said = atomos_testkit::run::Run::new("git")
            .args([
                std::ffi::OsStr::new("update-index"),
                std::ffi::OsStr::new("--add"),
                std::ffi::OsStr::new("--cacheinfo"),
                &entry,
            ])
            .current_dir(&named)
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(said.status.success());
        git(&named, &["commit", "-q", "-m", "a name that is no UTF-8"]);
        let with_name = git(&named, &["rev-parse", "HEAD"]);
        let refused = carry(&repository.request(&with_name));
        assert!(
            matches!(&refused, Err(Error::Name { path, .. }) if path.ends_with("docs/\u{fffd}.md")),
            "{refused:?}"
        );
        // A path that holds a line's end, which Git keeps as well.
        let lined = repository.lane("lined", &repository.base);
        let entry = format!("100644,{blob},docs/a\nb.md");
        git(&lined, &["update-index", "--add", "--cacheinfo", &entry]);
        git(
            &lined,
            &["commit", "-q", "-m", "a name that holds a line's end"],
        );
        let with_line = git(&lined, &["rev-parse", "HEAD"]);
        let refused = carry(&repository.request(&with_line));
        assert!(
            matches!(&refused, Err(Error::Name { path, .. }) if path.ends_with("docs/a\nb.md")),
            "{refused:?}"
        );
        // A commit on the move's parent that is no move of it.
        let unmoved = repository.lane("unmoved", &repository.base);
        written(&unmoved, &[("docs/w.md", "Not a move.\n")]);
        let not_a_move = committed(&unmoved, "not a move");
        repository.lane("apart", &repository.base);
        let mut onto_unmoved = repository.request("apart");
        onto_unmoved.onto.clone_from(&not_a_move);
        assert!(matches!(
            carry(&onto_unmoved),
            Err(Error::Unmoved { path, .. }) if path.starts_with("crates/atomos-")
        ));
        // No refusal wrote a ref.
        assert_eq!(git(&root, &["for-each-ref", "refs/carried/"]), "");
    }

    /// Verifies: REQ-CI-624. Technique: fault-injection (the steps named
    /// and the steps the move's commit was made by apart). Oracle:
    /// specification.
    /// A branch carried by S and T onto a move made by S alone is refused,
    /// naming a path S and T make that the commit lacks; carried by S alone,
    /// it is carried.
    #[test]
    fn a_carry_by_other_steps_than_the_move_s_is_refused() {
        let repository = Repository::new();
        let root = repository.root();
        let scratch = repository.scratch();
        let (output, _kept) = Output::kept(false);
        let structure = Steps {
            structure: true,
            tests: false,
        };
        let alone = repository.lane("alone", &repository.base);
        assert!(carried_out(&Command::Apply(structure, None), &alone, &output).expect("moved"));
        let moved_alone = committed(&alone, "the move, S alone");
        repository.lane("work", &repository.base);
        let mut request = repository.request("work");
        request.onto.clone_from(&moved_alone);
        assert!(
            matches!(
                carried(&root, &request, &scratch, &output),
                Err(Error::Unmade { ref onto, .. }) if *onto == moved_alone
            ),
            "carried by S and T onto S alone"
        );
        request.steps = structure;
        let made = carried(&root, &request, &scratch, &output).expect("carried by S alone");
        assert_eq!(made.reference, "refs/carried/work");
    }

    /// Verifies: REQ-CI-624. Technique: partition (a path the move's
    /// commit lacks beyond the transform, one T makes). Oracle:
    /// specification -- the move's commit may change a path beyond the
    /// transform where the branch leaves it alone, a file it deletes among
    /// them; only a path the named steps make, lacking, is a move by other
    /// steps.
    #[test]
    fn a_move_s_commit_that_deletes_a_file_beyond_the_move_carries() {
        let repository = Repository::new();
        let root = repository.root();
        let scratch = repository.scratch();
        let (output, _kept) = Output::kept(false);
        let deleting = repository.lane("deleting", &repository.base);
        assert!(carried_out(&Command::Apply(BOTH, None), &deleting, &output).expect("moved"));
        std::fs::remove_file(deleting.join("docs/x.md")).expect("removed");
        let without = committed(&deleting, "the move, and a file it deletes");
        repository.lane("untouched", &repository.base);
        let mut request = repository.request("untouched");
        request.onto.clone_from(&without);
        let made = carried(&root, &request, &scratch, &output);
        assert!(
            matches!(&made, Ok(made) if made.head == without),
            "{made:?}"
        );
    }

    /// Verifies: REQ-CI-624. Technique: fault-injection. Oracle:
    /// specification.
    /// Git's refusal of an object it does not hold, and a list of a tree
    /// out of its form, are said.
    #[test]
    fn what_git_refuses_is_said() {
        let repository = Repository::new();
        let root = repository.root();
        assert!(matches!(
            super::ancestor(
                &root,
                "0000000000000000000000000000000000000000",
                &repository.base
            ),
            Err(Error::Repository(_))
        ));
        let mut objects = Objects {
            root: &root,
            read: std::collections::BTreeMap::new(),
        };
        assert!(matches!(
            objects.tree(b"no entry", "x"),
            Err(Error::Repository(_))
        ));
    }

    /// Verifies: REQ-CI-624. Technique: partition, a refusal a class.
    /// Oracle: specification -- each says the fields it is made of.
    #[test]
    fn every_refusal_says_its_own_fields() {
        let scratch = std::io::Error::other("no room");
        for (error, said) in [
            (
                Error::Move {
                    onto: "the-onto".to_owned(),
                    parents: 2,
                },
                &["the-onto is no move's commit", "it has 2"][..],
            ),
            (
                Error::Unrebased {
                    branch: "the-branch".to_owned(),
                    base: "the-base".to_owned(),
                },
                &[
                    "the-branch does not hold the-base",
                    "rebase it onto the-base",
                ],
            ),
            (
                Error::Moved {
                    branch: "the-branch".to_owned(),
                },
                &["the-branch holds the move's commit already"],
            ),
            (
                Error::Overlap {
                    tree: "the-tree".to_owned(),
                    paths: vec!["one.md".to_owned(), "two.md".to_owned()],
                },
                &["changed one.md, two.md beyond", "the-tree changes them too"],
            ),
            (
                Error::Scratch(PathBuf::from("the-scratch"), scratch),
                &["the-scratch could not be made or written"],
            ),
            (
                Error::Unstaged {
                    worktree: PathBuf::from("the-worktree"),
                    path: "the-path".to_owned(),
                },
                &["the-worktree holds the-path beside its index"],
            ),
            (
                Error::Unread {
                    tree: "the-tree".to_owned(),
                    path: "the-path".to_owned(),
                    mode: "160000".to_owned(),
                },
                &["the-tree holds the-path of mode 160000"],
            ),
            (
                Error::Map {
                    tree: "the-tree".to_owned(),
                    source: crate::restructure::map::Refused::Nothing,
                },
                &["the move's map of the-tree could not be made"],
            ),
            (
                Error::Checks {
                    tree: "the-tree".to_owned(),
                    failed: vec!["V3 one".to_owned(), "V13 two".to_owned()],
                },
                &["the move of the-tree fails its checks", "V3 one | V13 two"],
            ),
            (
                Error::Formatted {
                    tree: "the-tree".to_owned(),
                    said: "rustfmt's words".to_owned(),
                },
                &["the carried tree of the-tree could not be formatted: rustfmt's words"],
            ),
            (
                Error::Name {
                    tree: "the-tree".to_owned(),
                    path: "the\npath".to_owned(),
                },
                &["the-tree holds a path", "\"the\\npath\""],
            ),
            (
                Error::Tree(crate::restructure::tree::Error::Name(PathBuf::from("n"))),
                &["a carried tree could not be written"],
            ),
        ] {
            let message = error.to_string();
            for part in said {
                assert!(message.contains(part), "{message:?} says no {part:?}");
            }
        }
    }

    /// Verifies: REQ-CI-624. Technique: partition, a refusal a class.
    /// Oracle: specification -- a move's commit that is no move of its
    /// parent says the path it holds or lacks.
    #[test]
    fn a_refused_move_commit_says_its_path() {
        let unmoved = Error::Unmoved {
            onto: "the-onto".to_owned(),
            path: "the-path".to_owned(),
        };
        assert!(
            unmoved
                .to_string()
                .contains("the-onto is no move of its parent: it holds the-path")
        );
        let unmade = Error::Unmade {
            onto: "the-onto".to_owned(),
            path: "the-path".to_owned(),
        };
        assert!(
            unmade.to_string().contains(
                "the-onto is no move of its parent by the steps named: it lacks the-path"
            )
        );
    }

    /// Verifies: REQ-CI-624. Technique: partition. Oracle: specification.
    /// A commit written anew keeps its author, committer, encoding and
    /// message, and leaves its signature and every other header behind.
    #[test]
    fn a_commit_is_written_anew_with_its_own_lines_and_no_signature() {
        let original = b"tree aaa\nparent bbb\nauthor A <a@x> 1 +0000\ncommitter C <c@x> 2 +0000\nencoding ISO-8859-1\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n abc\n -----END PGP SIGNATURE-----\nmergetag object x\n type commit\n\nSubject\n\nBody\n";
        assert_eq!(
            String::from_utf8_lossy(&recommitted(
                original,
                "ttt",
                &["p1".to_owned(), "p2".to_owned()]
            )),
            "tree ttt\nparent p1\nparent p2\nauthor A <a@x> 1 +0000\ncommitter C <c@x> 2 +0000\nencoding ISO-8859-1\n\nSubject\n\nBody\n"
        );
        assert_eq!(
            String::from_utf8_lossy(&recommitted(b"author A <a@x> 1 +0000", "t", &[])),
            "tree t\nauthor A <a@x> 1 +0000\n\n"
        );
    }

    /// Verifies: REQ-CI-624. Technique: partition. Oracle: specification.
    /// The worktree that has a branch checked out is found among Git's
    /// list, and what lies beside an index is found in Git's status.
    #[test]
    fn a_branch_s_worktree_and_what_lies_beside_its_index_are_found() {
        let listed = b"worktree /a\0HEAD 1\0branch refs/heads/main\0\0worktree /b c\0HEAD 2\0branch refs/heads/feat/x\0\0worktree /d\0HEAD 3\0detached\0\0";
        assert_eq!(worktree_of(listed, "feat/x"), Some(PathBuf::from("/b c")));
        assert_eq!(worktree_of(listed, "main"), Some(PathBuf::from("/a")));
        assert_eq!(worktree_of(listed, "feat"), None);
        assert_eq!(beside_the_index(b"M  staged.rs\0A  new.rs\0"), None);
        assert_eq!(
            beside_the_index(b"M  staged.rs\0?? new.rs\0"),
            Some("new.rs".to_owned())
        );
        assert_eq!(
            beside_the_index(b"MM both.rs\0"),
            Some("both.rs".to_owned())
        );
        assert_eq!(
            beside_the_index(b"UU conflict.rs\0"),
            Some("conflict.rs".to_owned())
        );
        assert_eq!(beside_the_index(b""), None);
        let one: Tree = [
            ("a".to_owned(), Entry::file("1")),
            ("b".to_owned(), Entry::file("2")),
        ]
        .into_iter()
        .collect();
        let other: Tree = [
            ("b".to_owned(), Entry::file("3")),
            ("c".to_owned(), Entry::file("4")),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            differing(&one, &other).into_iter().collect::<Vec<_>>(),
            ["a", "b", "c"]
        );
        assert!(differing(&one, &one).is_empty());
    }
}
