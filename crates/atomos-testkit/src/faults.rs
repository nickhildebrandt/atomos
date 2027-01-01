// SPDX-License-Identifier: Apache-2.0

//! What a test of an error branch puts in the world, and what it holds
//! after it (Q-315, roadmap M0.23): the fault the world gives, from
//! outside the code under test -- a thing of another kind in a file's or a
//! directory's place ([`placed`]), a byte of a file changed ([`changed`]);
//! a directory the test cannot write in is [`crate::read_only`]'s -- and
//! the three things a test of each such branch holds:
//!
//! - **Nothing half written:** the tree under the test's directory, read
//!   whole ([`Tree::of`]), is the tree before the failure or the tree after
//!   it, never one between -- no file left beside its target, none cut
//!   short.
//! - **No secret left behind:** a secret's bytes are in no file of that
//!   tree ([`holding`]), as they are in no line the test captured.
//! - **No core to leave it in:** the test's process can dump no core
//!   ([`cores_refused`]), so that a test that fails by a crash leaves no
//!   secret it held on the build machine's disk.
//!
//! A fault only code can make -- an error number at a call the world does
//! not fail, a crash at a step of a durable write -- is no fault of this
//! module's: a writer's crashes are `atomos_syscall_process`'s
//! `replacement::injected`.

use std::collections::BTreeMap;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};

/// What a test puts in a place where something else belongs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placed {
    /// An empty regular file, where a directory belongs.
    File,
    /// An empty directory, where a file belongs.
    Directory,
    /// A named pipe nobody writes, where a file belongs: what an open for
    /// reading waits on until somebody does (`fifo(7)`).
    NamedPipe,
    /// A symbolic link to a file that is there, where a file belongs.
    Link,
}

impl Placed {
    /// Every kind, in a fixed order.
    pub const ALL: [Self; 4] = [Self::File, Self::Directory, Self::NamedPipe, Self::Link];
}

/// `kind` put at `path`, where nothing is: a link points at a file of its
/// own beside it, `<path>.linked`.
///
/// # Panics
///
/// Where the kernel refuses to make it: a test without its fault cannot
/// run.
pub fn placed(kind: Placed, path: &Path) {
    match kind {
        Placed::File => std::fs::write(path, b"").expect("a file put in the place"),
        Placed::Directory => std::fs::create_dir(path).expect("a directory put in the place"),
        Placed::NamedPipe => crate::told::pipe(path),
        Placed::Link => {
            let target = PathBuf::from(format!("{}.linked", path.display()));
            std::fs::write(&target, b"").expect("the link's file");
            std::os::unix::fs::symlink(&target, path).expect("a link put in the place");
        }
    }
}

/// The byte at `at` of the file at `path` changed, its lowest bit turned:
/// a file damaged where nothing else of it changed.
///
/// # Panics
///
/// Where the file cannot be read or written, or is not longer than `at`.
pub fn changed(path: &Path, at: usize) {
    let mut bytes = std::fs::read(path).expect("the file to change");
    let byte = bytes.get_mut(at).expect("a byte at the place");
    *byte ^= 1;
    std::fs::write(path, bytes).expect("the file changed");
}

/// What is at a name of a [`Tree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// A directory, and its permission bits.
    Directory(u32),
    /// A regular file, its permission bits and its bytes.
    File(u32, Vec<u8>),
    /// A named pipe.
    NamedPipe,
    /// A symbolic link, and what it points at.
    Link(PathBuf),
    /// A socket or a device.
    Other,
}

/// Everything under a directory, each name relative to it, read whole and
/// through no link: what a test compares before and after a failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree(BTreeMap<PathBuf, Node>);

impl Tree {
    /// The tree under `root`, `root` itself not among its names.
    ///
    /// # Panics
    ///
    /// Where a name under it cannot be read: a test that cannot read its
    /// own directory cannot hold it to anything.
    #[must_use]
    pub fn of(root: &Path) -> Self {
        let mut nodes = BTreeMap::new();
        let mut directories = vec![root.to_owned()];
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(&directory).expect("a directory of the tree listed") {
                let path = entry.expect("an entry of the tree").path();
                let metadata = std::fs::symlink_metadata(&path).expect("an entry of the tree");
                let kind = metadata.file_type();
                let mode = metadata.permissions().mode() & 0o7777;
                let node = if kind.is_dir() {
                    directories.push(path.clone());
                    Node::Directory(mode)
                } else if kind.is_file() {
                    Node::File(mode, std::fs::read(&path).expect("a file of the tree"))
                } else if kind.is_fifo() {
                    Node::NamedPipe
                } else if kind.is_symlink() {
                    Node::Link(std::fs::read_link(&path).expect("a link of the tree"))
                } else {
                    Node::Other
                };
                let name = path.strip_prefix(root).unwrap_or(&path).to_owned();
                nodes.insert(name, node);
            }
        }
        Self(nodes)
    }

    /// What is at `name`, relative to the tree's root, if anything.
    #[must_use]
    pub fn at(&self, name: &Path) -> Option<&Node> {
        self.0.get(name)
    }

    /// Every name, in order.
    pub fn names(&self) -> impl Iterator<Item = &Path> {
        self.0.keys().map(PathBuf::as_path)
    }
}

/// Every regular file under `root` whose bytes hold `secret`, in order:
/// none where a secret was left in no file.
///
/// # Panics
///
/// Where `secret` is empty -- every file holds that -- or a name under
/// `root` cannot be read.
#[must_use]
pub fn holding(root: &Path, secret: &[u8]) -> Vec<PathBuf> {
    assert!(!secret.is_empty(), "an empty secret is in every file");
    Tree::of(root)
        .0
        .into_iter()
        .filter_map(|(name, node)| match node {
            Node::File(_, bytes) if bytes.windows(secret.len()).any(|seen| seen == secret) => {
                Some(root.join(name))
            }
            _ => None,
        })
        .collect()
}

/// The calling process made unable to dump a core, for good -- its soft
/// and its hard limit of a core's bytes nought --, and the limit as the
/// kernel reads it back after: what a test that holds a secret says no
/// crash of it leaves that secret on the disk with.
///
/// # Panics
///
/// Where the kernel refuses to set or read the limit, which lowering it
/// never is.
#[must_use]
pub fn cores_refused() -> Rlimit {
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none).expect("no core dumped");
    getrlimit(Resource::Core).expect("the limit of a core read back")
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{Node, Placed, Tree, changed, cores_refused, holding, placed};

    /// Verifies: roadmap M0.23. Technique: state-transition -- each kind
    /// put in a place, a byte changed, the tree read before and after.
    /// Oracle: the file system read back by std.
    #[test]
    fn each_fault_is_put_and_the_tree_says_what_is_there() {
        let scratch = crate::shallow::directory("faults").expect("a directory");
        let at = |name: &str| scratch.path().join(name);
        std::fs::write(at("kept"), b"abc").expect("written");
        let before = Tree::of(scratch.place());
        assert_eq!(before.names().collect::<Vec<_>>(), [Path::new("kept")]);
        for (kind, name) in Placed::ALL
            .into_iter()
            .zip(["file", "directory", "pipe", "link"])
        {
            placed(kind, &at(name));
        }
        std::fs::write(at("directory/inner"), b"x").expect("written");
        changed(&at("kept"), 1);
        let after = Tree::of(scratch.place());
        assert_ne!(after, before);
        assert!(
            matches!(after.at(Path::new("kept")), Some(Node::File(_, bytes)) if bytes == b"acc")
        );
        assert_eq!(
            after
                .at(Path::new("file"))
                .map(|node| matches!(node, Node::File(_, bytes) if bytes.is_empty())),
            Some(true)
        );
        assert!(matches!(
            after.at(Path::new("directory")),
            Some(Node::Directory(0o700..=0o777))
        ));
        assert!(matches!(
            after.at(Path::new("directory/inner")),
            Some(Node::File(..))
        ));
        assert_eq!(after.at(Path::new("pipe")), Some(&Node::NamedPipe));
        assert_eq!(
            after.at(Path::new("link")),
            Some(&Node::Link(PathBuf::from(format!(
                "{}.linked",
                at("link").display()
            ))))
        );
        let _socket = std::os::unix::net::UnixListener::bind(at("socket")).expect("bound");
        assert_eq!(
            Tree::of(scratch.place()).at(Path::new("socket")),
            Some(&Node::Other)
        );
        assert_eq!(after.at(Path::new("absent")), None);
    }

    /// Verifies: roadmap M0.23. Technique: partition -- a secret in a
    /// file, in a nested one, in none. Oracle: specification.
    #[test]
    fn a_secret_is_found_in_every_file_that_holds_it_and_in_no_other() {
        let scratch = tempfile::tempdir().expect("a directory");
        let at = |name: &str| scratch.path().join(name);
        std::fs::create_dir(at("inner")).expect("made");
        std::fs::write(at("plain"), b"before the secret after").expect("written");
        std::fs::write(at("inner/also"), b"secret").expect("written");
        std::fs::write(at("other"), b"secre").expect("written");
        assert_eq!(
            holding(scratch.path(), b"secret"),
            [at("inner/also"), at("plain")]
        );
        assert_eq!(
            holding(scratch.path(), b"absent"),
            Vec::<std::path::PathBuf>::new()
        );
    }

    /// Verifies: roadmap M0.23. Technique: boundary -- the empty secret.
    /// Oracle: specification.
    #[test]
    #[should_panic(expected = "an empty secret is in every file")]
    fn an_empty_secret_is_refused() {
        let _ = holding(Path::new("/nonexistent"), b"");
    }

    /// Verifies: roadmap M0.23. Technique: state-transition. Oracle: the
    /// kernel's limit read back. Lowering it for this test's process is
    /// what every test that holds a secret does.
    #[test]
    fn a_process_whose_cores_are_refused_reads_its_limit_back_at_nought() {
        let limit = cores_refused();
        assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
    }
}
