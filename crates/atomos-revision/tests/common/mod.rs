// SPDX-License-Identifier: Apache-2.0

//! A Git repository written byte by byte as Git writes one -- loose objects,
//! trees, the index, references -- so that every case of a repository is one
//! a test can make without running Git (§5d rule 33), and none is made by
//! the gitoxide the crate reads it with. The oracle tests hold the reader to
//! repositories Git itself writes, and the pipeline to Git on this
//! repository's own checkout (`ci/run-all.sh`, `check_version_identity`).

use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::write::ZlibEncoder;
use tempfile::TempDir;

/// The manifest every repository here tracks, as the crate's is tracked.
pub(crate) const MANIFEST: &str = "crate/Cargo.toml";

/// When every commit here was made: 2025-12-12T12:00:00Z.
pub(crate) const COMMITTED: i64 = 1_765_540_800;

/// An object's name: its SHA-1.
pub(crate) type Name = [u8; 20];

/// The modes an index entry has, as Git writes them.
pub(crate) mod mode {
    /// A file.
    pub(crate) const FILE: u32 = 0o100_644;
    /// A file that may be executed.
    pub(crate) const EXECUTABLE: u32 = 0o100_755;
    /// A symbolic link.
    pub(crate) const LINK: u32 = 0o120_000;
    /// A submodule's commit.
    pub(crate) const COMMIT: u32 = 0o160_000;
    /// A directory, which only a sparse index holds.
    pub(crate) const DIRECTORY: u32 = 0o040_000;
}

/// The kind of an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A file's bytes, or a link's target.
    Blob,
    /// A directory.
    Tree,
    /// A commit.
    Commit,
}

impl Kind {
    /// The word an object's envelope says it with.
    fn word(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree => "tree",
            Self::Commit => "commit",
        }
    }
}

/// The name of the object `bytes` of `kind`.
pub(crate) fn id(kind: Kind, bytes: &[u8]) -> Name {
    openssl::sha::sha1(&envelope(kind, bytes))
}

/// One path of a repository's index and working tree.
#[derive(Debug, Clone)]
pub(crate) struct Staged {
    /// Its path.
    pub(crate) path: String,
    /// Its mode.
    pub(crate) mode: u32,
    /// What the index says it holds: its bytes, or a link's target.
    pub(crate) bytes: Vec<u8>,
    /// The stage, nought outside a conflict.
    pub(crate) stage: u16,
    /// The extended flags, `intent-to-add` and `skip-worktree`.
    pub(crate) extended: u16,
    /// The flags beside the stage and the name's length: `assume-valid`.
    pub(crate) flags: u16,
}

/// The flag `git update-index --assume-unchanged` sets.
pub(crate) const ASSUME_VALID: u16 = 0x8000;

impl Staged {
    /// A file of `bytes`.
    pub(crate) fn file(path: &str, bytes: &[u8]) -> Self {
        Self {
            path: path.to_owned(),
            mode: mode::FILE,
            bytes: bytes.to_vec(),
            stage: 0,
            extended: 0,
            flags: 0,
        }
    }
}

/// A directory of a test's own, removed when the test ends, named by
/// `prefix`: under Cargo's directory for the tests' files, as the reader
/// finds it -- by its canonical path. The reader resolves every directory it
/// searches, so a path it reports is canonical; where `target` is a link,
/// as a worktree whose build tree is on another disk has it, the directory
/// Cargo names is not, and a path built from it would never be the one
/// reported (stage 2 of fix/stage3-vm-2).
pub(crate) fn scratch(prefix: &str) -> TempDir {
    let tests = std::fs::canonicalize(env!("CARGO_TARGET_TMPDIR"))
        .expect("Cargo's directory for the tests' files, resolved");
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(tests)
        .expect("a directory")
}

/// A repository in a directory of its own.
#[derive(Debug)]
pub(crate) struct Repository {
    /// Its directory, the top of its working tree.
    pub(crate) directory: TempDir,
}

impl Repository {
    /// An empty repository: `HEAD` names `refs/heads/main`, which has no
    /// commit yet.
    pub(crate) fn new() -> Self {
        let directory = scratch("repository-");
        let repository = Self { directory };
        std::fs::create_dir_all(repository.git().join("objects/pack")).expect("objects");
        std::fs::create_dir_all(repository.git().join("refs/heads")).expect("references");
        repository.write(".git/HEAD", b"ref: refs/heads/main\n");
        repository
    }

    /// The top of its working tree.
    pub(crate) fn root(&self) -> &Path {
        self.directory.path()
    }

    /// Its own directory, `.git`.
    pub(crate) fn git(&self) -> PathBuf {
        self.root().join(".git")
    }

    /// The manifest it tracks.
    pub(crate) fn manifest(&self) -> PathBuf {
        self.root().join(MANIFEST)
    }

    /// `bytes` written at `path`, from the top of the working tree.
    pub(crate) fn write(&self, path: &str, bytes: &[u8]) {
        let at = self.root().join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("its directory");
        std::fs::write(at, bytes).expect("written");
    }

    /// The object `bytes` of `kind`, loose in `objects`.
    pub(crate) fn loose_in(objects: &Path, kind: Kind, bytes: &[u8]) -> Name {
        let name = id(kind, bytes);
        let hexadecimal = hex::encode(name);
        let directory = objects.join(&hexadecimal[..2]);
        std::fs::create_dir_all(&directory).expect("its directory");
        std::fs::write(
            directory.join(&hexadecimal[2..]),
            deflated(&envelope(kind, bytes)),
        )
        .expect("written");
        name
    }

    /// The object `bytes` of `kind`, loose in the repository.
    pub(crate) fn loose(&self, kind: Kind, bytes: &[u8]) -> Name {
        Self::loose_in(&self.git().join("objects"), kind, bytes)
    }

    /// The working tree and the index both holding `staged`, each file
    /// written as the index says it.
    pub(crate) fn check_out(&self, staged: &[Staged]) {
        for entry in staged {
            if entry.mode == mode::LINK {
                let at = self.root().join(&entry.path);
                std::fs::create_dir_all(at.parent().expect("a parent")).expect("its directory");
                std::os::unix::fs::symlink(
                    std::str::from_utf8(&entry.bytes).expect("a target"),
                    at,
                )
                .expect("a link");
            } else if entry.mode == mode::FILE || entry.mode == mode::EXECUTABLE {
                self.write(&entry.path, &entry.bytes);
                let permissions = if entry.mode == mode::EXECUTABLE {
                    0o755
                } else {
                    0o644
                };
                std::fs::set_permissions(
                    self.root().join(&entry.path),
                    std::fs::Permissions::from_mode(permissions),
                )
                .expect("its mode");
            }
        }
        self.stage(staged);
    }

    /// The index holding `staged`, and nothing written to the tree.
    pub(crate) fn stage(&self, staged: &[Staged]) {
        std::fs::write(self.git().join("index"), index(2, staged)).expect("the index");
    }

    /// The tree a commit of `staged` holds, its trees written loose.
    pub(crate) fn tree(&self, staged: &[Staged]) -> Name {
        self.subtree(staged, "")
    }

    /// The tree of what `staged` holds under `prefix`, a directory's path
    /// with its `/`, or nothing for the top.
    fn subtree(&self, staged: &[Staged], prefix: &str) -> Name {
        // Each name once, a directory's with the `/` Git sorts it by.
        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        for entry in staged.iter().filter(|entry| entry.path.starts_with(prefix)) {
            let rest = &entry.path[prefix.len()..];
            let (key, written) = if let Some((directory, _)) = rest.split_once('/') {
                let key = format!("{directory}/");
                if entries.iter().any(|(seen, _)| *seen == key) {
                    continue;
                }
                let name = self.subtree(staged, &format!("{prefix}{directory}/"));
                (
                    key,
                    [format!("40000 {directory}\0").into_bytes(), name.to_vec()].concat(),
                )
            } else {
                // A submodule's commit is another repository's; a file's
                // bytes are this one's, written as `git add` does.
                let name = if entry.mode == mode::COMMIT {
                    id(Kind::Commit, &entry.bytes)
                } else {
                    self.loose(Kind::Blob, &entry.bytes)
                };
                let head = format!("{:o} {rest}\0", entry.mode);
                (rest.to_owned(), [head.into_bytes(), name.to_vec()].concat())
            };
            entries.push((key, written));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let bytes: Vec<u8> = entries
            .into_iter()
            .flat_map(|(_, written)| written)
            .collect();
        self.loose(Kind::Tree, &bytes)
    }

    /// A commit of `tree`, made at [`COMMITTED`], loose.
    pub(crate) fn commit(&self, tree: &Name) -> Name {
        self.loose(Kind::Commit, &commit(tree, "the first"))
    }

    /// `main` naming `commit`, in its own file.
    pub(crate) fn branch(&self, commit: &Name) {
        self.write(
            ".git/refs/heads/main",
            format!("{}\n", hex::encode(commit)).as_bytes(),
        );
    }

    /// A repository checked out at a commit of `staged` and the manifest,
    /// clean: the commit loose and `main` in its own file.
    pub(crate) fn clean(staged: &[Staged]) -> (Self, Name) {
        let repository = Self::new();
        let mut all = vec![Staged::file(MANIFEST, b"[package]\n")];
        all.extend_from_slice(staged);
        all.sort_by(|a, b| a.path.cmp(&b.path));
        repository.check_out(&all);
        let commit = repository.commit(&repository.tree(&all));
        repository.branch(&commit);
        (repository, commit)
    }
}

/// A commit object of `tree`, made at [`COMMITTED`], with `message`.
pub(crate) fn commit(tree: &Name, message: &str) -> Vec<u8> {
    format!(
        "tree {}\nauthor A U Thor <author@example.com> {COMMITTED} +0100\ncommitter C O Mitter \
         <committer@example.com> {COMMITTED} +0100\n\n{message}\n",
        hex::encode(tree)
    )
    .into_bytes()
}

/// A loose object's envelope.
pub(crate) fn envelope(kind: Kind, bytes: &[u8]) -> Vec<u8> {
    let mut envelope = format!("{} {}\0", kind.word(), bytes.len()).into_bytes();
    envelope.extend_from_slice(bytes);
    envelope
}

/// `bytes`, deflated with zlib.
pub(crate) fn deflated(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).expect("deflated");
    encoder.finish().expect("deflated")
}

/// An index of `version` holding `staged`, in the order given, every
/// entry's record of its file's times and size nought.
pub(crate) fn index(version: u32, staged: &[Staged]) -> Vec<u8> {
    indexed(version, staged, None)
}

/// An index of version 2 holding `staged`, in the order given, each entry
/// recording its file under `root` as Git records it: its times, device,
/// inode, owner and size.
pub(crate) fn recorded(root: &Path, staged: &[Staged]) -> Vec<u8> {
    indexed(2, staged, Some(root))
}

/// An index of `version` holding `staged`, each entry recording its file
/// under `root` where one is given.
fn indexed(version: u32, staged: &[Staged], root: Option<&Path>) -> Vec<u8> {
    let field = |value: i64| u32::try_from(value & 0xffff_ffff).expect("thirty-two bits");
    let mut bytes = b"DIRC".to_vec();
    bytes.extend_from_slice(&version.to_be_bytes());
    bytes.extend_from_slice(&u32::try_from(staged.len()).expect("few").to_be_bytes());
    for entry in staged {
        let start = bytes.len();
        let file =
            root.map(|root| std::fs::symlink_metadata(root.join(&entry.path)).expect("its file"));
        let times = file.as_ref().map_or([0; 6], |file| {
            [
                field(file.ctime()),
                field(file.ctime_nsec()),
                field(file.mtime()),
                field(file.mtime_nsec()),
                field(i64::try_from(file.dev()).expect("a device")),
                field(i64::try_from(file.ino()).expect("an inode")),
            ]
        });
        for value in times {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        bytes.extend_from_slice(&entry.mode.to_be_bytes());
        let owner = file.as_ref().map_or([0; 3], |file| {
            [
                file.uid(),
                file.gid(),
                field(i64::try_from(file.size()).expect("a size")),
            ]
        });
        for value in owner {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        let kind = if entry.mode == mode::COMMIT {
            Kind::Commit
        } else {
            Kind::Blob
        };
        bytes.extend_from_slice(&id(kind, &entry.bytes));
        let length = u16::try_from(entry.path.len().min(0xfff)).expect("short");
        let extended = if entry.extended == 0 { 0 } else { 0x4000 };
        bytes.extend_from_slice(
            &(length | entry.stage << 12 | extended | entry.flags).to_be_bytes(),
        );
        if entry.extended != 0 {
            bytes.extend_from_slice(&entry.extended.to_be_bytes());
        }
        bytes.extend_from_slice(entry.path.as_bytes());
        let padded = (bytes.len() - start + 8) / 8 * 8;
        bytes.resize(start + padded, 0);
    }
    let checksum = openssl::sha::sha1(&bytes);
    bytes.extend_from_slice(&checksum);
    bytes
}
