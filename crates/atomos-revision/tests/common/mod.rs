// SPDX-License-Identifier: Apache-2.0

//! A Git repository written byte by byte as Git writes one -- loose objects,
//! packs and their indexes, the index, references -- so that every case of
//! a repository is one a test can make without running Git (§5d rule 33).
//! The pipeline holds the reader to Git itself, on this repository's own
//! checkout (`ci/run-all.sh`, `check_version_identity`).

#![expect(
    dead_code,
    reason = "every test binary compiles all of the writer and none uses all of it"
)]

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use atomos_revision::index::{Index, mode};
use atomos_revision::object::{Kind, Name, id};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use tempfile::TempDir;

/// The manifest every repository here tracks, as the crate's is tracked.
pub(crate) const MANIFEST: &str = "crate/Cargo.toml";

/// When every commit here was made: 2025-12-12T12:00:00Z.
pub(crate) const COMMITTED: i64 = 1_765_540_800;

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
}

impl Staged {
    /// A file of `bytes`.
    pub(crate) fn file(path: &str, bytes: &[u8]) -> Self {
        Self {
            path: path.to_owned(),
            mode: mode::FILE,
            bytes: bytes.to_vec(),
            stage: 0,
            extended: 0,
        }
    }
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
        let directory = tempfile::Builder::new()
            .prefix("repository-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory");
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

    /// The tree a commit of the index would hold.
    pub(crate) fn staged_tree(&self) -> Name {
        Index::read(&std::fs::read(self.git().join("index")).expect("the index"))
            .expect("an index")
            .tree()
            .expect("a tree")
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
        let commit = repository.commit(&repository.staged_tree());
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

/// An index of `version` holding `staged`, in the order given.
pub(crate) fn index(version: u32, staged: &[Staged]) -> Vec<u8> {
    let mut bytes = b"DIRC".to_vec();
    bytes.extend_from_slice(&version.to_be_bytes());
    bytes.extend_from_slice(&u32::try_from(staged.len()).expect("few").to_be_bytes());
    for entry in staged {
        let start = bytes.len();
        bytes.extend_from_slice(&[0; 24]);
        bytes.extend_from_slice(&entry.mode.to_be_bytes());
        bytes.extend_from_slice(&[0; 12]);
        let kind = if entry.mode == mode::COMMIT {
            Kind::Commit
        } else {
            Kind::Blob
        };
        bytes.extend_from_slice(&id(kind, &entry.bytes));
        let length = u16::try_from(entry.path.len().min(0xfff)).expect("short");
        let extended = if entry.extended == 0 { 0 } else { 0x4000 };
        bytes.extend_from_slice(&(length | entry.stage << 12 | extended).to_be_bytes());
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

/// An object of a pack, as it is stored there.
#[derive(Debug, Clone)]
pub(crate) enum Stored {
    /// An object of its own.
    Whole(Kind, Vec<u8>),
    /// A delta of the object stored `base` places before it, which makes
    /// `made` of it.
    Offset {
        /// How many objects of the pack before it its base is.
        base: usize,
        /// The delta.
        delta: Vec<u8>,
        /// What the delta makes, for its name.
        made: (Kind, Vec<u8>),
    },
    /// A delta of the object named `base`, which makes `made` of it.
    Reference {
        /// Its base's name.
        base: Name,
        /// The delta.
        delta: Vec<u8>,
        /// What the delta makes, for its name.
        made: (Kind, Vec<u8>),
    },
    /// Bytes laid as they are, named `name`: a header no reader takes.
    Raw {
        /// The name the index gives them.
        name: Name,
        /// The bytes.
        bytes: Vec<u8>,
    },
}

/// A delta that makes `made` of `base`: what they begin with copied, the
/// rest inserted.
pub(crate) fn delta(base: &[u8], made: &[u8]) -> Vec<u8> {
    let mut delta = Vec::new();
    for length in [base.len(), made.len()] {
        let mut left = length;
        loop {
            let byte = u8::try_from(left & 0x7f).expect("seven bits");
            left >>= 7;
            if left == 0 {
                delta.push(byte);
                break;
            }
            delta.push(byte | 0x80);
        }
    }
    let common = base
        .iter()
        .zip(made)
        .take_while(|(a, b)| a == b)
        .count()
        .min(0xffff);
    if common > 0 {
        delta.extend_from_slice(&[
            0xb0,
            u8::try_from(common & 0xff).expect("a byte"),
            u8::try_from(common >> 8).expect("a byte"),
        ]);
    }
    for chunk in made[common..].chunks(0x7f) {
        delta.push(u8::try_from(chunk.len()).expect("short"));
        delta.extend_from_slice(chunk);
    }
    delta
}

/// A pack of `stored`, and its index, written into `objects/pack` under
/// `name`: the names of what it holds, in its order.
pub(crate) fn pack(objects: &Path, name: &str, stored: &[Stored]) -> Vec<Name> {
    let mut bytes = b"PACK".to_vec();
    bytes.extend_from_slice(&2u32.to_be_bytes());
    bytes.extend_from_slice(&u32::try_from(stored.len()).expect("few").to_be_bytes());
    let mut offsets: Vec<u64> = Vec::new();
    let mut held: Vec<Name> = Vec::new();
    for object in stored {
        let offset = u64::try_from(bytes.len()).expect("short");
        let (number, data, named, after) = match object {
            Stored::Whole(kind, data) => {
                let number = match kind {
                    Kind::Commit => 1,
                    Kind::Tree => 2,
                    Kind::Blob => 3,
                    Kind::Tag => 4,
                };
                (number, data.clone(), id(*kind, data), Vec::new())
            }
            Stored::Offset { base, delta, made } => {
                let back = offset - offsets[offsets.len() - base];
                (6, delta.clone(), id(made.0, &made.1), offset_of(back))
            }
            Stored::Reference { base, delta, made } => {
                (7, delta.clone(), id(made.0, &made.1), base.to_vec())
            }
            Stored::Raw { name, bytes: raw } => {
                bytes.extend_from_slice(raw);
                offsets.push(offset);
                held.push(*name);
                continue;
            }
        };
        let mut size = data.len();
        let mut first = (number << 4) | u8::try_from(size & 0x0f).expect("four bits");
        size >>= 4;
        if size > 0 {
            first |= 0x80;
        }
        bytes.push(first);
        while size > 0 {
            let mut byte = u8::try_from(size & 0x7f).expect("seven bits");
            size >>= 7;
            if size > 0 {
                byte |= 0x80;
            }
            bytes.push(byte);
        }
        bytes.extend_from_slice(&after);
        bytes.extend_from_slice(&deflated(&data));
        offsets.push(offset);
        held.push(named);
    }
    let checksum = openssl::sha::sha1(&bytes);
    bytes.extend_from_slice(&checksum);
    let directory = objects.join("pack");
    std::fs::create_dir_all(&directory).expect("the packs' directory");
    std::fs::write(directory.join(format!("{name}.pack")), &bytes).expect("the pack");
    let mut sorted: Vec<(Name, u64)> = held.iter().copied().zip(offsets).collect();
    sorted.sort_unstable();
    sorted.dedup_by_key(|(name, _)| *name);
    let mut index = vec![0xff, b't', b'O', b'c', 0, 0, 0, 2];
    for first in 0..=255u8 {
        let below = sorted.iter().filter(|(name, _)| name[0] <= first).count();
        index.extend_from_slice(&u32::try_from(below).expect("few").to_be_bytes());
    }
    for (name, _) in &sorted {
        index.extend_from_slice(name);
    }
    for _ in &sorted {
        index.extend_from_slice(&[0; 4]);
    }
    for (_, offset) in &sorted {
        index.extend_from_slice(&u32::try_from(*offset).expect("small").to_be_bytes());
    }
    index.extend_from_slice(&checksum);
    let own = openssl::sha::sha1(&index);
    index.extend_from_slice(&own);
    std::fs::write(directory.join(format!("{name}.idx")), index).expect("the index");
    held
}

/// How far back a delta's base is, as Git writes it.
fn offset_of(back: u64) -> Vec<u8> {
    let mut left = back;
    let mut bytes = vec![u8::try_from(left & 0x7f).expect("seven bits")];
    left >>= 7;
    while left > 0 {
        left -= 1;
        bytes.push(0x80 | u8::try_from(left & 0x7f).expect("seven bits"));
        left >>= 7;
    }
    bytes.reverse();
    bytes
}
