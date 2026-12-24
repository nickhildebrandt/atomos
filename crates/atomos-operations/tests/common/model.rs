// SPDX-License-Identifier: Apache-2.0

//! A file system's durability, modelled: every change is made to what the
//! running system sees, and reaches what a power loss leaves only by a
//! sync -- `syncfs(2)` the whole, `fdatasync(2)` of a journal its file,
//! a folder's sync the names in it -- pessimistically, as `CrashMonkey`
//! models a crash (bounded black-box crash testing, OSDI 2018). Each
//! change is a step, and the model can be cut at any one of them: the
//! process dead from there on, every later call failing, as a `SIGKILL`
//! leaves it; or the session asked to stop there, or the person to
//! cancel. And any one call, a step or a look, can fail by itself, as a
//! disk that refuses one call does.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use atomos_operations::copying::Control;
use atomos_operations::journal::Identity;
use atomos_operations::storage::{Copied, Entry, Kind, Rename, Storage};

/// What the kernel answers a flag of `renameat2(2)` a file system does
/// not know: `EINVAL`.
const EINVAL: i32 = 22;

/// How many bytes the model copies a step: small, so that a file is cut
/// inside.
pub(crate) const CHUNK: usize = 3;

/// An item of the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Node {
    /// A file, its bytes.
    File(Vec<u8>, u32, u64),
    /// A folder.
    Folder(u32, u64),
    /// A symbolic link, its target.
    Link(PathBuf, u64),
}

impl Node {
    fn inode(&self) -> u64 {
        match self {
            Self::File(_, _, inode) | Self::Folder(_, inode) | Self::Link(_, inode) => *inode,
        }
    }
}

/// A tree: each path and its item.
pub(crate) type Tree = BTreeMap<PathBuf, Node>;

#[derive(Debug, Default)]
struct Inner {
    live: Tree,
    durable: Tree,
    steps: u64,
    cut: Option<u64>,
    stop: Option<(u64, Arc<Control>)>,
    put: Option<(u64, PathBuf, Node)>,
    dead: bool,
    inodes: u64,
    whole: bool,
    /// The calls made, steps and looks.
    calls: u64,
    /// The call that fails by itself.
    fail: Option<u64>,
    cancel: Option<(u64, Arc<Control>)>,
    /// Whether its renames refuse every flag, as NFS and 9p answer
    /// `renameat2(2)`'s: `EINVAL`.
    flags_refused: bool,
}

/// The model.
#[derive(Debug)]
pub(crate) struct Model(Mutex<Inner>);

fn crashed() -> io::Error {
    io::Error::other("the process is dead")
}

fn refused() -> io::Error {
    io::Error::other("the disk refused the call")
}

fn not_found() -> io::Error {
    io::Error::from(io::ErrorKind::NotFound)
}

impl Model {
    /// A model holding `tree` on its disk, one sync putting every file on
    /// the disk where `whole`.
    pub(crate) fn new(tree: &Tree, whole: bool) -> Self {
        let inodes = tree.values().map(Node::inode).max().unwrap_or(0);
        Self(Mutex::new(Inner {
            live: tree.clone(),
            durable: tree.clone(),
            inodes,
            whole,
            ..Inner::default()
        }))
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Cut at step `step`: the process dies there.
    pub(crate) fn cut_at(&self, step: u64) {
        self.inner().cut = Some(step);
    }

    /// The session asked to stop `control` at step `step`.
    pub(crate) fn stop_at(&self, step: u64, control: Arc<Control>) {
        self.inner().stop = Some((step, control));
    }

    /// The person's cancel of `control` at step `step`.
    pub(crate) fn cancel_at(&self, step: u64, control: Arc<Control>) {
        self.inner().cancel = Some((step, control));
    }

    /// Call `call`, a step or a look, failing by itself.
    pub(crate) fn fail_at(&self, call: u64) {
        self.inner().fail = Some(call);
    }

    /// How many calls were made.
    pub(crate) fn calls(&self) -> u64 {
        self.inner().calls
    }

    /// Another program's `node` put at `path` at step `step`, where
    /// nothing is there.
    pub(crate) fn put_at(&self, step: u64, path: PathBuf, node: Node) {
        self.inner().put = Some((step, path, node));
    }

    /// How many steps were taken.
    pub(crate) fn steps(&self) -> u64 {
        self.inner().steps
    }

    /// The process started again: after a power loss, with what was on
    /// the disk alone.
    pub(crate) fn restarted(&self, power_lost: bool) {
        let mut inner = self.inner();
        inner.dead = false;
        inner.cut = None;
        inner.stop = None;
        inner.cancel = None;
        inner.fail = None;
        if power_lost {
            inner.live = inner.durable.clone();
        }
    }

    /// A file system whose renames refuse every flag (`EINVAL`), as NFS
    /// and 9p answer `renameat2(2)`: an exchange is refused, and a folder
    /// takes a free name by the one move's fallback (`mkdirat(2)` and
    /// `rename(2)` over the empty one), which refuses a taken name as the
    /// flag does.
    pub(crate) fn refuses_flags(&self) {
        self.inner().flags_refused = true;
    }

    /// Another program's `node` put at `path` now, over what is there.
    pub(crate) fn placed(&self, path: PathBuf, node: Node) {
        self.inner().live.insert(path, node);
    }

    /// What the running system sees.
    pub(crate) fn live(&self) -> Tree {
        self.inner().live.clone()
    }

    /// One step: refused where the process is dead or dies here.
    fn step(&self) -> Result<std::sync::MutexGuard<'_, Inner>, io::Error> {
        let mut inner = self.inner();
        if inner.dead {
            return Err(crashed());
        }
        inner.calls += 1;
        if inner.fail == Some(inner.calls) {
            return Err(refused());
        }
        inner.steps += 1;
        if inner.cut == Some(inner.steps) {
            inner.dead = true;
            return Err(crashed());
        }
        if let Some((step, path, node)) = inner.put.clone()
            && step == inner.steps
            && !inner.live.contains_key(&path)
        {
            inner.live.insert(path, node);
        }
        if let Some((step, control)) = &inner.stop
            && *step == inner.steps
        {
            control.stop();
        }
        if let Some((step, control)) = &inner.cancel
            && *step == inner.steps
        {
            control.cancel();
        }
        Ok(inner)
    }

    /// A look, which is no step but fails where the process is dead.
    fn look(&self) -> Result<std::sync::MutexGuard<'_, Inner>, io::Error> {
        let mut inner = self.inner();
        if inner.dead {
            return Err(crashed());
        }
        inner.calls += 1;
        if inner.fail == Some(inner.calls) {
            return Err(refused());
        }
        Ok(inner)
    }
}

impl Inner {
    fn inode(&mut self) -> u64 {
        self.inodes += 1;
        self.inodes
    }

    /// Whether `path`'s folder is there, in `tree`.
    fn has_parent(tree: &Tree, path: &Path) -> bool {
        path.parent().is_none_or(|parent| {
            parent == Path::new("/") || matches!(tree.get(parent), Some(Node::Folder(..)))
        })
    }

    /// `path` and everything beneath it, taken out of `tree`.
    fn taken(tree: &mut Tree, path: &Path) -> Tree {
        let keys: Vec<PathBuf> = tree
            .keys()
            .filter(|key| key.starts_with(path))
            .cloned()
            .collect();
        keys.into_iter()
            .filter_map(|key| tree.remove(&key).map(|node| (key, node)))
            .collect()
    }

    /// `items`, taken from beneath `from`, put beneath `to`.
    fn put(tree: &mut Tree, items: Tree, from: &Path, to: &Path) {
        for (key, node) in items {
            let rest = key.strip_prefix(from).unwrap_or(&key).to_owned();
            let key = if rest.as_os_str().is_empty() {
                to.to_owned()
            } else {
                to.join(rest)
            };
            tree.insert(key, node);
        }
    }
}

impl Storage for Model {
    fn entry(&self, path: &Path) -> Result<Entry, io::Error> {
        let inner = self.look()?;
        let node = inner.live.get(path).ok_or_else(not_found)?;
        let (kind, permissions, size) = match node {
            Node::File(data, mode, _) => (Kind::File, *mode, data.len() as u64),
            Node::Folder(mode, _) => (Kind::Folder, *mode, 0),
            Node::Link(target, _) => (Kind::Link, 0o777, target.as_os_str().len() as u64),
        };
        Ok(Entry {
            kind,
            permissions,
            size,
            device: 1,
            inode: node.inode(),
            accessed: (1, 0),
            modified: (2, 0),
        })
    }

    fn identity(&self, path: &Path) -> Result<Identity, io::Error> {
        let entry = self.entry(path)?;
        Ok(Identity {
            filesystem: 1,
            inode: entry.inode,
            size: entry.size,
            seconds: 2,
            nanoseconds: 0,
        })
    }

    fn names(&self, path: &Path) -> Result<Vec<OsString>, io::Error> {
        let inner = self.look()?;
        if !matches!(inner.live.get(path), Some(Node::Folder(..))) && path != Path::new("/") {
            return Err(not_found());
        }
        // In an order of the model's own, never sorted.
        let mut names: Vec<OsString> = inner
            .live
            .keys()
            .filter(|key| key.parent() == Some(path))
            .filter_map(|key| key.file_name().map(ToOwned::to_owned))
            .collect();
        names.reverse();
        Ok(names)
    }

    fn make_file(&self, path: &Path) -> Result<Entry, io::Error> {
        {
            let mut inner = self.step()?;
            if inner.live.contains_key(path) {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists));
            }
            if !Inner::has_parent(&inner.live, path) {
                return Err(not_found());
            }
            let inode = inner.inode();
            inner
                .live
                .insert(path.to_owned(), Node::File(Vec::new(), 0o600, inode));
        }
        self.entry(path)
    }

    fn link_target(&self, path: &Path) -> Result<PathBuf, io::Error> {
        match self.look()?.live.get(path) {
            Some(Node::Link(target, _)) => Ok(target.clone()),
            _ => Err(not_found()),
        }
    }

    fn make_folder(&self, path: &Path) -> Result<(), io::Error> {
        let mut inner = self.step()?;
        if inner.live.contains_key(path) {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        if !Inner::has_parent(&inner.live, path) {
            return Err(not_found());
        }
        let inode = inner.inode();
        inner
            .live
            .insert(path.to_owned(), Node::Folder(0o700, inode));
        Ok(())
    }

    fn make_link(&self, target: &Path, path: &Path) -> Result<(), io::Error> {
        let mut inner = self.step()?;
        if inner.live.contains_key(path) {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        let inode = inner.inode();
        inner
            .live
            .insert(path.to_owned(), Node::Link(target.to_owned(), inode));
        Ok(())
    }

    fn copy_file(
        &self,
        from: &Path,
        to: &Path,
        offset: u64,
        copied: &mut dyn FnMut(u64) -> bool,
    ) -> Result<Copied, io::Error> {
        let data = {
            let mut inner = self.step()?;
            let Some(Node::File(data, ..)) = inner.live.get(from).cloned() else {
                return Err(not_found());
            };
            let at = usize::try_from(offset).expect("small");
            if at == 0 {
                Inner::taken(&mut inner.live, to);
                let inode = inner.inode();
                inner
                    .live
                    .insert(to.to_owned(), Node::File(Vec::new(), 0o600, inode));
            } else if let Some(Node::File(written, ..)) = inner.live.get_mut(to) {
                written.truncate(at);
            } else {
                return Err(not_found());
            }
            data
        };
        let mut at = usize::try_from(offset).expect("small");
        while at < data.len() {
            let end = (at + CHUNK).min(data.len());
            {
                let mut inner = self.step()?;
                let Some(Node::File(written, ..)) = inner.live.get_mut(to) else {
                    return Err(not_found());
                };
                written.extend_from_slice(&data[at..end]);
            }
            at = end;
            if !copied(at as u64) {
                return Ok(Copied::Stopped);
            }
        }
        Ok(Copied::Whole)
    }

    fn keep(&self, path: &Path, entry: &Entry) -> Result<(), io::Error> {
        let mut inner = self.step()?;
        match inner.live.get_mut(path) {
            Some(Node::File(_, mode, _) | Node::Folder(mode, _)) => *mode = entry.permissions,
            Some(Node::Link(..)) => {}
            None => return Err(not_found()),
        }
        Ok(())
    }

    fn rename(&self, from: &Path, to: &Path, how: Rename) -> Result<(), io::Error> {
        let mut inner = self.step()?;
        if !inner.live.contains_key(from) {
            return Err(not_found());
        }
        match how {
            Rename::Free if !matches!(inner.live.get(from), Some(Node::Folder(..))) => {
                return Err(io::Error::from(io::ErrorKind::InvalidInput));
            }
            Rename::Exchange if inner.flags_refused => {
                return Err(io::Error::from_raw_os_error(EINVAL));
            }
            Rename::Free => {
                if inner.live.contains_key(to) {
                    return Err(io::Error::from(io::ErrorKind::AlreadyExists));
                }
                let items = Inner::taken(&mut inner.live, from);
                Inner::put(&mut inner.live, items, from, to);
            }
            Rename::Over => {
                let items = Inner::taken(&mut inner.live, from);
                Inner::taken(&mut inner.live, to);
                Inner::put(&mut inner.live, items, from, to);
            }
            Rename::Exchange => {
                if !inner.live.contains_key(to) {
                    return Err(not_found());
                }
                let moving = Inner::taken(&mut inner.live, from);
                let replaced = Inner::taken(&mut inner.live, to);
                Inner::put(&mut inner.live, moving, from, to);
                Inner::put(&mut inner.live, replaced, to, from);
            }
        }
        Ok(())
    }

    fn remove(&self, path: &Path) -> Result<(), io::Error> {
        let mut inner = self.step()?;
        Inner::taken(&mut inner.live, path);
        Ok(())
    }

    fn sync(&self, _path: &Path) -> Result<(), io::Error> {
        let mut inner = self.step()?;
        inner.durable = inner.live.clone();
        Ok(())
    }

    fn syncs_whole(&self, _path: &Path) -> Result<bool, io::Error> {
        Ok(self.look()?.whole)
    }

    fn sync_file(&self, path: &Path) -> Result<(), io::Error> {
        let mut inner = self.step()?;
        let node = inner.live.get(path).cloned().ok_or_else(not_found)?;
        if inner.durable.contains_key(path) || Inner::has_parent(&inner.durable, path) {
            // Its data; its name only where a folder's sync put it there.
            if inner.durable.contains_key(path) {
                inner.durable.insert(path.to_owned(), node);
            }
        }
        Ok(())
    }

    fn append(&self, path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
        let mut inner = self.step()?;
        let Some(Node::File(data, ..)) = inner.live.get_mut(path) else {
            return Err(not_found());
        };
        data.extend_from_slice(bytes);
        let node = inner.live[path].clone();
        if inner.durable.contains_key(path) {
            inner.durable.insert(path.to_owned(), node);
        }
        Ok(())
    }
}

impl Model {
    /// The folders down to `path` made, and on the disk at once: what
    /// the service's place is before any work.
    pub(crate) fn make_folders(&self, path: &Path) -> Result<(), io::Error> {
        let mut inner = self.step()?;
        for folder in path
            .ancestors()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .skip(1)
        {
            if !inner.live.contains_key(folder) {
                let inode = inner.inode();
                inner
                    .live
                    .insert(folder.to_owned(), Node::Folder(0o700, inode));
            }
            let node = inner.live[folder].clone();
            inner.durable.insert(folder.to_owned(), node);
        }
        Ok(())
    }

    /// A file of `bytes` made at `path`, and on the disk at once: a
    /// journal as the service begins it.
    pub(crate) fn create(&self, path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
        let mut inner = self.step()?;
        if inner.live.contains_key(path) {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        if !Inner::has_parent(&inner.durable, path) {
            return Err(not_found());
        }
        let inode = inner.inode();
        let node = Node::File(bytes.to_vec(), 0o600, inode);
        inner.live.insert(path.to_owned(), node.clone());
        inner.durable.insert(path.to_owned(), node);
        Ok(())
    }

    /// What the file at `path` holds.
    pub(crate) fn read(&self, path: &Path) -> Result<Vec<u8>, io::Error> {
        match self.look()?.live.get(path) {
            Some(Node::File(data, ..)) => Ok(data.clone()),
            _ => Err(not_found()),
        }
    }

    /// The file at `path` cut to `length` bytes, as the service cuts a
    /// journal's torn end.
    pub(crate) fn truncate(&self, path: &Path, length: u64) -> Result<(), io::Error> {
        let mut inner = self.step()?;
        let Some(Node::File(data, ..)) = inner.live.get_mut(path) else {
            return Err(not_found());
        };
        data.truncate(usize::try_from(length).expect("small"));
        let node = inner.live[path].clone();
        if inner.durable.contains_key(path) {
            inner.durable.insert(path.to_owned(), node);
        }
        Ok(())
    }
}

/// The tree beneath `root` in `tree`, by paths relative to it, inodes
/// aside: what a copy of it must hold.
pub(crate) fn beneath(tree: &Tree, root: &Path) -> BTreeMap<PathBuf, Node> {
    tree.iter()
        .filter(|(key, _)| key.starts_with(root))
        .map(|(key, node)| {
            let node = match node {
                Node::File(data, mode, _) => Node::File(data.clone(), *mode, 0),
                Node::Folder(mode, _) => Node::Folder(*mode, 0),
                Node::Link(target, _) => Node::Link(target.clone(), 0),
            };
            (key.strip_prefix(root).unwrap_or(key).to_owned(), node)
        })
        .collect()
}
