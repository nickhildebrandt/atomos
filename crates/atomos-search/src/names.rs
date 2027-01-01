// SPDX-License-Identifier: Apache-2.0

//! The names index: every name of a person's home, held in memory as the
//! tree of its directories, and searched by a scan of their foldings.
//!
//! A name is a node: its directory, its name as the file system has it,
//! whether it is a directory and what about it is known. The foldings of
//! the names ([`atomos_matching::folded`]) lie one after another in one
//! arena of bytes, each followed by a NUL and its node's number written in
//! five bytes of 0x80 to 0xBF -- bytes that continue a UTF-8 character
//! and never start one -- so that a term, which is UTF-8 and holds no NUL,
//! is found by one scan of the arena (`memchr`'s `memmem`, the way the
//! measurement of the central search's research found it: a millisecond
//! or two for a million names), can only be found inside one name's
//! folding, and leads to its node by the NUL after it. A name the folding
//! changes keeps its own bytes beside, for the result; one it leaves alone
//! is held once.
//!
//! A name renamed or removed leaves its folding in the arena, recognised as
//! gone where it is met; the arena is written anew once half of it is
//! gone. A directory knows its children in the order of their names and
//! its [`Identity`] -- its file system's identifier and its handle there,
//! as fanotify(7) names it -- by which a change the feed tells finds it.
//!
//! What is excluded is decided where a name is added ([`crate::exclusion`]):
//! a name excluded is not held at all, and a directory whose contents are
//! excluded -- tagged as a cache, or another file system's -- is held
//! without them.

use std::collections::BTreeMap;

use atomos_matching::{Candidate, Match, Pattern, Rank};
use atomos_syscall::fs::FileHandle;

/// A directory as fanotify(7) names it: its file system's identifier
/// (`fsid`, statfs(2)) and its handle there. A handle is unique within its
/// file system alone, and one index holds the home's file system and the
/// datasets beneath it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Identity {
    /// The file system's identifier.
    pub filesystem: [i32; 2],
    /// The directory's handle on it.
    pub handle: FileHandle,
}

/// A node's number: the place of a name in the index. The root, the home
/// itself, is [`ROOT`].
pub type Node = u32;

/// The home itself, which has no name.
pub const ROOT: Node = 0;

/// The longest name a file system holds, in bytes (`NAME_MAX`).
pub const LONGEST_NAME: usize = 255;

/// The most nodes an index holds: a node's number is written in five bytes
/// of six bits each.
pub const MOST_NODES: usize = 1 << 30;

/// What the index holds of a node beside its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A file, or anything that is no directory.
    File,
    /// A directory, its contents held.
    Directory,
    /// A directory whose contents are not held: tagged as a cache
    /// (`CACHEDIR.TAG`), or the mount point of another file system.
    Closed,
}

impl Kind {
    /// Whether a node of this kind is a directory.
    #[must_use]
    pub const fn is_directory(self) -> bool {
        matches!(self, Self::Directory | Self::Closed)
    }
}

/// One name of the index, as a search finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Its node.
    pub node: Node,
    /// Its path beneath the home, its names parted by `/`.
    pub path: Vec<u8>,
    /// What it is.
    pub kind: Kind,
    /// Whether it, or a directory it is in, is hidden: its name starts
    /// with a dot.
    pub hidden: bool,
    /// How its name matched.
    pub matched: Match,
}

/// A node of the arena's table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    /// The directory it is in; itself for the root.
    parent: Node,
    /// Where its folding starts in the arena.
    folded_at: u32,
    /// Where its own name starts in the written names, or [`SAME`] where
    /// the folding is the name.
    written_at: u32,
    /// Its directory's place in the table of directories, or [`SAME`].
    directory: u32,
    /// How long its folding is.
    folded_length: u16,
    /// How long its own name is, where it is written apart.
    written_length: u8,
    /// What it is; [`GONE`] for a free number.
    kind: u8,
}

/// No place: the name is its folding, or the node no directory.
const SAME: u32 = u32::MAX;

/// The kind of a free number.
const GONE: u8 = u8::MAX;

/// A directory of the index: its node, its children in the order of their
/// names, and its handle once known.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Directory {
    node: Node,
    children: Vec<Node>,
    handle: Option<Identity>,
}

/// The names index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Names {
    entries: Vec<Entry>,
    directories: Vec<Directory>,
    /// The foldings, each followed by a NUL and its node's number.
    arena: Vec<u8>,
    /// The names that are not their folding.
    written: Vec<u8>,
    /// The numbers free for another node, and the places in the table of
    /// directories.
    free: Vec<Node>,
    free_directories: Vec<u32>,
    /// The bytes of the arena and of the written names that no node uses.
    garbage: usize,
    /// Each known identity, and the directory's node it names.
    handles: BTreeMap<Identity, Node>,
    /// How many nodes are held, the root among them.
    held: usize,
    /// The most nodes, and the most bytes either arena, it holds:
    /// [`MOST_NODES`] and [`MOST_BYTES`] but in a test of a full index.
    pub(crate) most_nodes: usize,
    most_bytes: usize,
}

/// The most bytes either arena holds: their places are counted in 32 bits,
/// with room for one more name.
const MOST_BYTES: usize = u32::MAX as usize - (u16::MAX as usize + 1 + NUMBER);

/// The bytes of the arena a search's thread scans at least: below them
/// a thread costs more than it saves.
const PART: usize = 256 * 1024;

/// The most threads a search scans with.
const MOST_THREADS: usize = 8;

/// How many names a thread that scans finds between two askings whether
/// its search is given up: a few hundred microseconds of a search that
/// meets every name, a scan of a rare word asked once at its end.
pub const ASKED_EVERY: usize = 4096;

/// The bytes a node's number takes in the arena, after the NUL.
const NUMBER: usize = 5;

/// A node's number in five bytes that never start a UTF-8 character.
fn number_bytes(node: Node) -> [u8; NUMBER] {
    let mut bytes = [0x80; NUMBER];
    for (index, byte) in bytes.iter_mut().enumerate() {
        // Six bits a byte, the lowest first.
        let bits = (node >> (6 * index)) & 0x3F;
        *byte = 0x80 | u8::try_from(bits).unwrap_or(0);
    }
    bytes
}

/// The node's number five such bytes write.
fn number_of(bytes: &[u8]) -> Node {
    bytes.iter().enumerate().fold(0, |node, (index, byte)| {
        node | (Node::from(byte & 0x3F) << (6 * index))
    })
}

impl Default for Names {
    fn default() -> Self {
        Self::new()
    }
}

impl Names {
    /// An index of the home alone.
    #[must_use]
    pub fn new() -> Self {
        let mut names = Self {
            entries: Vec::new(),
            directories: Vec::new(),
            arena: Vec::new(),
            written: Vec::new(),
            free: Vec::new(),
            free_directories: Vec::new(),
            garbage: 0,
            handles: BTreeMap::new(),
            held: 1,
            most_nodes: MOST_NODES,
            most_bytes: MOST_BYTES,
        };
        names.entries.push(Entry {
            parent: ROOT,
            folded_at: 0,
            written_at: SAME,
            directory: 0,
            folded_length: 0,
            written_length: 0,
            kind: kind_byte(Kind::Directory),
        });
        names.directories.push(Directory {
            node: ROOT,
            children: Vec::new(),
            handle: None,
        });
        names
    }

    /// How many names are held, the home's own not counted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.held - 1
    }

    /// Whether no name is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.held == 1
    }

    /// The bytes the index takes in memory, its tables' and arenas'
    /// capacities counted, the map of handles by its entries.
    #[must_use]
    pub fn footprint(&self) -> usize {
        let handles: usize = self
            .handles
            .keys()
            .map(|identity| identity.handle.bytes().len() + std::mem::size_of::<Identity>() + 16)
            .sum();
        let children: usize = self
            .directories
            .iter()
            .map(|directory| directory.children.capacity() * 4)
            .sum();
        self.entries.capacity() * std::mem::size_of::<Entry>()
            + self.directories.capacity() * std::mem::size_of::<Directory>()
            + children
            + self.arena.capacity()
            + self.written.capacity()
            + (self.free.capacity() + self.free_directories.capacity()) * 4
            + handles
    }

    /// Whether `node` is a node held now.
    fn is_held(&self, node: Node) -> bool {
        self.entries
            .get(node as usize)
            .is_some_and(|entry| entry.kind != GONE)
    }

    /// What `node` is; none where it is not held.
    #[must_use]
    pub fn kind(&self, node: Node) -> Option<Kind> {
        self.entries
            .get(node as usize)
            .and_then(|entry| kind_of(entry.kind))
    }

    /// The directory `node` is in; none for the root or a node not held.
    #[must_use]
    pub fn parent(&self, node: Node) -> Option<Node> {
        (node != ROOT && self.is_held(node)).then(|| self.entries[node as usize].parent)
    }

    /// The name of `node` as the file system has it; empty for the root.
    #[must_use]
    pub fn name(&self, node: Node) -> &[u8] {
        let Some(entry) = self
            .entries
            .get(node as usize)
            .filter(|entry| entry.kind != GONE)
        else {
            return &[];
        };
        if entry.written_at == SAME {
            let at = entry.folded_at as usize;
            &self.arena[at..at + usize::from(entry.folded_length)]
        } else {
            let at = entry.written_at as usize;
            &self.written[at..at + usize::from(entry.written_length)]
        }
    }

    /// The path of `node` beneath the home, its names parted by `/`; empty
    /// for the root.
    #[must_use]
    pub fn path(&self, node: Node) -> Vec<u8> {
        let mut nodes = Vec::new();
        let mut at = node;
        while at != ROOT && self.is_held(at) {
            nodes.push(at);
            at = self.entries[at as usize].parent;
        }
        let mut path = Vec::new();
        for node in nodes.into_iter().rev() {
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(self.name(node));
        }
        path
    }

    /// The children of the directory `node`, in the order of their names;
    /// none for a node that is no directory held.
    #[must_use]
    pub fn children(&self, node: Node) -> &[Node] {
        self.directory_of(node)
            .map_or(&[], |directory| &self.directories[directory].children)
    }

    /// The directory table's place of `node`.
    fn directory_of(&self, node: Node) -> Option<usize> {
        let entry = self.entries.get(node as usize)?;
        (entry.kind != GONE && entry.directory != SAME).then_some(entry.directory as usize)
    }

    /// The child of the directory `parent` named `name`.
    #[must_use]
    pub fn child(&self, parent: Node, name: &[u8]) -> Option<Node> {
        let children = self.children(parent);
        children
            .binary_search_by(|&child| self.name(child).cmp(name))
            .ok()
            .map(|found| children[found])
    }

    /// The node at `path` beneath the home, its names parted by `/`: the
    /// root for the empty path; none where a part of it is not held.
    #[must_use]
    pub fn at_path(&self, path: &[u8]) -> Option<Node> {
        if path.is_empty() {
            return Some(ROOT);
        }
        path.split(|&byte| byte == b'/')
            .try_fold(ROOT, |parent, name| self.child(parent, name))
    }

    /// The directory an identity names, where it is known.
    #[must_use]
    pub fn by_handle(&self, handle: &Identity) -> Option<Node> {
        self.handles.get(handle).copied()
    }

    /// The handle known as the directory `node`'s: none before it was
    /// listed, or for a node that is no directory held.
    #[must_use]
    pub fn handle_of(&self, node: Node) -> Option<&Identity> {
        self.directory_of(node)
            .and_then(|directory| self.directories[directory].handle.as_ref())
    }

    /// `handle` known as the directory `node`'s; nothing for a node that is
    /// no directory held. A handle another directory had is that one's no
    /// more.
    pub fn set_handle(&mut self, node: Node, handle: Identity) {
        let Some(directory) = self.directory_of(node) else {
            return;
        };
        if let Some(old) = self.directories[directory].handle.take() {
            self.handles.remove(&old);
        }
        if let Some(other) = self.handles.insert(handle.clone(), node)
            && other != node
            && let Some(theirs) = self.directory_of(other)
        {
            self.directories[theirs].handle = None;
        }
        self.directories[directory].handle = Some(handle);
    }

    /// The name `name` held in the directory `parent` as `kind`: added, or,
    /// where the directory holds it, made that kind -- a directory that
    /// becomes a file or closed loses its contents. None where `parent` is
    /// no directory whose contents are held, or the name is none a file
    /// system holds (empty, `.` or `..`, longer than [`LONGEST_NAME`], or
    /// with a `/` or a NUL), or the index is full: [`MOST_NODES`], or
    /// arenas of 4 GiB.
    pub fn insert(&mut self, parent: Node, name: &[u8], kind: Kind) -> Option<Node> {
        if !is_name(name) || self.kind(parent) != Some(Kind::Directory) {
            return None;
        }
        if let Some(existing) = self.child(parent, name) {
            self.change_kind(existing, kind);
            return Some(existing);
        }
        if self.held >= self.most_nodes || !self.has_room() {
            return None;
        }
        let node = self.allocate(parent, name, kind);
        self.attach(parent, node);
        Some(node)
    }

    /// `node` made `kind`, its contents removed where it no longer holds
    /// them -- a directory closed, a closed one opened to be walked again;
    /// nothing for the root, which is always a directory held.
    pub fn set_kind(&mut self, node: Node, kind: Kind) {
        if node != ROOT {
            self.change_kind(node, kind);
            self.compact_if_wasteful();
        }
    }

    /// `node` made `kind`, its contents removed where it no longer holds
    /// them.
    fn change_kind(&mut self, node: Node, kind: Kind) {
        let Some(was) = self.kind(node) else {
            return;
        };
        if was == kind {
            return;
        }
        if was == Kind::Directory {
            self.clear(node);
        }
        match (was.is_directory(), kind.is_directory()) {
            (false, true) => {
                let directory = self.new_directory(node);
                self.entries[node as usize].directory = directory;
            }
            (true, false) => self.drop_directory(node),
            _ => {}
        }
        self.entries[node as usize].kind = kind_byte(kind);
    }

    /// A number for a new node, its name written into the arenas; not yet
    /// a child of its directory.
    fn allocate(&mut self, parent: Node, name: &[u8], kind: Kind) -> Node {
        let node = self.free.pop().unwrap_or_else(|| {
            self.entries.push(Entry {
                parent,
                folded_at: 0,
                written_at: SAME,
                directory: SAME,
                folded_length: 0,
                written_length: 0,
                kind: GONE,
            });
            Node::try_from(self.entries.len() - 1).unwrap_or(Node::MAX)
        });
        let (folded_at, folded_length, written_at, written_length) = self.write_name(node, name);
        let directory = if kind.is_directory() {
            self.new_directory(node)
        } else {
            SAME
        };
        self.entries[node as usize] = Entry {
            parent,
            folded_at,
            written_at,
            directory,
            folded_length,
            written_length,
            kind: kind_byte(kind),
        };
        self.held += 1;
        node
    }

    /// `name`'s folding and, where it differs, the name itself, written for
    /// `node`: where each starts and how long it is.
    fn write_name(&mut self, node: Node, name: &[u8]) -> (u32, u16, u32, u8) {
        let text = String::from_utf8_lossy(name);
        // A character folds to at most eighteen (U+FDFA's compatibility
        // form), of at most four bytes each: a name of 255 bytes to under
        // 6200, which a length of 16 bits holds.
        let folded = atomos_matching::folded(&text).into_bytes();
        let folded_at = u32::try_from(self.arena.len()).unwrap_or(u32::MAX);
        self.arena.extend_from_slice(&folded);
        self.arena.push(0);
        self.arena.extend_from_slice(&number_bytes(node));
        let folded_length = u16::try_from(folded.len()).unwrap_or(u16::MAX);
        if folded == name {
            return (folded_at, folded_length, SAME, 0);
        }
        let written_at = u32::try_from(self.written.len()).unwrap_or(u32::MAX);
        self.written.extend_from_slice(name);
        (
            folded_at,
            folded_length,
            written_at,
            u8::try_from(name.len()).unwrap_or(u8::MAX),
        )
    }

    /// A new place in the table of directories, for `node`.
    fn new_directory(&mut self, node: Node) -> u32 {
        let directory = Directory {
            node,
            children: Vec::new(),
            handle: None,
        };
        if let Some(free) = self.free_directories.pop() {
            self.directories[free as usize] = directory;
            free
        } else {
            self.directories.push(directory);
            u32::try_from(self.directories.len() - 1).unwrap_or(SAME)
        }
    }

    /// The directory of `node` given up: its handle forgotten, its place
    /// free.
    fn drop_directory(&mut self, node: Node) {
        let Some(directory) = self.directory_of(node) else {
            return;
        };
        if let Some(handle) = self.directories[directory].handle.take() {
            self.handles.remove(&handle);
        }
        self.directories[directory].children = Vec::new();
        self.free_directories
            .push(u32::try_from(directory).unwrap_or(SAME));
        self.entries[node as usize].directory = SAME;
    }

    /// `node` put among the children of `parent`, in its name's place.
    fn attach(&mut self, parent: Node, node: Node) {
        // Every caller has made sure `parent` is a directory held.
        let directory = self.directory_of(parent).unwrap_or_default();
        let name = self.name(node).to_vec();
        let place = self.directories[directory]
            .children
            .binary_search_by(|&child| self.name(child).cmp(&name))
            .unwrap_or_else(|place| place);
        self.directories[directory].children.insert(place, node);
        self.entries[node as usize].parent = parent;
    }

    /// `node` taken from among the children of its directory: found by
    /// its name, as the children are in the order of their names, and
    /// taken out of its place. One name moved, as a rename moves it; the
    /// names a directory loses together are taken out in one pass
    /// ([`Self::remove_all`]).
    fn detach(&mut self, node: Node) {
        let parent = self.entries[node as usize].parent;
        let directory = self.directory_of(parent).unwrap_or_default();
        let name = self.name(node);
        // A node held is among its directory's children under its name,
        // which is no other child's: found, taken out; the removed node
        // is the caller's already.
        let found = self.directories[directory]
            .children
            .binary_search_by(|&child| self.name(child).cmp(name));
        let _ = found.map(|place| self.directories[directory].children.remove(place));
    }

    /// The name `name` removed from the directory `parent`, with all it
    /// holds; whether it was there.
    pub fn remove(&mut self, parent: Node, name: &[u8]) -> bool {
        self.remove_all(parent, &[name]) == 1
    }

    /// The names `names` removed from the directory `parent`, with all
    /// they hold; how many of them were there. Each is found by a search
    /// of the children, and all of them are taken out of the children in
    /// one pass -- so that a directory emptied by a mass deletion, whose
    /// names the events of one reading tell together, costs a search per
    /// name and one pass, never a move of the places after each name.
    pub fn remove_all<N: AsRef<[u8]>>(&mut self, parent: Node, names: &[N]) -> usize {
        let mut gone: Vec<Node> = names
            .iter()
            .filter_map(|name| self.child(parent, name.as_ref()))
            .collect();
        gone.sort_unstable();
        gone.dedup();
        // A child found makes `parent` a directory held.
        let Some(directory) = self.directory_of(parent).filter(|_| !gone.is_empty()) else {
            return 0;
        };
        self.directories[directory]
            .children
            .retain(|child| gone.binary_search(child).is_err());
        for &node in &gone {
            self.remove_node(node);
        }
        self.compact_if_wasteful();
        gone.len()
    }

    /// `node` and all it holds removed, already taken from its directory's
    /// children.
    fn remove_node(&mut self, node: Node) {
        let mut stack = vec![node];
        while let Some(node) = stack.pop() {
            stack.extend_from_slice(self.children(node));
            self.drop_directory(node);
            let entry = self.entries[node as usize];
            self.garbage += usize::from(entry.folded_length) + 1 + NUMBER;
            if entry.written_at != SAME {
                self.garbage += usize::from(entry.written_length);
            }
            self.entries[node as usize].kind = GONE;
            self.free.push(node);
            self.held -= 1;
        }
    }

    /// The name `from` of the directory `old` renamed to `to` in the
    /// directory `new`, a name `to` held there removed first; the node
    /// moved, or none where `from` is not held, the move is none a file
    /// system makes -- into a directory not held, into itself or over a
    /// directory it is in -- or the index is full.
    pub fn rename(&mut self, old: Node, from: &[u8], new: Node, to: &[u8]) -> Option<Node> {
        let node = self.child(old, from)?;
        if !is_name(to) || self.kind(new) != Some(Kind::Directory) {
            return None;
        }
        // A directory never moves beneath itself.
        if self.is_within(new, node) {
            return None;
        }
        if old == new && from == to {
            return Some(node);
        }
        if !self.has_room() {
            return None;
        }
        if let Some(replaced) = self.child(new, to) {
            // Nor over a directory it is in, which holds it.
            if self.is_within(node, replaced) {
                return None;
            }
            self.detach(replaced);
            self.remove_node(replaced);
        }
        self.detach(node);
        let entry = self.entries[node as usize];
        self.garbage += usize::from(entry.folded_length) + 1 + NUMBER;
        if entry.written_at != SAME {
            self.garbage += usize::from(entry.written_length);
        }
        let (folded_at, folded_length, written_at, written_length) = self.write_name(node, to);
        let entry = &mut self.entries[node as usize];
        entry.folded_at = folded_at;
        entry.folded_length = folded_length;
        entry.written_at = written_at;
        entry.written_length = written_length;
        self.attach(new, node);
        self.compact_if_wasteful();
        Some(node)
    }

    /// Whether `node` is `ancestor` or lies beneath it.
    fn is_within(&self, node: Node, ancestor: Node) -> bool {
        let mut at = node;
        loop {
            if at == ancestor {
                return true;
            }
            if at == ROOT {
                return false;
            }
            at = self.entries[at as usize].parent;
        }
    }

    /// Whether the arenas hold another name.
    fn has_room(&self) -> bool {
        self.arena.len() <= self.most_bytes && self.written.len() <= self.most_bytes
    }

    /// The contents of the directory `node` removed, the directory kept:
    /// for a directory about to be walked again, or closed.
    pub fn clear(&mut self, node: Node) {
        let children = self.directory_of(node).map_or_else(Vec::new, |directory| {
            std::mem::take(&mut self.directories[directory].children)
        });
        for child in children {
            self.remove_node(child);
        }
        self.compact_if_wasteful();
    }

    /// The arenas written anew where more than half of them is gone.
    fn compact_if_wasteful(&mut self) {
        if self.garbage * 2 > self.arena.len() + self.written.len() && self.garbage > 4096 {
            self.compact();
        }
    }

    /// The arenas written anew with the held names alone.
    pub fn compact(&mut self) {
        let mut arena = Vec::with_capacity(self.arena.len() - self.garbage.min(self.arena.len()));
        let mut written = Vec::new();
        for (node, entry) in self.entries.iter_mut().enumerate() {
            if entry.kind == GONE || node == ROOT as usize {
                continue;
            }
            let at = entry.folded_at as usize;
            let folded = &self.arena[at..at + usize::from(entry.folded_length)];
            entry.folded_at = u32::try_from(arena.len()).unwrap_or(u32::MAX);
            arena.extend_from_slice(folded);
            arena.push(0);
            arena.extend_from_slice(&number_bytes(Node::try_from(node).unwrap_or(Node::MAX)));
            if entry.written_at != SAME {
                let at = entry.written_at as usize;
                let name = &self.written[at..at + usize::from(entry.written_length)];
                entry.written_at = u32::try_from(written.len()).unwrap_or(u32::MAX);
                written.extend_from_slice(name);
            }
        }
        self.arena = arena;
        self.written = written;
        self.garbage = 0;
    }

    /// The names whose foldings contain every term of `pattern`, best
    /// first: those not hidden before those hidden, then by how they
    /// matched ([`Rank`]), then the shallower, then by path -- at most
    /// `limit` of them.
    #[must_use]
    pub fn search(&self, pattern: &Pattern, limit: usize) -> Vec<Hit> {
        self.search_until(pattern, limit, &|| false)
            .unwrap_or_default()
    }

    /// [`Names::search`], given up as soon as `stale` says so -- asked
    /// every [`ASKED_EVERY`] names found by each thread that scans, and
    /// once the scan is done: none where it was given up. A search the
    /// person typed over is not finished for nothing (roadmap M22.48).
    #[must_use]
    pub fn search_until(
        &self,
        pattern: &Pattern,
        limit: usize,
        stale: &(dyn Fn() -> bool + Sync),
    ) -> Option<Vec<Hit>> {
        self.search_within(pattern, Within::Whole, limit, stale)
    }

    /// [`Names::search_until`] within `within`: the whole index, or the
    /// names beneath one directory -- hidden, depth and the names left
    /// out by what is hidden reckoned from that directory down.
    #[must_use]
    pub fn search_within(
        &self,
        pattern: &Pattern,
        within: Within,
        limit: usize,
        stale: &(dyn Fn() -> bool + Sync),
    ) -> Option<Vec<Hit>> {
        let threads = std::thread::available_parallelism().map_or(1, usize::from);
        self.searched(pattern, within, limit, threads.min(MOST_THREADS), stale)
    }

    /// [`Names::search_within`] with at most `threads` threads.
    fn searched(
        &self,
        pattern: &Pattern,
        within: Within,
        limit: usize,
        threads: usize,
        stale: &(dyn Fn() -> bool + Sync),
    ) -> Option<Vec<Hit>> {
        let terms: Vec<String> = pattern.terms().collect();
        // The longest term is scanned for: the rarest, as a rule. (A
        // pattern has one term at least.)
        let scanned = terms
            .iter()
            .max_by_key(|term| term.len())
            .map_or("", String::as_str);
        let finder = memchr::memmem::Finder::new(scanned.as_bytes());
        // The arena is scanned in parts at once, each from a record's start
        // to another's.
        let parts = (self.arena.len() / PART).min(threads).max(1);
        let mut starts: Vec<usize> = (0..parts)
            .map(|part| self.record_start(part * self.arena.len() / parts))
            .collect();
        starts.push(self.arena.len());
        // Each part's names into a place of its own; a thread's panic is
        // the scope's, once every thread has ended.
        let mut scans: Vec<Option<Vec<(Ranking, Node)>>> = vec![None; parts];
        std::thread::scope(|scope| {
            for (scan, bounds) in scans.iter_mut().zip(starts.windows(2)) {
                let (from, to) = (bounds[0], bounds[1]);
                let finder = &finder;
                scope.spawn(move || {
                    *scan = self.scanned(pattern, within, finder, (from, to), stale);
                });
            }
        });
        let mut found = Vec::new();
        for scan in scans {
            found.extend(scan?);
        }
        if stale() {
            return None;
        }
        if limit == 0 {
            return Some(Vec::new());
        }
        // The best `limit` by their ranking alone, and every one that ranks
        // as the last of them does; then those in order, ties by path, so
        // that what is shown is the same whatever order the index holds
        // its nodes in.
        if found.len() > limit {
            found.select_nth_unstable_by(limit - 1, |one, other| one.0.cmp(&other.0));
            let boundary = found[limit - 1].0;
            found.retain(|(ranking, _)| *ranking <= boundary);
        }
        let mut found: Vec<(Ranking, Vec<u8>, Node)> = found
            .into_iter()
            .map(|(ranking, node)| (ranking, self.path(node), node))
            .collect();
        found.sort_by(|one, other| one.0.cmp(&other.0).then_with(|| one.1.cmp(&other.1)));
        found.truncate(limit);
        // What is shown is matched whole, its parts to highlight with it.
        let hits = found
            .into_iter()
            .filter_map(|(ranking, path, node)| {
                let name = String::from_utf8_lossy(self.name(node));
                Some(Hit {
                    node,
                    path,
                    kind: self.kind(node).unwrap_or(Kind::File),
                    hidden: ranking.hidden,
                    matched: pattern.contained(&Candidate::new(&name))?,
                })
            })
            .collect();
        Some(hits)
    }

    /// The names within `within` whose records lie in the arena's bytes
    /// from `from` to `to` and contain every term of `pattern`, each where
    /// `finder` finds its longest, with how they rank; none where `stale`
    /// said, asked every [`ASKED_EVERY`] names found, that the search is
    /// given up.
    fn scanned(
        &self,
        pattern: &Pattern,
        within: Within,
        finder: &memchr::memmem::Finder<'_>,
        (from, to): (usize, usize),
        stale: &(dyn Fn() -> bool + Sync),
    ) -> Option<Vec<(Ranking, Node)>> {
        let mut found = Vec::new();
        let mut at = from;
        let mut met = 0_usize;
        while let Some(place) = finder.find(&self.arena[at..to]) {
            met += 1;
            if met.is_multiple_of(ASKED_EVERY) && stale() {
                return None;
            }
            let (next, node) = self.record_at(at + place);
            // The rest of the name is passed over: it is found once.
            at = next.min(to);
            let Some(node) = node else {
                continue;
            };
            let name = String::from_utf8_lossy(self.name(node));
            if let Some(rank) = pattern.contained_rank(&name)
                && let Some(ranking) = self.ranking(node, rank, within)
            {
                found.push((ranking, node));
            }
        }
        Some(found)
    }

    /// Where the record that holds the arena's byte `at` ends, the next
    /// one starting; and its node, where its folding is the one the node
    /// has now: none for one renamed or removed.
    fn record_at(&self, at: usize) -> (usize, Option<Node>) {
        let end = memchr::memchr(0, &self.arena[at..]).map_or(self.arena.len(), |nul| at + nul);
        let next = end + 1 + NUMBER;
        let node = self
            .arena
            .get(end + 1..next)
            .map(number_of)
            .filter(|&node| {
                self.entries.get(node as usize).is_some_and(|entry| {
                    entry.kind != GONE
                        && node != ROOT
                        && entry.folded_at as usize + usize::from(entry.folded_length) == end
                })
            });
        (next, node)
    }

    /// The start of the first record at or after the arena's byte `at`.
    fn record_start(&self, at: usize) -> usize {
        if at == 0 {
            return 0;
        }
        // The record before `at` ends at its NUL and number.
        let (next, _) = self.record_at(at - 1);
        next.min(self.arena.len())
    }

    /// How a matched node ranks, the lesser first: none where it lies
    /// outside `within`, or is hidden beneath its directory where hidden
    /// names are not wanted there.
    fn ranking(&self, node: Node, rank: Rank, within: Within) -> Option<Ranking> {
        let (hidden, depth) = self.placed(node, within)?;
        Some(Ranking {
            hidden,
            rank: std::cmp::Reverse(rank),
            depth,
        })
    }

    /// The directories held closed -- each without its contents, as
    /// decision 0205's point 4 leaves them out, or a mount the walk does
    /// not enter -- beneath `within`'s directory, hidden ones only where it
    /// wants them, by their paths in order: what a search of the names
    /// beneath it has not searched.
    #[must_use]
    pub fn closed_within(&self, within: Within) -> Vec<Vec<u8>> {
        let mut closed: Vec<Vec<u8>> = (0..self.entries.len())
            .filter_map(|node| Node::try_from(node).ok())
            .filter(|&node| self.kind(node) == Some(Kind::Closed))
            .filter(|&node| self.placed(node, within).is_some())
            .map(|node| self.path(node))
            .collect();
        closed.sort_unstable();
        closed
    }

    /// Whether `node` is a name the index leaves out
    /// ([`crate::exclusion`]), held without what lies beneath it.
    #[must_use]
    pub fn is_left_out(&self, node: Node) -> bool {
        self.parent(node)
            .is_some_and(|parent| crate::exclusion::excluded(self, parent, self.name(node)))
    }

    /// Whether `node` is hidden beneath `within`'s directory, and how deep
    /// it lies there: none where it lies outside, is the directory itself,
    /// or is hidden where hidden names are not wanted.
    fn placed(&self, node: Node, within: Within) -> Option<(bool, u32)> {
        let top = match within {
            // A name left out is held for its searcher to walk, never
            // shown by the shell's search (decision 0205, point 4).
            Within::Whole if self.is_left_out(node) => return None,
            Within::Whole => ROOT,
            Within::Beneath { directory, .. } => directory,
        };
        let mut hidden = false;
        let mut depth = 0_u32;
        let mut at = node;
        while at != top {
            if at == ROOT {
                return None;
            }
            hidden |= self.name(at).first() == Some(&b'.');
            depth += 1;
            at = self.entries[at as usize].parent;
        }
        // The directory searched is no name beneath it.
        let unwanted = matches!(within, Within::Beneath { hidden: false, .. }) && hidden;
        if depth == 0 || unwanted {
            return None;
        }
        Some((hidden, depth))
    }

    /// Every node held but the root, its directory before it, children in
    /// the order of their names: the order an index is written in.
    pub fn in_order(&self) -> impl Iterator<Item = Node> + '_ {
        let mut stack: Vec<Node> = self.children(ROOT).iter().rev().copied().collect();
        std::iter::from_fn(move || {
            let node = stack.pop()?;
            stack.extend(self.children(node).iter().rev());
            Some(node)
        })
    }
}

/// Where a search looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Within {
    /// The whole index, hidden names among the rest.
    Whole,
    /// The names beneath a directory, not the directory itself.
    Beneath {
        /// The directory.
        directory: Node,
        /// Whether names hidden by a leading dot -- or within a directory
        /// so hidden -- beneath it are wanted.
        hidden: bool,
    },
}

/// How a node ranks in a search: not hidden first, then the better match,
/// then the shallower.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Ranking {
    hidden: bool,
    rank: std::cmp::Reverse<Rank>,
    depth: u32,
}

/// The byte a kind is kept as.
const fn kind_byte(kind: Kind) -> u8 {
    match kind {
        Kind::File => 0,
        Kind::Directory => 1,
        Kind::Closed => 2,
    }
}

/// The kind a byte keeps; none for a free number.
const fn kind_of(byte: u8) -> Option<Kind> {
    match byte {
        0 => Some(Kind::File),
        1 => Some(Kind::Directory),
        2 => Some(Kind::Closed),
        _ => None,
    }
}

/// Whether `name` is one a directory can hold: not empty, `.` or `..`, at
/// most [`LONGEST_NAME`] bytes, with no `/` and no NUL.
#[must_use]
pub fn is_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= LONGEST_NAME
        && name != b"."
        && name != b".."
        && !name.contains(&b'/')
        && !name.contains(&0)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_matching::Pattern;
    use atomos_syscall::fs::FileHandle;
    use proptest::prelude::{Just, Strategy, prop, prop_oneof, proptest};

    use super::{
        ASKED_EVERY, Identity, Kind, LONGEST_NAME, MOST_NODES, MOST_THREADS, Names, Node, PART,
        ROOT, Within, is_name, number_bytes, number_of,
    };

    /// Every path the index holds, with its kind.
    fn paths(names: &Names) -> Vec<(String, Kind)> {
        names
            .in_order()
            .map(|node| {
                let path = String::from_utf8_lossy(&names.path(node)).into_owned();
                (path, names.kind(node).expect("held"))
            })
            .collect()
    }

    /// What `typed` finds, as paths.
    fn found(names: &Names, typed: &str, limit: usize) -> Vec<String> {
        let pattern = Pattern::new(typed).expect("a pattern");
        names
            .search(&pattern, limit)
            .into_iter()
            .map(|hit| String::from_utf8_lossy(&hit.path).into_owned())
            .collect()
    }

    fn handle(byte: u8) -> Identity {
        Identity {
            filesystem: [1, 1],
            handle: FileHandle::new(1, &[byte; 8]).expect("a handle"),
        }
    }

    #[test]
    fn a_node_s_number_is_written_in_bytes_that_continue_a_character() {
        for node in [
            0,
            1,
            63,
            64,
            4095,
            1 << 20,
            Node::try_from(MOST_NODES - 1).expect("fits"),
        ] {
            let bytes = number_bytes(node);
            assert!(
                bytes.iter().all(|byte| (0x80..=0xBF).contains(byte)),
                "{node}"
            );
            assert_eq!(number_of(&bytes), node);
        }
    }

    #[test]
    fn one_handle_on_two_file_systems_names_two_directories() {
        // A handle is unique on its own file system alone: two of ZFS's
        // datasets, each numbering its objects from its own start, may
        // give two directories the same one. The file system's identifier
        // tells them apart.
        let mut names = Names::new();
        let home = names.insert(ROOT, b"home", Kind::Directory).expect("held");
        let dataset = names
            .insert(ROOT, b"dataset", Kind::Directory)
            .expect("held");
        let on = |filesystem: [i32; 2]| Identity {
            filesystem,
            handle: FileHandle::new(1, &[2; 8]).expect("a handle"),
        };
        names.set_handle(home, on([1, 0]));
        names.set_handle(dataset, on([2, 0]));
        assert_eq!(names.by_handle(&on([1, 0])), Some(home));
        assert_eq!(names.by_handle(&on([2, 0])), Some(dataset));
        assert_eq!(names.handle_of(home), Some(&on([1, 0])));
        assert_eq!(names.by_handle(&on([3, 0])), None);
    }

    #[test]
    fn names_are_held_in_a_tree_each_directory_s_children_in_order() {
        let mut names = Names::default();
        assert!(names.is_empty());
        let documents = names
            .insert(ROOT, b"Documents", Kind::Directory)
            .expect("held");
        let report = names
            .insert(documents, "R\u{e9}sum\u{e9}.odt".as_bytes(), Kind::File)
            .expect("held");
        names
            .insert(documents, b"Alpha.txt", Kind::File)
            .expect("held");
        names.insert(ROOT, b".bashrc", Kind::File).expect("held");
        assert_eq!(names.len(), 4);
        assert!(!names.is_empty());
        assert_eq!(
            names.path(report),
            "Documents/R\u{e9}sum\u{e9}.odt".as_bytes()
        );
        assert_eq!(names.name(report), "R\u{e9}sum\u{e9}.odt".as_bytes());
        assert_eq!(names.parent(report), Some(documents));
        assert_eq!(names.parent(ROOT), None);
        assert_eq!(names.name(ROOT), b"");
        assert_eq!(names.path(ROOT), b"");
        assert_eq!(
            names
                .child(documents, b"Alpha.txt")
                .map(|node| names.name(node).to_vec()),
            Some(b"Alpha.txt".to_vec())
        );
        assert_eq!(names.child(documents, b"Beta.txt"), None);
        assert_eq!(names.children(report), &[] as &[Node]);
        assert_eq!(
            paths(&names),
            [
                (".bashrc".to_owned(), Kind::File),
                ("Documents".to_owned(), Kind::Directory),
                ("Documents/Alpha.txt".to_owned(), Kind::File),
                ("Documents/R\u{e9}sum\u{e9}.odt".to_owned(), Kind::File),
            ]
        );
        assert!(names.footprint() > 0);
    }

    #[test]
    fn a_name_no_file_system_holds_or_a_parent_that_holds_nothing_is_refused() {
        let mut names = Names::new();
        let file = names.insert(ROOT, b"file", Kind::File).expect("held");
        let closed = names.insert(ROOT, b"cache", Kind::Closed).expect("held");
        let long = vec![b'a'; LONGEST_NAME + 1];
        for name in [&b""[..], b".", b"..", b"a/b", b"a\0b", &long] {
            assert!(!is_name(name));
            assert_eq!(names.insert(ROOT, name, Kind::File), None);
        }
        assert!(is_name(&long[1..]));
        assert_eq!(names.insert(file, b"inner", Kind::File), None);
        assert_eq!(names.insert(closed, b"inner", Kind::File), None);
        assert_eq!(names.insert(99, b"inner", Kind::File), None);
        assert_eq!(names.kind(99), None);
        assert_eq!(names.parent(99), None);
        assert_eq!(names.name(99), b"");
        assert_eq!(names.len(), 2);
    }

    #[test]
    fn a_name_held_again_is_made_its_kind_and_a_directory_no_more_loses_its_contents() {
        let mut names = Names::new();
        let directory = names.insert(ROOT, b"thing", Kind::Directory).expect("held");
        names.insert(directory, b"inner", Kind::File).expect("held");
        names.set_handle(directory, handle(1));
        assert_eq!(
            names.insert(ROOT, b"thing", Kind::Directory),
            Some(directory)
        );
        assert_eq!(names.len(), 2);
        assert_eq!(names.insert(ROOT, b"thing", Kind::File), Some(directory));
        assert_eq!(names.len(), 1);
        assert_eq!(names.by_handle(&handle(1)), None, "its handle forgotten");
        names.set_handle(directory, handle(2));
        assert_eq!(names.by_handle(&handle(2)), None, "a file has none");
        names.set_kind(directory, Kind::Closed);
        assert_eq!(names.kind(directory), Some(Kind::Closed));
        names.set_kind(directory, Kind::Directory);
        assert_eq!(
            names
                .insert(directory, b"again", Kind::File)
                .map(|node| names.path(node)),
            Some(b"thing/again".to_vec())
        );
        names.set_kind(directory, Kind::Closed);
        assert_eq!(names.len(), 1, "closed, its contents gone");
        assert_eq!(names.children(directory), &[] as &[Node]);
        names.set_kind(ROOT, Kind::File);
        assert_eq!(
            names.kind(ROOT),
            Some(Kind::Directory),
            "the home stays one"
        );
        names.set_kind(99, Kind::File);
    }

    #[test]
    fn a_handle_names_one_directory_at_a_time() {
        let mut names = Names::new();
        let one = names.insert(ROOT, b"one", Kind::Directory).expect("held");
        let two = names.insert(ROOT, b"two", Kind::Directory).expect("held");
        names.set_handle(one, handle(1));
        assert_eq!(names.by_handle(&handle(1)), Some(one));
        names.set_handle(one, handle(2));
        assert_eq!(names.by_handle(&handle(1)), None);
        assert_eq!(names.by_handle(&handle(2)), Some(one));
        // A handle known as another directory's is that one's no more.
        names.set_handle(two, handle(2));
        assert_eq!(names.by_handle(&handle(2)), Some(two));
        names.set_handle(one, handle(3));
        assert_eq!(names.by_handle(&handle(3)), Some(one));
        assert!(names.remove(ROOT, b"one"));
        assert_eq!(names.by_handle(&handle(3)), None);
        assert!(!names.remove(ROOT, b"one"));
    }

    /// Requirement: the names a directory loses together -- a mass
    /// deletion's -- are taken out of its children in one pass, and the
    /// directory is then as if each had been removed alone (review of
    /// M22.48, finding 4). Technique: equivalence with one removal after
    /// another, over names held and not held, one named twice, and a
    /// directory with what it holds. Oracle: the same index built and
    /// removed from name by name.
    #[test]
    fn names_removed_together_leave_what_removing_each_leaves() {
        let filled = || {
            let mut names = Names::new();
            let docs = names.insert(ROOT, b"docs", Kind::Directory).expect("held");
            for name in ["a", "b", "c", "d", "e", "f"] {
                names
                    .insert(docs, name.as_bytes(), Kind::File)
                    .expect("held");
            }
            let sub = names.insert(docs, b"sub", Kind::Directory).expect("held");
            names.insert(sub, b"deep", Kind::File).expect("held");
            (names, docs)
        };
        let gone: [&[u8]; 6] = [b"e", b"sub", b"b", b"nothing", b"e", b"a"];
        let (mut together, docs) = filled();
        assert_eq!(together.remove_all(docs, &gone), 4);
        let (mut alone, held) = filled();
        for name in gone {
            alone.remove(held, name);
        }
        assert_eq!(paths(&together), paths(&alone));
        assert_eq!(
            paths(&together),
            [
                ("docs".to_owned(), Kind::Directory),
                ("docs/c".to_owned(), Kind::File),
                ("docs/d".to_owned(), Kind::File),
                ("docs/f".to_owned(), Kind::File),
            ]
        );
        assert_eq!(together.len(), 4);
        // The children still in the order of their names: each found, and a
        // name made among them in its place.
        assert!(together.child(docs, b"d").is_some());
        let made = together.insert(docs, b"cc", Kind::File).expect("held");
        assert_eq!(together.child(docs, b"cc"), Some(made));
        // None of them there, or a directory not held: nothing.
        assert_eq!(together.remove_all(docs, &["a", "zz"]), 0);
        assert_eq!(together.remove_all(made, &["a"]), 0);
        assert_eq!(together.remove_all::<&[u8]>(docs, &[]), 0);
    }

    #[test]
    fn a_rename_moves_a_name_with_all_it_holds() {
        let mut names = Names::new();
        let a = names.insert(ROOT, b"a", Kind::Directory).expect("held");
        let b = names.insert(a, b"b", Kind::Directory).expect("held");
        names.insert(b, b"deep.txt", Kind::File).expect("held");
        let elsewhere = names
            .insert(ROOT, b"elsewhere", Kind::Directory)
            .expect("held");
        let there = names.insert(elsewhere, b"B", Kind::File).expect("held");
        assert_eq!(names.rename(a, b"b", elsewhere, b"B"), Some(b));
        assert_eq!(names.kind(there), None, "the name it replaced is gone");
        assert_eq!(names.path(b), b"elsewhere/B");
        assert_eq!(found(&names, "deep", 10), ["elsewhere/B/deep.txt"]);
        assert_eq!(
            names.rename(elsewhere, b"B", elsewhere, b"B"),
            Some(b),
            "onto itself"
        );
        assert_eq!(
            names.rename(elsewhere, b"B", elsewhere, "\u{c9}t\u{e9}".as_bytes()),
            Some(b)
        );
        assert_eq!(found(&names, "ete", 10), ["elsewhere/\u{c9}t\u{e9}"]);
        // None a file system makes.
        assert_eq!(names.rename(ROOT, b"missing", ROOT, b"x"), None);
        assert_eq!(
            names.rename(ROOT, b"elsewhere", b, b"x"),
            None,
            "beneath itself"
        );
        assert_eq!(
            names.rename(ROOT, b"elsewhere", elsewhere, b"x"),
            None,
            "into itself"
        );
        assert_eq!(
            names.rename(elsewhere, "\u{c9}t\u{e9}".as_bytes(), ROOT, b"elsewhere"),
            None,
            "over a directory it is in"
        );
        let file = names.insert(ROOT, b"file", Kind::File).expect("held");
        assert_eq!(names.rename(ROOT, b"a", file, b"x"), None, "into a file");
        assert_eq!(names.rename(ROOT, b"a", ROOT, b"a/b"), None, "to no name");
        assert_eq!(
            paths(&names)
                .into_iter()
                .map(|(path, _)| path)
                .collect::<Vec<_>>(),
            [
                "a",
                "elsewhere",
                "elsewhere/\u{c9}t\u{e9}",
                "elsewhere/\u{c9}t\u{e9}/deep.txt",
                "file"
            ]
        );
    }

    #[test]
    fn a_full_index_holds_no_more() {
        let mut names = Names::new();
        names.most_nodes = 3;
        names.insert(ROOT, b"one", Kind::File).expect("held");
        names.insert(ROOT, b"two", Kind::File).expect("held");
        assert_eq!(names.insert(ROOT, b"three", Kind::File), None);
        let mut names = Names::new();
        names.insert(ROOT, b"one", Kind::File).expect("held");
        names.most_bytes = 0;
        assert_eq!(names.insert(ROOT, b"two", Kind::File), None);
        assert_eq!(names.rename(ROOT, b"one", ROOT, b"two"), None);
        names.most_bytes = 1 << 20;
        assert_eq!(
            names
                .rename(ROOT, b"one", ROOT, b"two")
                .map(|node| names.path(node)),
            Some(b"two".to_vec())
        );
    }

    #[test]
    fn what_is_gone_is_written_out_of_the_arenas_once_half_of_them_is() {
        let mut names = Names::new();
        let directory = names.insert(ROOT, b"many", Kind::Directory).expect("held");
        for number in 0..2000 {
            names
                .insert(
                    directory,
                    format!("\u{c4}rger {number}").as_bytes(),
                    Kind::File,
                )
                .expect("held");
        }
        names.insert(ROOT, b"kept", Kind::File).expect("held");
        let before = names.arena.len();
        names.clear(directory);
        assert!(
            names.arena.len() < before / 4,
            "compacted: {} of {before}",
            names.arena.len()
        );
        assert_eq!(names.garbage, 0);
        assert_eq!(names.written, b"");
        assert_eq!(found(&names, "kept", 10), ["kept"]);
        // Freed numbers are taken again.
        let again = names
            .insert(directory, "\u{c4}rger".as_bytes(), Kind::File)
            .expect("held");
        assert!(again <= 2001);
        assert_eq!(found(&names, "arger", 10), ["many/\u{c4}rger"]);
        names.compact();
        assert_eq!(found(&names, "arger", 10), ["many/\u{c4}rger"]);
    }

    #[test]
    fn a_search_finds_every_word_folded_and_ranks_the_visible_the_better_and_the_shallower_first() {
        let mut names = Names::new();
        let documents = names
            .insert(ROOT, b"Documents", Kind::Directory)
            .expect("held");
        let hidden = names
            .insert(ROOT, b".config", Kind::Directory)
            .expect("held");
        names
            .insert(hidden, b"report.conf", Kind::File)
            .expect("held");
        names
            .insert(documents, b"Report 2026.odt", Kind::File)
            .expect("held");
        names.insert(ROOT, b"report.txt", Kind::File).expect("held");
        names
            .insert(documents, b"misreported.txt", Kind::File)
            .expect("held");
        names
            .insert(documents, "R\u{c9}PORT final.pdf".as_bytes(), Kind::File)
            .expect("held");
        let hits = names.search(&Pattern::new("report").expect("a pattern"), 10);
        assert_eq!(
            hits.iter()
                .map(|hit| String::from_utf8_lossy(&hit.path).into_owned())
                .collect::<Vec<_>>(),
            [
                "report.txt",
                "Documents/Report 2026.odt",
                "Documents/R\u{c9}PORT final.pdf",
                "Documents/misreported.txt",
                ".config/report.conf",
            ]
        );
        assert!(hits[4].hidden && !hits[0].hidden);
        assert_eq!(hits[0].kind, Kind::File);
        assert_eq!(hits[0].matched.ranges(), std::slice::from_ref(&(0..6)));
        assert_eq!(
            found(&names, "final repo", 10),
            ["Documents/R\u{c9}PORT final.pdf"]
        );
        assert_eq!(found(&names, "rapport", 10), [] as [&str; 0]);
        assert_eq!(found(&names, "documents", 10), ["Documents"]);
        assert_eq!(found(&names, "report", 0), [] as [&str; 0]);
        // A limit keeps the best, ties at its edge taken by path.
        assert_eq!(
            found(&names, "report", 2),
            ["report.txt", "Documents/Report 2026.odt"]
        );
        assert_eq!(found(&names, "txt", 1), ["report.txt"]);
    }

    #[test]
    fn a_search_in_parts_at_once_finds_what_one_scan_finds_each_name_once() {
        let mut names = Names::new();
        for directory in 0..200 {
            let parent = names
                .insert(ROOT, format!("d{directory:03}").as_bytes(), Kind::Directory)
                .expect("held");
            for file in 0..200 {
                let number = directory * 200 + file;
                names
                    .insert(
                        parent,
                        format!("file-{number:05}.txt").as_bytes(),
                        Kind::File,
                    )
                    .expect("held");
            }
        }
        // Parts of the arena enough for three threads and more.
        assert!(names.arena.len() > 3 * PART);
        let paths = |typed: &str, threads: usize| -> Vec<Vec<u8>> {
            let pattern = Pattern::new(typed).expect("a pattern");
            names
                .searched(&pattern, Within::Whole, usize::MAX, threads, &|| false)
                .expect("never given up")
                .into_iter()
                .map(|hit| hit.path)
                .collect()
        };
        for (typed, count) in [
            ("txt", 40_000),
            ("file-1", 10_000),
            ("39999", 1),
            ("d1", 100),
        ] {
            let one = paths(typed, 1);
            assert_eq!(one.len(), count, "{typed}");
            for threads in [2, 4, MOST_THREADS] {
                assert_eq!(paths(typed, threads), one, "{typed} in {threads}");
            }
        }
        assert_eq!(paths("39999", 4), [b"d199/file-39999.txt".to_vec()]);
    }

    /// Requirement: a result's node is found by its path (roadmap M22.48:
    /// a description's icon by the kind the index holds). Technique:
    /// partitions -- the home, a name at its top, a name deep, a part not
    /// held, a part beneath a file. Oracle: the node `insert` gave.
    #[test]
    fn a_node_is_found_by_its_path() {
        let mut names = Names::new();
        let documents = names
            .insert(ROOT, b"Documents", Kind::Directory)
            .expect("held");
        let report = names
            .insert(documents, b"report.odt", Kind::File)
            .expect("held");
        assert_eq!(names.at_path(b""), Some(ROOT));
        assert_eq!(names.at_path(b"Documents"), Some(documents));
        assert_eq!(names.at_path(b"Documents/report.odt"), Some(report));
        assert_eq!(names.at_path(b"Documents/missing"), None);
        assert_eq!(names.at_path(b"Documents/report.odt/inner"), None);
        assert_eq!(names.at_path(b"Documents//report.odt"), None);
    }

    /// Requirement: a search the person typed over is given up, not
    /// finished for nothing (roadmap M22.48: cancellation of a stale
    /// query), and one never given up is the search itself. Technique:
    /// state transition -- stale from the start, stale once it has been
    /// asked a first time, never stale -- over an arena that three threads
    /// and more scan in parts. Oracle: `search_until` is `None` once
    /// `stale` said so, and it was asked no more than once every
    /// `ASKED_EVERY` names found by each part, and once at the end; never
    /// stale, it equals `search`.
    #[test]
    fn a_search_is_given_up_once_it_is_stale_and_is_the_search_while_it_is_not() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut names = Names::new();
        for number in 0..60_000 {
            names
                .insert(ROOT, format!("file-{number:05}.txt").as_bytes(), Kind::File)
                .expect("held");
        }
        assert!(names.arena.len() > 3 * PART);
        let pattern = Pattern::new("txt").expect("a pattern");
        assert_eq!(names.search_until(&pattern, 10, &|| true), None);
        let asked = AtomicUsize::new(0);
        // Ordering: Relaxed -- a count whose own value is all that is read; the
        // read-modify-write loses none, and no other data is published through it.
        let once_asked = || asked.fetch_add(1, Ordering::Relaxed) > 0;
        assert_eq!(
            names.searched(&pattern, Within::Whole, 10, MOST_THREADS, &once_asked),
            None
        );
        // Each of the parts asks after its first ASKED_EVERY names at the
        // most, and the end once.
        let parts = (names.arena.len() / PART).min(MOST_THREADS);
        // Ordering: Relaxed -- the count is read once `searched` has joined its threads,
        // which orders every increment before these loads.
        assert!(
            asked.load(Ordering::Relaxed) <= parts + 1,
            "{} asked of {parts} parts",
            asked.load(Ordering::Relaxed)
        );
        let counted = AtomicUsize::new(0);
        let never = || {
            // Ordering: Relaxed -- a count whose own value is all that is read; the
            // read-modify-write loses none, and no other data is published through it.
            counted.fetch_add(1, Ordering::Relaxed);
            false
        };
        // One thread, one part: asked exactly once every ASKED_EVERY names
        // found, and once at the end.
        assert_eq!(
            names.searched(&pattern, Within::Whole, 10, 1, &never),
            Some(names.search(&pattern, 10))
        );
        // Ordering: Relaxed -- the count is read once `searched` has joined its threads,
        // which orders every increment before this load.
        assert_eq!(counted.load(Ordering::Relaxed), 60_000 / ASKED_EVERY + 1);
    }

    /// Requirement: a search found stale once its parts are scanned is
    /// given up all the same (roadmap M22.48). Technique: boundary value --
    /// fewer names found than a part asks after, so the ask at the end is
    /// the only one. Oracle: `None`, and `stale` asked exactly once.
    #[test]
    fn a_search_stale_only_at_its_end_is_given_up_there() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut names = Names::new();
        names.insert(ROOT, b"one.txt", Kind::File).expect("held");
        let pattern = Pattern::new("txt").expect("a pattern");
        let asked = AtomicUsize::new(0);
        let stale = || {
            // Ordering: Relaxed -- a count whose own value is all that is read; the
            // read-modify-write loses none, and no other data is published through it.
            asked.fetch_add(1, Ordering::Relaxed);
            true
        };
        assert_eq!(names.searched(&pattern, Within::Whole, 10, 1, &stale), None);
        // Ordering: Relaxed -- the count is read once `searched` has joined its threads,
        // which orders every increment before this load.
        assert_eq!(asked.load(Ordering::Relaxed), 1, "asked at the end alone");
    }

    /// Requirement: a name matches only where it holds every term
    /// (atomos-matching's contained). Technique: equivalence partitioning --
    /// a name the scan finds by the longest term that lacks the other, and
    /// one that holds both. Oracle: the second alone is found.
    #[test]
    fn a_name_the_scan_finds_by_one_term_is_no_hit_without_the_others() {
        let mut names = Names::new();
        names.insert(ROOT, b"report.odt", Kind::File).expect("held");
        names.insert(ROOT, b"report.txt", Kind::File).expect("held");
        assert_eq!(found(&names, "report txt", 10), ["report.txt"]);
    }

    #[test]
    fn a_name_is_found_once_however_often_it_holds_a_term_and_never_by_a_name_it_had() {
        let mut names = Names::new();
        names.insert(ROOT, b"banana", Kind::File).expect("held");
        let renamed = names
            .insert(ROOT, b"anthem", Kind::Directory)
            .expect("held");
        names.set_handle(renamed, handle(1));
        assert!(names.footprint() > names.arena.len());
        assert_eq!(found(&names, "an", 10), ["anthem", "banana"]);
        assert_eq!(names.rename(ROOT, b"anthem", ROOT, b"hymn"), Some(renamed));
        assert_eq!(found(&names, "anthem", 10), [] as [&str; 0]);
        assert!(names.remove(ROOT, b"banana"));
        assert_eq!(found(&names, "an", 10), [] as [&str; 0]);
    }

    /// One change of a model home.
    #[derive(Debug, Clone)]
    enum Change {
        Insert(usize, String, bool),
        Remove(usize),
        Rename(usize, usize, String),
    }

    fn changes() -> impl Strategy<Value = Vec<Change>> {
        let name = prop_oneof![
            Just("a"),
            Just("b"),
            Just("\u{c4}"),
            Just(".h"),
            Just("ab c")
        ]
        .prop_map(str::to_owned);
        prop::collection::vec(
            prop_oneof![
                (0..8_usize, name.clone(), prop::bool::ANY)
                    .prop_map(|(at, name, directory)| Change::Insert(at, name, directory)),
                (0..8_usize).prop_map(Change::Remove),
                (0..8_usize, 0..8_usize, name)
                    .prop_map(|(from, to, name)| Change::Rename(from, to, name)),
            ],
            0..40,
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_index_holds_what_a_model_of_paths_holds(changes in changes()) {
            let mut names = Names::new();
            // The model: each path and whether it is a directory.
            let mut model: BTreeMap<String, bool> = BTreeMap::new();
            let pick = |model: &BTreeMap<String, bool>, at: usize, directories: bool| {
                let mut held: Vec<String> = vec![String::new()];
                held.extend(model.iter().filter(|(_, directory)| !directories || **directory).map(|(path, _)| path.clone()));
                held[at % held.len()].clone()
            };
            let node_of = |names: &Names, path: &str| -> Node {
                path.split('/').filter(|part| !part.is_empty()).fold(ROOT, |at, part| names.child(at, part.as_bytes()).expect("held"))
            };
            let join = |parent: &str, name: &str| if parent.is_empty() { name.to_owned() } else { format!("{parent}/{name}") };
            for change in changes {
                match change {
                    Change::Insert(at, name, directory) => {
                        let parent = pick(&model, at, true);
                        let path = join(&parent, &name);
                        names.insert(node_of(&names, &parent), name.as_bytes(), if directory { Kind::Directory } else { Kind::File }).expect("held");
                        if model.get(&path) == Some(&true) && !directory {
                            model.retain(|held, _| !held.starts_with(&format!("{path}/")));
                        }
                        model.insert(path, directory);
                    }
                    Change::Remove(at) => {
                        let path = pick(&model, at, false);
                        if path.is_empty() { continue; }
                        let (parent, name) = path.rsplit_once('/').unwrap_or(("", &path));
                        assert!(names.remove(node_of(&names, parent), name.as_bytes()));
                        model.retain(|held, _| *held != path && !held.starts_with(&format!("{path}/")));
                    }
                    Change::Rename(from, to, name) => {
                        let path = pick(&model, from, false);
                        if path.is_empty() { continue; }
                        let into = pick(&model, to, true);
                        let target = join(&into, &name);
                        let (parent, old) = path.rsplit_once('/').unwrap_or(("", &path));
                        let moved = names.rename(node_of(&names, parent), old.as_bytes(), node_of(&names, &into), name.as_bytes());
                        let refused = into == path || into.starts_with(&format!("{path}/")) || path.starts_with(&format!("{target}/"));
                        assert_eq!(moved.is_none(), refused, "{path} -> {target}");
                        if !refused && target != path {
                            model.retain(|held, _| *held != target && !held.starts_with(&format!("{target}/")));
                            let moving: Vec<(String, bool)> = model.iter().filter(|(held, _)| **held == path || held.starts_with(&format!("{path}/"))).map(|(held, directory)| (held.clone(), *directory)).collect();
                            for (held, directory) in moving {
                                model.remove(&held);
                                model.insert(format!("{target}{}", &held[path.len()..]), directory);
                            }
                        }
                    }
                }
                let held: BTreeMap<String, bool> = paths(&names).into_iter().map(|(path, kind)| (path, kind.is_directory())).collect();
                assert_eq!(&held, &model);
                assert_eq!(names.len(), model.len());
            }
            names.compact();
            let held: BTreeMap<String, bool> = paths(&names).into_iter().map(|(path, kind)| (path, kind.is_directory())).collect();
            assert_eq!(held, model);
        }

        #[test]
        fn what_a_search_finds_is_the_same_whatever_order_the_names_came_in(
            order in Just((0..24_usize).collect::<Vec<_>>()).prop_shuffle(),
            limit in 1..30_usize,
        ) {
            let make = |order: &[usize]| {
                let mut names = Names::new();
                let one = names.insert(ROOT, b"one", Kind::Directory).expect("held");
                for &number in order {
                    let parent = if number % 2 == 0 { ROOT } else { one };
                    names.insert(parent, format!("note {}", number % 5).as_bytes(), Kind::File);
                    names.insert(parent, format!("x{number} note").as_bytes(), Kind::File);
                }
                names
            };
            let sorted: Vec<usize> = (0..24).collect();
            assert_eq!(found(&make(&order), "note", limit), found(&make(&sorted), "note", limit));
        }
    }
}
