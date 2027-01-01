// SPDX-License-Identifier: Apache-2.0

//! `mime.cache`, version 1.2, the specification's "The mime.cache files":
//! read whole into a [`Database`] ([`read`]), every offset and count held
//! to the file's length and every string to UTF-8, and written from one
//! ([`written`]) in update-mime-database's layout -- its lists in its
//! order, the suffix tree level by level, each matchlet's children
//! together -- with its strings in their own order, so that a cache of the
//! same definitions is the same bytes each time.

use std::collections::{BTreeMap, BTreeSet};

use crate::database::{DEEPEST, Database, Glob, Kind, Magic, Matchlet};

/// The version written and read: 1.2.
const VERSION: (u16, u16) = (1, 2);

/// The header's length: the version and ten lists' offsets.
const HEADER: usize = 44;

/// The flag of a case-sensitive glob, above its weight's eight bits.
const CASE_SENSITIVE: u32 = 0x100;

/// How many times its own length a cache's strings and values may be
/// copied out of it, and the bytes beyond: a database names each type many
/// times, but a crafted cache whose every entry names one long string would
/// make its reader copy it without end.
const COPIES: usize = 64;

/// The bytes a small cache may copy beyond [`COPIES`] times its length.
const COPIED_BEYOND: usize = 1024 * 1024;

atomos_error::error! {
    /// Why a cache could not be read: what was wrong, at the byte it was met.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// The file ends before its header does.
        #[error("the MIME cache is {length} bytes long, shorter than its {HEADER}-byte header")]
        Short {
            /// Its length.
            length: usize,
        },
        /// A version other than 1.2.
        #[error("the MIME cache is of version {major}.{minor}, where 1.2 is read")]
        Version {
            /// The major version.
            major: u16,
            /// The minor version.
            minor: u16,
        },
        /// An offset, or a list's entries, past the file's end.
        #[error("the MIME cache's {what} at byte {at} reaches past its end")]
        Outside {
            /// What it is.
            what: &'static str,
            /// The byte it was read at.
            at: usize,
        },
        /// A string with no terminating zero before the file's end.
        #[error("the MIME cache's string at byte {at} is not ended")]
        Unterminated {
            /// Its first byte.
            at: usize,
        },
        /// A string that is no UTF-8.
        #[error("the MIME cache's string at byte {at} is no UTF-8")]
        Unencoded {
            /// Its first byte.
            at: usize,
        },
        /// A character of the suffix tree that is no Unicode scalar value.
        #[error("the MIME cache's suffix tree holds {value:#x} at byte {at}, which is no character")]
        Character {
            /// The byte the node is at.
            at: usize,
            /// What it holds.
            value: u32,
        },
        /// A suffix tree or a matchlet's children nested deeper, or holding
        /// more nodes, than its length allows: a cycle, or a file made to be
        /// read without end.
        #[error("the MIME cache's {what} at byte {at} nests deeper than any definition's")]
        Nested {
            /// What it is.
            what: &'static str,
            /// The byte the node is at.
            at: usize,
        },
        /// Strings and values named so often that reading them would copy
        /// more than 64 times the file and a mebibyte: a file made to exhaust its
        /// reader's memory.
        #[error("the MIME cache names the bytes at byte {at} more often than any database does")]
        Copied {
            /// The bytes named once too often.
            at: usize,
        },
    }
}

/// The database `bytes`, a `mime.cache`, holds.
///
/// # Errors
///
/// [`Unread`], naming the byte where the file is not a cache of version
/// 1.2: an offset or a list past its end, a string not ended or no UTF-8,
/// a suffix tree or matchlets nested without end.
pub fn read(bytes: &[u8]) -> Result<Database, Unread> {
    let cache = Cache {
        bytes,
        visits: std::cell::Cell::new(0),
        copied: std::cell::Cell::new(0),
    };
    if bytes.len() < HEADER {
        return Err(Unread::Short {
            length: bytes.len(),
        });
    }
    let version = (cache.card16(0)?, cache.card16(2)?);
    if version != VERSION {
        return Err(Unread::Version {
            major: version.0,
            minor: version.1,
        });
    }
    let mut database = Database::default();
    for (alias, mime_type) in cache.pairs(4)? {
        database.aliases.insert(alias, mime_type);
    }
    database.parents = cache.parents()?;
    for offset in [12, 20] {
        for (pattern, mime_type, flags) in cache.globs(offset)? {
            database.globs.push(glob(pattern, mime_type, flags));
        }
    }
    cache.suffixes(&mut database.globs)?;
    database.magic = cache.magic()?;
    let namespaces = cache.list(cache.offset(28)?, 12, "namespace list")?;
    for (first, _) in namespaces {
        let namespace = cache.string_at(first)?;
        let local = cache.string_at(first + 4)?;
        database
            .namespaces
            .insert((namespace, local), cache.string_at(first + 8)?);
    }
    for (header, icons) in [(32, &mut database.icons), (36, &mut database.generic_icons)] {
        for (mime_type, icon) in cache.pairs(header)? {
            icons.insert(mime_type, icon);
        }
    }
    for (at, _) in cache.list(cache.offset(40)?, 4, "type list")? {
        database.types.insert(cache.string_at(at)?);
    }
    Ok(database.ordered())
}

/// A glob as a list's entry or a leaf of the tree gives it.
fn glob(pattern: String, mime_type: String, flags: u32) -> Glob {
    Glob {
        pattern,
        mime_type,
        weight: u8::try_from(flags & 0xff).unwrap_or(u8::MAX),
        case_sensitive: flags & CASE_SENSITIVE != 0,
    }
}

/// A cache being read, and how many nodes of its trees have been.
struct Cache<'a> {
    /// The file.
    bytes: &'a [u8],
    /// The nodes of the suffix tree and the matchlets read so far.
    visits: std::cell::Cell<usize>,
    /// The bytes copied out of it so far.
    copied: std::cell::Cell<usize>,
}

impl Cache<'_> {
    /// The two-byte number at `at`.
    fn card16(&self, at: usize) -> Result<u16, Unread> {
        self.bytes
            .get(at..at + 2)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u16::from_be_bytes)
            .ok_or(Unread::Outside { what: "number", at })
    }

    /// The four-byte number at `at`.
    fn card32(&self, at: usize) -> Result<u32, Unread> {
        at.checked_add(4)
            .and_then(|end| self.bytes.get(at..end))
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_be_bytes)
            .ok_or(Unread::Outside { what: "number", at })
    }

    /// The four-byte number at `at`, as an offset into the file.
    fn offset(&self, at: usize) -> Result<usize, Unread> {
        // A four-byte offset fits the address of every machine atomos runs on.
        self.card32(at).map(|offset| offset as usize)
    }

    /// The string whose offset is at `at`.
    fn string_at(&self, at: usize) -> Result<String, Unread> {
        self.string(self.offset(at)?)
    }

    /// The string at `at`, up to its zero.
    fn string(&self, at: usize) -> Result<String, Unread> {
        let rest = self
            .bytes
            .get(at..)
            .ok_or(Unread::Outside { what: "string", at })?;
        let end = rest
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(Unread::Unterminated { at })?;
        self.copy(end, at)?;
        String::from_utf8(rest[..end].to_vec()).map_err(|_| Unread::Unencoded { at })
    }

    /// Counts `length` more bytes copied out of the file, from `at`,
    /// refusing more than [`COPIES`] times its length and
    /// [`COPIED_BEYOND`].
    fn copy(&self, length: usize, at: usize) -> Result<(), Unread> {
        let copied = self.copied.get().saturating_add(length);
        let budget = self
            .bytes
            .len()
            .saturating_mul(COPIES)
            .saturating_add(COPIED_BEYOND);
        if copied > budget {
            return Err(Unread::Copied { at });
        }
        self.copied.set(copied);
        Ok(())
    }

    /// The `size`-byte entries of the list at `at`, its count first: each
    /// entry's offset, and its index.
    fn list(
        &self,
        at: usize,
        size: usize,
        what: &'static str,
    ) -> Result<impl Iterator<Item = (usize, usize)>, Unread> {
        let count = self.offset(at)?;
        self.entries(at + 4, count, size, what)
    }

    /// The `count` entries of `size` bytes from `first`, held to the file.
    fn entries(
        &self,
        first: usize,
        count: usize,
        size: usize,
        what: &'static str,
    ) -> Result<impl Iterator<Item = (usize, usize)>, Unread> {
        let fits = count
            .checked_mul(size)
            .and_then(|length| first.checked_add(length))
            .is_some_and(|end| end <= self.bytes.len());
        if !fits {
            return Err(Unread::Outside { what, at: first });
        }
        Ok((0..count).map(move |index| (first + index * size, index)))
    }

    /// The entries of the list whose offset the header holds at `header`,
    /// each two strings: the aliases' and the icons' lists.
    fn pairs(&self, header: usize) -> Result<Vec<(String, String)>, Unread> {
        self.list(self.offset(header)?, 8, "list")?
            .map(|(at, _)| Ok((self.string_at(at)?, self.string_at(at + 4)?)))
            .collect()
    }

    /// The parents' list: each type, and the list of its parents.
    fn parents(&self) -> Result<BTreeMap<String, Vec<String>>, Unread> {
        let mut parents = BTreeMap::new();
        for (at, _) in self.list(self.offset(8)?, 8, "parent list")? {
            let own = self.string_at(at)?;
            let list = self.offset(at + 4)?;
            let named = self
                .list(list, 4, "parents")?
                .map(|(at, _)| self.string_at(at))
                .collect::<Result<Vec<_>, _>>()?;
            parents.insert(own, named);
        }
        Ok(parents)
    }

    /// The entries of the literal or the full globs' list whose offset the
    /// header holds at `header`.
    fn globs(&self, header: usize) -> Result<Vec<(String, String, u32)>, Unread> {
        self.list(self.offset(header)?, 12, "glob list")?
            .map(|(at, _)| {
                Ok((
                    self.string_at(at)?,
                    self.string_at(at + 4)?,
                    self.card32(at + 8)?,
                ))
            })
            .collect()
    }

    /// Counts one more node read, refusing one more than the file can hold
    /// when no node is read twice.
    fn visit(
        &self,
        what: &'static str,
        at: usize,
        size: usize,
        depth: usize,
    ) -> Result<(), Unread> {
        let visits = self.visits.get() + 1;
        if visits > self.bytes.len() / size || depth > DEEPEST {
            return Err(Unread::Nested { what, at });
        }
        self.visits.set(visits);
        Ok(())
    }

    /// The globs of the reverse suffix tree, each `*` and its suffix,
    /// appended to `globs`.
    fn suffixes(&self, globs: &mut Vec<Glob>) -> Result<(), Unread> {
        let tree = self.offset(16)?;
        let count = self.offset(tree)?;
        let first = self.offset(tree + 4)?;
        self.visits.set(0);
        let mut reversed = Vec::new();
        self.nodes(first, count, &mut reversed, globs)
    }

    /// The `count` nodes from `first`, under the characters `reversed`.
    fn nodes(
        &self,
        first: usize,
        count: usize,
        reversed: &mut Vec<char>,
        globs: &mut Vec<Glob>,
    ) -> Result<(), Unread> {
        for (at, _) in self.entries(first, count, 12, "suffix tree")? {
            self.visit("suffix tree", at, 12, reversed.len())?;
            let value = self.card32(at)?;
            if value == 0 {
                self.copy(reversed.len().saturating_add(1), at)?;
                let pattern = std::iter::once('*')
                    .chain(reversed.iter().rev().copied())
                    .collect();
                globs.push(glob(pattern, self.string_at(at + 4)?, self.card32(at + 8)?));
                continue;
            }
            let character = char::from_u32(value).ok_or(Unread::Character { at, value })?;
            reversed.push(character);
            self.nodes(self.offset(at + 8)?, self.offset(at + 4)?, reversed, globs)?;
            reversed.pop();
        }
        Ok(())
    }

    /// The magic's rules, each with its matchlets.
    fn magic(&self) -> Result<Vec<Magic>, Unread> {
        let list = self.offset(24)?;
        let count = self.offset(list)?;
        let first = self.offset(list + 8)?;
        self.visits.set(0);
        self.entries(first, count, 16, "magic list")?
            .map(|(at, _)| {
                Ok(Magic {
                    priority: self.card32(at)?,
                    mime_type: self.string_at(at + 4)?,
                    matchlets: self.matchlets(self.offset(at + 12)?, self.offset(at + 8)?, 0)?,
                })
            })
            .collect()
    }

    /// The `count` matchlets from `first`, at `depth`.
    fn matchlets(&self, first: usize, count: usize, depth: usize) -> Result<Vec<Matchlet>, Unread> {
        self.entries(first, count, 32, "matchlets")?
            .map(|(at, _)| {
                self.visit("matchlets", at, 32, depth)?;
                let length = self.offset(at + 12)?;
                let value = self.bytes_at(self.offset(at + 16)?, length)?;
                let mask = match self.offset(at + 20)? {
                    0 => None,
                    mask => Some(self.bytes_at(mask, length)?),
                };
                Ok(Matchlet {
                    offset: self.card32(at)?,
                    range: self.card32(at + 4)?,
                    word_size: self.card32(at + 8)?,
                    value,
                    mask,
                    children: self.matchlets(
                        self.offset(at + 28)?,
                        self.offset(at + 24)?,
                        depth + 1,
                    )?,
                })
            })
            .collect()
    }

    /// The `length` bytes at `at`.
    fn bytes_at(&self, at: usize, length: usize) -> Result<Vec<u8>, Unread> {
        let bytes = at
            .checked_add(length)
            .and_then(|end| self.bytes.get(at..end))
            .ok_or(Unread::Outside { what: "value", at })?;
        self.copy(length, at)?;
        Ok(bytes.to_vec())
    }
}

atomos_error::error! {
    /// Why a database could not be written: its cache would be larger than its
    /// four-byte offsets reach.
    #[error("the MIME cache would be larger than the 4 GiB its offsets reach")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Unwritten;
}

/// `database` as a `mime.cache` of version 1.2.
///
/// # Errors
///
/// [`Unwritten`], where it would be larger than 4 GiB.
pub(crate) fn written(database: &Database) -> Result<Vec<u8>, Unwritten> {
    let mut out = Out {
        bytes: vec![0; HEADER],
        strings: BTreeMap::new(),
    };
    out.strings(database)?;
    let mut header = vec![(u32::from(VERSION.0) << 16) | u32::from(VERSION.1)];
    header.push(out.here()?);
    out.pairs(database.aliases.iter())?;
    header.push(out.here()?);
    out.parents(&database.parents)?;
    header.push(out.here()?);
    out.globs(database, Kind::Literal)?;
    header.push(out.here()?);
    out.suffixes(database)?;
    header.push(out.here()?);
    out.globs(database, Kind::Full)?;
    header.push(out.here()?);
    out.magic(database)?;
    header.push(out.here()?);
    out.namespaces(database)?;
    header.push(out.here()?);
    out.pairs(database.icons.iter())?;
    header.push(out.here()?);
    out.pairs(database.generic_icons.iter())?;
    header.push(out.here()?);
    out.card32(count(database.types.len())?);
    for mime_type in &database.types {
        out.string(mime_type)?;
    }
    for (index, value) in header.iter().enumerate() {
        out.bytes[index * 4..index * 4 + 4].copy_from_slice(&value.to_be_bytes());
    }
    Ok(out.bytes)
}

/// A count or an offset as the cache holds it.
fn count(value: usize) -> Result<u32, Unwritten> {
    u32::try_from(value).map_err(|_| Unwritten)
}

/// A cache being written: its bytes and its strings' offsets.
struct Out<'a> {
    /// The bytes so far.
    bytes: Vec<u8>,
    /// Each string's offset.
    strings: BTreeMap<&'a str, u32>,
}

/// A node of the reverse suffix tree as it is built: its character, its
/// leaves -- each a type and its flags, in the order their globs come --
/// and its children by their characters.
#[derive(Default)]
struct Node<'a> {
    /// The types of the suffixes that end here, with their flags.
    leaves: Vec<(&'a str, u32)>,
    /// The nodes of the next character.
    children: BTreeMap<char, Node<'a>>,
}

impl<'a> Out<'a> {
    /// The offset of the next byte.
    fn here(&self) -> Result<u32, Unwritten> {
        count(self.bytes.len())
    }

    /// `value` appended.
    fn card32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// The offset of `string` appended.
    fn string(&mut self, string: &str) -> Result<(), Unwritten> {
        let offset = *self.strings.get(string).ok_or(Unwritten)?;
        self.card32(offset);
        Ok(())
    }

    /// `data` appended, and zeros up to the next multiple of four.
    fn data(&mut self, data: &[u8]) {
        self.bytes.extend_from_slice(data);
        self.bytes.resize(self.bytes.len().next_multiple_of(4), 0);
    }

    /// Every string of `database`, each once, in order, each ended by its
    /// zero and aligned to four bytes.
    fn strings(&mut self, database: &'a Database) -> Result<(), Unwritten> {
        let mut strings: BTreeSet<&'a str> = BTreeSet::new();
        for (one, other) in database
            .aliases
            .iter()
            .chain(&database.icons)
            .chain(&database.generic_icons)
        {
            strings.extend([one.as_str(), other.as_str()]);
        }
        for (own, parents) in &database.parents {
            strings.insert(own);
            strings.extend(parents.iter().map(String::as_str));
        }
        for glob in &database.globs {
            strings.insert(&glob.mime_type);
            if Kind::of(&glob.pattern) != Kind::Suffix {
                strings.insert(&glob.pattern);
            }
        }
        strings.extend(database.magic.iter().map(|magic| magic.mime_type.as_str()));
        for ((namespace, local), mime_type) in &database.namespaces {
            strings.extend([namespace.as_str(), local.as_str(), mime_type.as_str()]);
        }
        strings.extend(database.types.iter().map(String::as_str));
        for string in strings {
            self.strings.insert(string, self.here()?);
            self.data(string.as_bytes());
            if string.len() % 4 == 0 {
                self.bytes.extend_from_slice(&[0; 4]);
            }
        }
        Ok(())
    }

    /// A list of pairs of strings: the aliases, the icons.
    fn pairs(
        &mut self,
        pairs: impl ExactSizeIterator<Item = (&'a String, &'a String)>,
    ) -> Result<(), Unwritten> {
        self.card32(count(pairs.len())?);
        for (one, other) in pairs {
            self.string(one)?;
            self.string(other)?;
        }
        Ok(())
    }

    /// The parents' list, then each type's list of parents.
    fn parents(&mut self, parents: &BTreeMap<String, Vec<String>>) -> Result<(), Unwritten> {
        self.card32(count(parents.len())?);
        let mut list = self.here()? + count(parents.len() * 8)?;
        for (own, named) in parents {
            self.string(own)?;
            self.card32(list);
            list += count(4 + named.len() * 4)?;
        }
        for named in parents.values() {
            self.card32(count(named.len())?);
            for parent in named {
                self.string(parent)?;
            }
        }
        Ok(())
    }

    /// The list of the globs of `kind`, literal or full: each pattern, its
    /// type and its flags.
    fn globs(&mut self, database: &Database, kind: Kind) -> Result<(), Unwritten> {
        let globs: Vec<&Glob> = database
            .globs
            .iter()
            .filter(|glob| Kind::of(&glob.pattern) == kind)
            .collect();
        self.card32(count(globs.len())?);
        for glob in globs {
            self.string(&glob.pattern)?;
            self.string(&glob.mime_type)?;
            self.card32(flags(glob));
        }
        Ok(())
    }

    /// The reverse suffix tree of the suffix globs: its roots' count and
    /// offset, then its nodes level by level, each node's leaves before
    /// its children, siblings by their characters.
    fn suffixes(&mut self, database: &'a Database) -> Result<(), Unwritten> {
        let mut root = Node::default();
        for glob in &database.globs {
            if Kind::of(&glob.pattern) != Kind::Suffix {
                continue;
            }
            let mut node = &mut root;
            for character in glob.pattern[1..].chars().rev() {
                node = node.children.entry(character).or_default();
            }
            // One glob of a suffix and a type, as the database keeps them.
            node.leaves.push((&glob.mime_type, flags(glob)));
        }
        // The roots: a leaf of `*` alone first, as every node's leaves come
        // first, then the last characters of the suffixes.
        let mut level: Vec<Entry<'_, 'a>> = root
            .leaves
            .iter()
            .map(|(mime_type, flags)| Entry::Leaf(mime_type, *flags))
            .chain(
                root.children
                    .iter()
                    .map(|(character, node)| Entry::Inner(*character, node)),
            )
            .collect();
        let first = self.here()? + 8;
        self.card32(count(level.len())?);
        self.card32(first);
        // Each level: its nodes in order, and where the next level's
        // children of each begin.
        let mut next = first + count(level.len() * 12)?;
        while !level.is_empty() {
            let mut below = Vec::new();
            for entry in level {
                match entry {
                    Entry::Leaf(mime_type, flags) => {
                        self.card32(0);
                        self.string(mime_type)?;
                        self.card32(flags);
                    }
                    Entry::Inner(character, node) => {
                        let children = node.leaves.len() + node.children.len();
                        self.card32(u32::from(character));
                        self.card32(count(children)?);
                        self.card32(next);
                        next += count(children * 12)?;
                        below.extend(node.leaves.iter().map(|(t, f)| Entry::Leaf(t, *f)));
                        below.extend(node.children.iter().map(|(c, n)| Entry::Inner(*c, n)));
                    }
                }
            }
            level = below;
        }
        Ok(())
    }

    /// The magic: its list's head, its rules, their matchlets -- every
    /// list of siblings together, and after it the lists of their
    /// children -- then each matchlet's value and mask.
    fn magic(&mut self, database: &Database) -> Result<(), Unwritten> {
        let mut matchlets: Vec<&Matchlet> = Vec::new();
        let mut firsts = Vec::new();
        for magic in &database.magic {
            firsts.push(matchlets.len());
            laid(&magic.matchlets, &mut matchlets);
        }
        let rules = self.here()? + 12;
        self.card32(count(database.magic.len())?);
        self.card32(u32::try_from(database.max_extent()).unwrap_or(u32::MAX));
        self.card32(rules);
        let first = rules + count(database.magic.len() * 16)?;
        for (magic, index) in database.magic.iter().zip(firsts) {
            self.card32(magic.priority);
            self.string(&magic.mime_type)?;
            self.card32(count(magic.matchlets.len())?);
            self.card32(first + count(index * 32)?);
        }
        // Each matchlet's index in the order laid, by its place in memory:
        // where its children begin is its first child's.
        let index: BTreeMap<*const Matchlet, usize> = matchlets
            .iter()
            .enumerate()
            .map(|(position, matchlet)| (std::ptr::from_ref(*matchlet), position))
            .collect();
        let mut data = first + count(matchlets.len() * 32)?;
        for matchlet in &matchlets {
            self.card32(matchlet.offset);
            self.card32(matchlet.range);
            self.card32(matchlet.word_size);
            self.card32(count(matchlet.value.len())?);
            self.card32(data);
            data += count(matchlet.value.len().next_multiple_of(4))?;
            match &matchlet.mask {
                Some(_) => {
                    self.card32(data);
                    data += count(matchlet.value.len().next_multiple_of(4))?;
                }
                None => self.card32(0),
            }
            if let Some(child) = matchlet
                .children
                .first()
                .and_then(|child| index.get(&std::ptr::from_ref(child)))
            {
                self.card32(count(matchlet.children.len())?);
                self.card32(first + count(child * 32)?);
            } else {
                self.card32(0);
                self.card32(0);
            }
        }
        for matchlet in matchlets {
            self.data(&matchlet.value);
            if let Some(mask) = &matchlet.mask {
                let mut mask = mask.clone();
                mask.resize(matchlet.value.len(), 0);
                self.data(&mask);
            }
        }
        Ok(())
    }

    /// The namespaces' list, ordered as update-mime-database orders it: by
    /// the namespace and the local name joined by a space.
    fn namespaces(&mut self, database: &Database) -> Result<(), Unwritten> {
        let mut namespaces: Vec<(String, &str, &str, &str)> = database
            .namespaces
            .iter()
            .map(|((namespace, local), mime_type)| {
                (
                    format!("{namespace} {local}"),
                    namespace.as_str(),
                    local.as_str(),
                    mime_type.as_str(),
                )
            })
            .collect();
        namespaces.sort();
        self.card32(count(namespaces.len())?);
        for (_, namespace, local, mime_type) in namespaces {
            self.string(namespace)?;
            self.string(local)?;
            self.string(mime_type)?;
        }
        Ok(())
    }
}

/// An entry of the suffix tree being laid out: a leaf, or a node and its
/// character.
enum Entry<'n, 'a> {
    /// A type and its flags.
    Leaf(&'a str, u32),
    /// A character and its node.
    Inner(char, &'n Node<'a>),
}

/// A glob's weight and flags, as the cache holds them.
fn flags(glob: &Glob) -> u32 {
    u32::from(glob.weight)
        | if glob.case_sensitive {
            CASE_SENSITIVE
        } else {
            0
        }
}

/// `siblings` appended to `out`, then the children of each, recursively:
/// update-mime-database's order, in which every matchlet's children stand
/// together.
fn laid<'m>(siblings: &'m [Matchlet], out: &mut Vec<&'m Matchlet>) {
    out.extend(siblings.iter());
    for matchlet in siblings {
        laid(&matchlet.children, out);
    }
}

#[cfg(test)]
mod tests;
