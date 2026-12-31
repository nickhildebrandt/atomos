// SPDX-License-Identifier: Apache-2.0

//! The database as one cache holds it: the aliases, the parents, the
//! globs, the magic, the XML namespaces, the icons and the types; and what
//! is asked of it beside a guess -- a type's own name, whether it is
//! another, its parents and its icons' names.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

/// The type of a stream nothing more is known of, and the ancestor of
/// every type but the `inode` ones (the specification's "Subclassing").
pub(crate) const UNKNOWN: &str = "application/octet-stream";

/// The type of text, the ancestor of every `text` type.
pub(crate) const TEXT: &str = "text/plain";

/// The pattern a definition's `glob-deleteall` is written as: no glob of
/// a type from a directory before this one counts.
pub(crate) const NO_GLOBS: &str = "__NOGLOBS__";

/// The value a definition's `magic-deleteall` is written as: no magic of
/// a type from a directory before this one counts.
pub(crate) const NO_MAGIC: &[u8] = b"__NOMAGIC__";

/// The deepest a suffix tree or a matchlet's children nest: the reader
/// refuses a cache deeper, as one made to be read without end, and the
/// compiler a suffix longer, so that every cache written reads back.
pub(crate) const DEEPEST: usize = 256;

/// The most bytes [`Database::sniff_length`] asks a caller to read: a
/// crafted cache's rule at the end of the four-byte offsets would ask for
/// 4 GiB, and a definition's furthest, an ISO 9660 image's, is near 32 KiB.
const SNIFFED_AT_MOST: usize = 1024 * 1024;

/// How many of a content's first bytes text is told from binary data by:
/// the specification's 128.
pub(crate) const TEXT_SNIFFED: usize = 128;

/// The database one cache holds: every list of the cache, each in the
/// order of its meaning -- the globs by their pattern, the magic as it is
/// tried -- so that two caches of the same definitions are equal however
/// their writers laid them out.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Database {
    /// Each alias and the type it names.
    pub(crate) aliases: BTreeMap<String, String>,
    /// Each type's parents, in the order its definitions name them.
    pub(crate) parents: BTreeMap<String, Vec<String>>,
    /// The globs, literal, suffix and full alike, in their order.
    pub(crate) globs: Vec<Glob>,
    /// The magic, in the order it is tried.
    pub(crate) magic: Vec<Magic>,
    /// The type of an XML document by its root element's namespace and
    /// local name.
    pub(crate) namespaces: BTreeMap<(String, String), String>,
    /// Each type's icon, where its definition names one.
    pub(crate) icons: BTreeMap<String, String>,
    /// Each type's generic icon, where its definition names one.
    pub(crate) generic_icons: BTreeMap<String, String>,
    /// Every type defined.
    pub(crate) types: BTreeSet<String>,
    /// The globs arranged for a name's lookup, made from them the first
    /// time a name is asked about.
    pub(crate) arranged: Arranged,
}

/// The globs arranged for a name's lookup: the literal names and the
/// suffixes each by its text, so that a name is looked up by its own
/// suffixes rather than against every glob, and every other pattern taken
/// apart into its characters once. Made from the globs, it is no part of a
/// database's meaning: two databases equal by their lists are equal.
#[derive(Debug, Clone, Default)]
pub(crate) struct Arranged(OnceLock<Lookup>);

impl PartialEq for Arranged {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Arranged {}

/// The globs by how a name is looked up in them, each an index of
/// [`Database::globs`].
#[derive(Debug, Clone, Default)]
pub(crate) struct Lookup {
    /// The literal names, each by its text.
    pub(crate) literal: HashMap<String, Vec<usize>>,
    /// The suffixes, each by its text after the `*`.
    pub(crate) suffix: HashMap<String, Vec<usize>>,
    /// Every other pattern, in characters.
    pub(crate) full: Vec<(Vec<char>, usize)>,
}

impl Arranged {
    /// The lookup of `globs`, made the first time it is asked for.
    pub(crate) fn of(&self, globs: &[Glob]) -> &Lookup {
        self.0.get_or_init(|| {
            let mut lookup = Lookup::default();
            for (index, glob) in globs.iter().enumerate() {
                if glob.pattern == NO_GLOBS {
                    continue;
                }
                match Kind::of(&glob.pattern) {
                    Kind::Literal => lookup
                        .literal
                        .entry(glob.pattern.clone())
                        .or_default()
                        .push(index),
                    Kind::Suffix => lookup
                        .suffix
                        .entry(glob.pattern[1..].to_owned())
                        .or_default()
                        .push(index),
                    Kind::Full => lookup.full.push((glob.pattern.chars().collect(), index)),
                }
            }
            lookup
        })
    }
}

/// A glob: a pattern of names and the type it gives a name it matches.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Glob {
    /// The pattern, as fnmatch(3) reads one: in lower case, where it is
    /// not case-sensitive.
    pub pattern: String,
    /// The type.
    pub mime_type: String,
    /// Its weight, from 0 to 100: of two globs that match, the heavier
    /// wins.
    pub weight: u8,
    /// Whether it matches a name only in its own case.
    pub case_sensitive: bool,
}

/// A rule of magic: the type of content that any of its matchlets matches.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Magic {
    /// Its priority, from 0 to 100: a rule of a higher one is tried first.
    pub priority: u32,
    /// The type.
    pub mime_type: String,
    /// Its matchlets.
    pub matchlets: Vec<Matchlet>,
}

/// A matchlet: a value looked for in a range of the content, and the
/// matchlets of which one must match as well where it does.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Matchlet {
    /// The first offset the value may stand at.
    pub offset: u32,
    /// How many offsets from the first it may stand at.
    pub range: u32,
    /// The size of the groups of bytes a little-endian machine swaps
    /// before it compares: 1 for none, 2 or 4 for a `host16` or a `host32`
    /// value.
    pub word_size: u32,
    /// The value, as the definition gives it: big-endian for a number.
    pub value: Vec<u8>,
    /// The bits of each byte compared, as long as the value; all where
    /// there is none.
    pub mask: Option<Vec<u8>>,
    /// The matchlets of which one must match as well.
    pub children: Vec<Matchlet>,
}

/// Where a glob's pattern is looked up: a literal name, a suffix after a
/// leading `*`, or by fnmatch(3) (update-mime-database's `glob_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A name with no wildcard.
    Literal,
    /// `*` and a suffix with no wildcard.
    Suffix,
    /// Any other.
    Full,
}

impl Kind {
    /// The kind of `pattern`.
    pub(crate) fn of(pattern: &str) -> Self {
        let mut suffix = false;
        for (index, character) in pattern.chars().enumerate() {
            match character {
                '*' if index == 0 => suffix = true,
                '\\' | '[' | '?' | '*' => return Self::Full,
                _ => {}
            }
        }
        if suffix { Self::Suffix } else { Self::Literal }
    }
}

impl Magic {
    /// Whether it is a definition's `magic-deleteall`, which matches no
    /// content.
    pub(crate) fn deletes(&self) -> bool {
        self.priority == 0
            && self.matchlets.len() == 1
            && self
                .matchlets
                .iter()
                .all(|matchlet| matchlet.value == NO_MAGIC)
    }
}

impl Matchlet {
    /// How far into the content it and its children may look:
    /// update-mime-database's extent, the value's length past the end of
    /// its range.
    fn extent(&self) -> u64 {
        let own = u64::from(self.offset)
            + u64::from(self.range)
            + u64::try_from(self.value.len()).unwrap_or(u64::MAX);
        self.children.iter().map(Self::extent).fold(own, u64::max)
    }
}

impl Database {
    /// Its lists put in the order of their meaning: the globs by their
    /// pattern, and of one pattern in the order they were defined in, the
    /// suffix globs of one pattern and type as one, where the first came,
    /// at the heaviest weight (the cache's tree holds one leaf for them);
    /// the magic as it is tried -- a `magic-deleteall` first, then by
    /// priority, highest first, then by type.
    ///
    /// The order of one pattern's globs is the one rule a tie is broken
    /// by: of the globs a name matches that are of one weight and one
    /// length, the first defined names its type ([`Database::guess`]),
    /// as GLib answers over update-mime-database's cache, whose tree lays a
    /// suffix's leaves in the order the packages, by their names, defined
    /// them -- measured, not read: of 80 pairs of types each defined both
    /// ways round, GIO named the first defined every time (finding
    /// norms-r27-1, 2026-12-31).
    pub(crate) fn ordered(mut self) -> Self {
        self.arranged = Arranged::default();
        self.globs
            .sort_by(|one, other| one.pattern.cmp(&other.pattern));
        let mut globs: Vec<Glob> = Vec::with_capacity(self.globs.len());
        for glob in self.globs {
            let held = globs
                .iter_mut()
                .rev()
                .take_while(|held| held.pattern == glob.pattern)
                .find(|held| {
                    Kind::of(&glob.pattern) == Kind::Suffix && held.mime_type == glob.mime_type
                });
            match held {
                Some(held) => held.weight = held.weight.max(glob.weight),
                None => globs.push(glob),
            }
        }
        self.globs = globs;
        self.magic.sort_by(|one, other| {
            other
                .deletes()
                .cmp(&one.deletes())
                .then(other.priority.cmp(&one.priority))
                .then_with(|| one.mime_type.cmp(&other.mime_type))
                .then_with(|| one.matchlets.cmp(&other.matchlets))
        });
        self
    }

    /// The type `mime_type` is an alias of, or itself where it is none.
    #[must_use]
    pub fn unaliased<'a>(&'a self, mime_type: &'a str) -> &'a str {
        self.aliases
            .get(mime_type)
            .map_or(mime_type, String::as_str)
    }

    /// Whether `mime_type` is `ancestor` or a subclass of it, each by its
    /// own name ([`Database::unaliased`]): by the parents the definitions
    /// name, and by the specification's implicit rules -- every `text`
    /// type is `text/plain`, every type but the `inode` ones is
    /// `application/octet-stream` -- and, as GIO answers it, every type of
    /// a media is that media's `*`, `image/*` say.
    #[must_use]
    pub fn is_a(&self, mime_type: &str, ancestor: &str) -> bool {
        let ancestor = self.unaliased(ancestor);
        let mut seen = BTreeSet::new();
        let mut open = vec![self.unaliased(mime_type)];
        while let Some(mime_type) = open.pop() {
            if mime_type == ancestor
                || ancestor.strip_suffix("/*").is_some_and(|media| {
                    mime_type
                        .split_once('/')
                        .is_some_and(|(own, _)| own == media)
                })
                || (ancestor == TEXT && mime_type.starts_with("text/"))
                || (ancestor == UNKNOWN && !mime_type.starts_with("inode/"))
            {
                return true;
            }
            for parent in self.parents(mime_type) {
                let parent = self.unaliased(parent);
                if seen.insert(parent) {
                    open.push(parent);
                }
            }
        }
        false
    }

    /// The parents the definitions name for `mime_type`, by its own name,
    /// in their order; none of the implicit ones.
    #[must_use]
    pub fn parents(&self, mime_type: &str) -> &[String] {
        self.parents
            .get(self.unaliased(mime_type))
            .map_or(&[], Vec::as_slice)
    }

    /// The icon the definition of `mime_type` names, where it names one.
    #[must_use]
    pub fn icon(&self, mime_type: &str) -> Option<&str> {
        self.icons.get(mime_type).map(String::as_str)
    }

    /// The generic icon of `mime_type`: the one its definition names, else
    /// its media's, `image-x-generic` for `image/png` (the specification's
    /// `generic-icon`).
    #[must_use]
    pub fn generic_icon(&self, mime_type: &str) -> String {
        self.generic_icons.get(mime_type).map_or_else(
            || {
                let media = mime_type
                    .split_once('/')
                    .map_or(mime_type, |(media, _)| media);
                format!("{media}-x-generic")
            },
            String::clone,
        )
    }

    /// The names an icon theme is asked for the icon of `mime_type`, the
    /// first it has winning: its definition's icon, where it names one;
    /// the type with its `/` a `-`, `image-png`; its generic icon -- each
    /// once, as GIO names them.
    #[must_use]
    pub fn icon_names(&self, mime_type: &str) -> Vec<String> {
        let mut names: Vec<String> = Vec::with_capacity(3);
        for name in self
            .icon(mime_type)
            .map(str::to_owned)
            .into_iter()
            .chain([mime_type.replace('/', "-"), self.generic_icon(mime_type)])
        {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names
    }

    /// The type of an XML document whose root element is `local` in the
    /// namespace `namespace`, where a definition names it.
    #[must_use]
    pub fn root_type(&self, namespace: &str, local: &str) -> Option<&str> {
        self.namespaces
            .get(&(namespace.to_owned(), local.to_owned()))
            .map(String::as_str)
    }

    /// Every alias and the type it names, in order of the alias.
    pub fn aliases(&self) -> impl Iterator<Item = (&str, &str)> {
        self.aliases
            .iter()
            .map(|(alias, mime_type)| (alias.as_str(), mime_type.as_str()))
    }

    /// Every root element a definition names -- its namespace and local
    /// name -- and the type of a document it roots, in order.
    pub fn root_types(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.namespaces
            .iter()
            .map(|((namespace, local), mime_type)| {
                (namespace.as_str(), local.as_str(), mime_type.as_str())
            })
    }

    /// Every type defined, in order.
    pub fn types(&self) -> impl Iterator<Item = &str> {
        self.types.iter().map(String::as_str)
    }

    /// The globs, in order.
    #[must_use]
    pub fn globs(&self) -> &[Glob] {
        &self.globs
    }

    /// The magic, in the order it is tried.
    #[must_use]
    pub fn magic(&self) -> &[Magic] {
        &self.magic
    }

    /// How many bytes of a file's start [`Database::guess`] looks at: the
    /// read a caller makes before it asks, the cache's `MAX_EXTENT` -- at
    /// least the 128 the text is told from binary data by, at most 1 MiB,
    /// past which a crafted cache's rule is not looked for.
    #[must_use]
    pub fn sniff_length(&self) -> usize {
        usize::try_from(self.max_extent()).map_or(SNIFFED_AT_MOST, |extent| {
            extent.clamp(TEXT_SNIFFED, SNIFFED_AT_MOST)
        })
    }

    /// The furthest any rule of magic looks: the cache's `MAX_EXTENT`, as
    /// update-mime-database writes it.
    pub(crate) fn max_extent(&self) -> u64 {
        self.magic
            .iter()
            .flat_map(|magic| &magic.matchlets)
            .map(Matchlet::extent)
            .max()
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests;
