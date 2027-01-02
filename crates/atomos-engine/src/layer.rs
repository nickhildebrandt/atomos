// SPDX-License-Identifier: Apache-2.0

//! What a step did, as bytes.
//!
//! A step's result is the set of paths it touched and what it left at each of
//! them — one path gone, another rewritten, a third made. That set is what the
//! cache stores under the step's key, and applying it to an image in the state
//! the step started from produces the state it would have ended in.
//!
//! ## Why this format rather than tar
//!
//! A tar is a format for shipping a tree; this is a record of a change to one,
//! and the difference is the thing tar has no word for: **a path that is not
//! there any more**. Container images answer that with whiteout files — a
//! convention layered on top of a format that cannot express it — and reading
//! one back means knowing the convention, the two spellings of it, and what
//! `.wh..wh..opq` does to a directory.
//!
//! This is read and written by one program, so it says what it means: an entry
//! is a path and either what is at it or nothing. Every field is
//! length-prefixed, so nothing can be written to look like the start of
//! another field, and everything is in path order, so the same change produces
//! the same bytes (§13).
//!
//! Before the paths, the packages atomos built that the step installed
//! ([`Built`]): what the build's record names each by, which the image holds
//! beside its tree rather than in it, so a step from the cache has to bring
//! them back as a step that ran would have noted them. The image's record of
//! units ([`Rootfs::placed_units`]) is held beside the tree too, and comes
//! back the same way, by a mark on each path the unit builder placed. After
//! them, for the same reason, the directories laying a package's archive
//! made below a link that names nothing ([`Implied`]), which the build says;
//! and how the image's base was laid, where the step laid it ([`Laid`]):
//! the build's record of it, which the accounts the base fixes are read
//! from.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use atomos_modulekit::base::{Fixed, Laid, RecipeBase};
use atomos_modulekit::packages::{Built, Implied};
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
use atomos_objects::{RecipeName, RecipeVersion};

/// What the bytes start with, so that something else is refused rather than
/// decoded into an image: the format's name, and no number of a form, as
/// none is written before 1.0 (Q-535). A layer of another form is never read
/// as this one: the cache keys a layer by an epoch of the code that wrote
/// it (decision 0159), so a changed writer finds no layer of the old.
const MAGIC: &[u8; 13] = b"atomos-layer\n";

/// What kind of thing an entry records.
const GONE: u8 = 0;
const FILE: u8 = 1;
const DIRECTORY: u8 = 2;
const SYMLINK: u8 = 3;
const HARD_LINK: u8 = 4;

/// Set in an entry's kind when a module wrote the path itself, rather than a
/// package in the sandbox: which module wrote which file is checked against
/// these (§11c), and a step from the cache has to say the same as one that
/// ran.
const BY_A_MODULE: u8 = 0x80;

/// Set in an entry's kind when the unit builder placed what is at the path
/// ([`Rootfs::placed_units`]): a step from the cache puts it back into the
/// image's record of units, as the step that ran placed it there, and a
/// layer that sets it on anything but a file or a link in systemd's
/// directories is refused as
/// it is read. Read only from what the cache keeps: what the sandbox hands
/// back notes nothing ([`read_from`]).
const BY_THE_UNIT_BUILDER: u8 = 0x40;

/// How a layer says the step laid the image's base: not at all, from
/// Debian's packages, or from the line's recipes, which their names and
/// what they fix follow.
const NO_BASE: u8 = 0;
const DEBIAN_BASE: u8 = 1;
const RECIPE_BASE: u8 = 2;

/// Why a layer could not be read back.
///
/// Every one of these means the same thing to a build — do the work instead —
/// so they are here for the message rather than for the handling.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not a layer: it does not begin with the format's name.
    #[error("not a layer: it does not begin with \"atomos-layer\"")]
    Foreign,

    /// A layer that stops in the middle of something.
    #[error("a layer that ends in the middle of {what}")]
    Truncated {
        /// What it was in the middle of.
        what: &'static str,
    },

    /// A layer whose bytes could not be read, as opposed to ones that were
    /// read and are wrong.
    #[error("a layer that could not be read")]
    Unread(#[source] std::io::Error),

    /// A layer naming something the image cannot hold.
    #[error("a layer that names {path:?}, which an image cannot hold: {why}")]
    Unusable {
        /// The path, as the layer spells it.
        path: String,
        /// What is wrong with it.
        why: String,
    },

    /// A layer noting a package atomos built that no record could name by
    /// it.
    #[error("a layer that notes {name:?} as a package atomos built, with {why}")]
    Unnoted {
        /// The package's name, as the layer spells it.
        name: String,
        /// What is wrong with the note.
        why: &'static str,
    },

    /// A layer noting a base laid from the line's recipes by a recipe no
    /// line could hold, named by what it was read as and why it is none,
    /// never by the text (C-SECRET-1).
    #[error("a layer that notes a base laid from a recipe's {what} that is none: {why}")]
    Unbased {
        /// What it was read as: a recipe's name or its version.
        what: &'static str,
        /// What is wrong with it.
        why: &'static str,
    },

    /// A layer that read back whole and could not be put back: the image has
    /// been changed part of the way. Unlike the others, this is not a miss —
    /// running the step over a tree that is half one state and half another is
    /// not what the step would do anyway.
    #[error("the layer could not be put back at {path:?}, part of the way through: {why}")]
    Midway {
        /// The path, as the layer spells it.
        path: String,
        /// What is wrong with it.
        why: String,
    },
}

/// Everything a step did, in the order the image keeps it, with what its
/// module wrote itself marked as such.
#[must_use]
pub fn encode(image: &Rootfs, changed: &BTreeSet<String>, by_module: &BTreeSet<String>) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded_len(image, changed));
    encode_into(&mut out, image, changed, by_module);
    out
}

/// How many bytes [`encode`] writes, worked out before it writes them.
///
/// A package step's layer is a few hundred megabytes, and a buffer grown as
/// it goes copies itself each time it doubles and can end up nearly twice the
/// size of what is in it.
#[must_use]
pub fn encoded_len(image: &Rootfs, changed: &BTreeSet<String>) -> usize {
    let field = |bytes: usize| 8 + bytes;
    MAGIC.len()
        + 8
        + image
            .built()
            .iter()
            .map(|built| {
                [
                    &built.name,
                    &built.version,
                    &built.architecture,
                    &built.sha256,
                    &built.source,
                ]
                .iter()
                .map(|text| field(text.len()))
                .sum::<usize>()
            })
            .sum::<usize>()
        + 8
        + image
            .implied()
            .iter()
            .map(|implied| {
                implied_fields(implied)
                    .iter()
                    .map(|text| field(text.len()))
                    .sum::<usize>()
            })
            .sum::<usize>()
        + {
            let mut base = Vec::new();
            encoded_base(&mut base, image.base());
            base.len()
        }
        + changed
            .iter()
            .map(|path| {
                field(path.len())
                    + 1
                    + image.entries().get(path).map_or(0, |entry| {
                        12 + match &entry.content {
                            Content::File(bytes) => field(bytes.len()),
                            Content::Symlink(target) | Content::HardLink(target) => {
                                field(target.len())
                            }
                            Content::Directory => 0,
                        } + 8
                            + entry
                                .xattrs
                                .iter()
                                .map(|(name, value)| field(name.len()) + field(value.len()))
                                .sum::<usize>()
                    })
            })
            .sum::<usize>()
}

/// [`encode`], after whatever `out` already holds: a prefix the caller fills
/// in afterwards, such as the hash a cache entry is sealed with, so that the
/// layer is never copied to make room for it.
pub fn encode_into(
    out: &mut Vec<u8>,
    image: &Rootfs,
    changed: &BTreeSet<String>,
    by_module: &BTreeSet<String>,
) {
    encoded(out, image, changed, by_module);
}

/// [`encode`], onto a writer as it goes rather than into memory first: what
/// the sandbox hands back after a large package is hundreds of megabytes, and
/// holding it written down beside itself would be holding it twice.
///
/// # Errors
///
/// What the writer said.
pub fn write(
    to: impl Write,
    image: &Rootfs,
    changed: &BTreeSet<String>,
    by_module: &BTreeSet<String>,
) -> Result<(), std::io::Error> {
    let mut out = Writing {
        to: std::io::BufWriter::with_capacity(BUFFERED, to),
        failed: None,
    };
    encoded(&mut out, image, changed, by_module);
    match out.failed {
        Some(error) => Err(error),
        None => out.to.flush(),
    }
}

/// How much of a layer is written or read at a time on its way to or from a
/// file.
const BUFFERED: usize = 1 << 20;

/// Where an encoded layer goes.
trait Out {
    /// Append, as far as this place can take it.
    fn put(&mut self, bytes: &[u8]);
}

impl Out for Vec<u8> {
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

/// A writer, remembering the first thing it refused: the encoder writes in
/// small pieces, and asking after each one would be asking a hundred thousand
/// times what one answer at the end says.
struct Writing<W: Write> {
    to: W,
    failed: Option<std::io::Error>,
}

impl<W: Write> Out for Writing<W> {
    fn put(&mut self, bytes: &[u8]) {
        if self.failed.is_none()
            && let Err(error) = self.to.write_all(bytes)
        {
            self.failed = Some(error);
        }
    }
}

/// What changed at `changed` of `image`, as a layer says it -- and none of
/// the notes a step brings back: no package atomos built, no directory
/// made below a link, no base laid, no path a module wrote. What an action
/// after the steps changed in the tree, which notes none (the image's
/// caches, roadmap M15.79), put back by [`apply`] as any layer is.
#[must_use]
pub fn encode_paths(image: &Rootfs, changed: &BTreeSet<String>) -> Vec<u8> {
    let mut out = Vec::new();
    out.put(MAGIC);
    out.put(&0_u64.to_le_bytes());
    out.put(&0_u64.to_le_bytes());
    encoded_base(&mut out, None);
    encoded_paths(&mut out, image, changed, &BTreeSet::new());
    out
}

fn encoded(
    out: &mut impl Out,
    image: &Rootfs,
    changed: &BTreeSet<String>,
    by_module: &BTreeSet<String>,
) {
    out.put(MAGIC);
    out.put(&(image.built().len() as u64).to_le_bytes());
    for built in image.built() {
        for text in [
            &built.name,
            &built.version,
            &built.architecture,
            &built.sha256,
            &built.source,
        ] {
            field(out, text.as_bytes());
        }
    }
    out.put(&(image.implied().len() as u64).to_le_bytes());
    for implied in image.implied() {
        for text in implied_fields(implied) {
            field(out, text.as_bytes());
        }
    }
    encoded_base(out, image.base());
    encoded_paths(out, image, changed, by_module);
}

/// Each path of `changed`, as `image` holds it now or gone, marked where a
/// module wrote it or the unit builder placed it.
fn encoded_paths(
    out: &mut impl Out,
    image: &Rootfs,
    changed: &BTreeSet<String>,
    by_module: &BTreeSet<String>,
) {
    for path in changed {
        field(out, path.as_bytes());
        let mark = if by_module.contains(path) {
            BY_A_MODULE
        } else {
            0
        } | if image.placed_units().contains_key(path) {
            BY_THE_UNIT_BUILDER
        } else {
            0
        };
        match image.entries().get(path) {
            None => out.put(&[GONE | mark]),
            Some(entry) => {
                out.put(&[mark
                    | match entry.content {
                        Content::File(_) => FILE,
                        Content::Directory => DIRECTORY,
                        Content::Symlink(_) => SYMLINK,
                        Content::HardLink(_) => HARD_LINK,
                    }]);
                out.put(&entry.mode.to_le_bytes());
                out.put(&entry.owner.uid.to_le_bytes());
                out.put(&entry.owner.gid.to_le_bytes());

                match &entry.content {
                    Content::File(bytes) => field(out, bytes),
                    Content::Symlink(target) | Content::HardLink(target) => {
                        field(out, target.as_bytes());
                    }
                    Content::Directory => {}
                }

                // The attributes last, because they are the part that is
                // usually empty and the part a reader can skip over in one
                // count.
                out.put(&(entry.xattrs.len() as u64).to_le_bytes());
                for (name, value) in &entry.xattrs {
                    field(out, name.as_bytes());
                    field(out, value);
                }
            }
        }
    }
}

/// How the step laid the image's base, where it did: a kind, and for a
/// base laid from the line's recipes, each recipe with its version and
/// every account and group it fixes, in the record's order.
fn encoded_base(out: &mut impl Out, base: Option<&Laid>) {
    let base = match base {
        None => return out.put(&[NO_BASE]),
        Some(Laid::Debian) => return out.put(&[DEBIAN_BASE]),
        Some(Laid::Recipes(base)) => base,
    };
    out.put(&[RECIPE_BASE]);
    out.put(&(base.recipes.len() as u64).to_le_bytes());
    for (name, version) in &base.recipes {
        field(out, name.text().as_bytes());
        field(out, version.text().as_bytes());
    }
    for fixed in [&base.accounts, &base.groups] {
        out.put(&(fixed.len() as u64).to_le_bytes());
        for (name, fixed) in fixed {
            field(out, name.as_bytes());
            out.put(&fixed.id.to_le_bytes());
            field(out, fixed.recipe.text().as_bytes());
            field(out, fixed.version.text().as_bytes());
            field(out, fixed.file.as_bytes());
        }
    }
}

/// Put a layer back into an image.
///
/// The whole layer is read before the image is touched, so that a layer that
/// does not read back leaves the image as it was. Then what the step removed
/// goes first, the deepest paths first, and what it left goes after, in path
/// order: a step that replaced a directory with a link recorded the link
/// before the directory's contents had gone, and putting the link back first
/// would leave those contents with no way to reach them.
///
/// # Errors
///
/// [`Error::Midway`] if the image could not take what read back, which leaves
/// it changed part of the way; any other [`Error`] if the bytes are not a
/// layer, which leaves it untouched.
///
/// Answers which of the paths the step's module wrote itself. The packages
/// atomos built that the step noted, the directories it made below a link
/// that names nothing, and how it laid the image's base, are noted in the
/// image again.
pub fn apply(image: &mut Rootfs, bytes: &[u8]) -> Result<BTreeSet<String>, Error> {
    apply_from(image, bytes, bytes.len() as u64)
}

/// [`apply`], reading the layer's `length` bytes from `from` as it goes
/// rather than from bytes already in memory.
///
/// # Errors
///
/// As [`apply`], and [`Error::Unread`] when `from` could not be read.
#[expect(
    clippy::disallowed_methods,
    reason = "a cached step's result is put back exactly as the step left it, a package's units included, which only the cache does (ci/owners.tsv)"
)]
pub fn apply_from(
    image: &mut Rootfs,
    from: impl Read,
    length: u64,
) -> Result<BTreeSet<String>, Error> {
    let Said {
        built,
        implied,
        base,
        gone,
        kept,
        by_module,
        placed,
    } = read(Reader { from, left: length })?;
    for built in built {
        image.note_built(built);
    }
    for implied in implied {
        image.note_implied(implied);
    }
    if let Some(base) = base {
        image.note_base(base);
    }
    for path in gone.iter().rev() {
        // What the unit builder placed and the step took back is the
        // builder's to take away. What else the step took away in or above
        // systemd's directories or the kernel's, which no module removes -- a
        // link a package's script made and the package facility took back, a
        // package dpkg took away -- goes as the step's programs left it.
        let removed = if image.placed_units().contains_key(path) {
            image.remove_unit(&absolute(path), placing())
        } else {
            match image.remove(&absolute(path)) {
                Err(atomos_modulekit::rootfs::Error::Reserved { .. }) => image
                    .undergo(std::slice::from_ref(path), Vec::new())
                    .map(|()| 0),
                removed => removed,
            }
        };
        midway(path, removed)?;
    }
    for (path, entry) in kept {
        // Restored rather than written: this is a state that already existed,
        // and the checks a module's write goes through are about deciding
        // where to write, which nothing is deciding here. What the unit
        // builder placed goes back into the image's record of units.
        let restored = if placed.contains(&path) {
            image.restore_unit(&absolute(&path), entry, placing())
        } else {
            image.restore(&absolute(&path), entry)
        };
        midway(&path, restored)?;
    }
    Ok(by_module)
}

/// The grant to put back what the unit builder placed, for a step from the
/// cache.
#[expect(
    clippy::disallowed_methods,
    reason = "a step from the cache puts back what the unit builder placed into the image's \
              record of units, as the step that ran placed it (ci/owners.tsv, archreview-r16 \
              R16-5)"
)]
const fn placing() -> atomos_modulekit::rootfs::UnitGrant {
    atomos_modulekit::rootfs::UnitGrant::issue()
}

/// What the image made of one path of a layer being put back: refused, it is
/// [`Error::Midway`], naming the path.
fn midway<T>(path: &str, done: Result<T, atomos_modulekit::rootfs::Error>) -> Result<(), Error> {
    match done {
        Ok(_) => Ok(()),
        Err(error) => Err(Error::Midway {
            path: path.to_owned(),
            why: error.to_string(),
        }),
    }
}

/// What a layer says, read without being put anywhere: the paths taken away,
/// and the entries left with their paths.
pub(crate) type Record = (Vec<String>, Vec<(String, Entry)>);

/// What a layer says was taken away and what it left, read from `from` as it
/// arrives, without putting it anywhere: for what the sandbox hands back, which
/// the image [undergoes](atomos_modulekit::rootfs::Rootfs::undergo) rather than has
/// restored. Notes of built packages, of directories made below a link and
/// of how the base was laid are not among it: a program in the sandbox
/// notes none, and nothing it hands back is taken for one.
///
/// # Errors
///
/// As [`apply_from`], but for [`Error::Midway`]: nothing has been changed.
pub(crate) fn read_from(from: impl Read, length: u64) -> Result<Record, Error> {
    let Said { gone, kept, .. } = read(Reader { from, left: length })?;
    Ok((gone, kept))
}

/// What two layers of one step say differently, a line each, in the order
/// a layer says it: the packages atomos built it notes, the directories it
/// made below a link, then each path, by what of it differs -- what is at
/// it, its mode, its owner, its attributes, who wrote it -- or that only
/// one of the two changed it. A layer holds no time of a file's, so what
/// two such lines name is what the image itself would hold differently
/// (D-20261229-1656's comparison). A layer that does not read is said as
/// one line.
#[must_use]
pub fn differences(first: &[u8], second: &[u8]) -> Vec<String> {
    let said = |bytes: &[u8]| {
        read(Reader {
            from: bytes,
            left: bytes.len() as u64,
        })
    };
    let (one, other) = match (said(first), said(second)) {
        (Ok(one), Ok(other)) => (one, other),
        (Err(error), _) => {
            return vec![format!(
                "the first does not read: {}",
                atomos_error::said(&error)
            )];
        }
        (_, Err(error)) => {
            return vec![format!(
                "the second does not read: {}",
                atomos_error::said(&error)
            )];
        }
    };
    let mut lines = Vec::new();
    if one.built != other.built {
        lines.push("the packages atomos built that it notes".to_owned());
    }
    if one.implied != other.implied {
        lines.push("the directories it made below a link".to_owned());
    }
    let paths = |said: &Said| -> BTreeMap<String, Option<Entry>> {
        said.gone
            .iter()
            .map(|path| (path.clone(), None))
            .chain(
                said.kept
                    .iter()
                    .map(|(path, entry)| (path.clone(), Some(entry.clone()))),
            )
            .collect()
    };
    let (ones, others) = (paths(&one), paths(&other));
    let every: BTreeSet<&String> = ones.keys().chain(others.keys()).collect();
    for path in every {
        let aspects = match (ones.get(path), others.get(path)) {
            (Some(a), Some(b)) => {
                let mut aspects = differing(a.as_ref(), b.as_ref());
                if one.by_module.contains(path) != other.by_module.contains(path) {
                    aspects.push("whether its module wrote it");
                }
                if one.placed.contains(path) != other.placed.contains(path) {
                    aspects.push("whether the unit builder placed it");
                }
                aspects
            }
            (Some(_), None) => vec!["changed by the first alone"],
            (None, _) => vec!["changed by the second alone"],
        };
        if !aspects.is_empty() {
            lines.push(format!("/{path}: {}", aspects.join(", ")));
        }
    }
    lines
}

/// What of one path two layers say differently: what is at it, its mode,
/// its owner and its attributes, or that one removed it.
fn differing(one: Option<&Entry>, other: Option<&Entry>) -> Vec<&'static str> {
    match (one, other) {
        (Some(a), Some(b)) => [
            (a.content != b.content, "what is at it"),
            (a.mode != b.mode, "its mode"),
            (a.owner != b.owner, "its owner"),
            (a.xattrs != b.xattrs, "its attributes"),
        ]
        .into_iter()
        .filter_map(|(differs, aspect)| differs.then_some(aspect))
        .collect(),
        (None, None) => Vec::new(),
        _ => vec!["removed by one alone"],
    }
}

/// Everything a layer says, in the order it says it.
struct Said {
    /// The packages atomos built that the step noted.
    built: Vec<Built>,
    /// The directories it made below a link that names nothing.
    implied: Vec<Implied>,
    /// How it laid the image's base, where it did.
    base: Option<Laid>,
    /// The paths a step removed.
    gone: Vec<String>,
    /// The entries it left, with their paths.
    kept: Vec<(String, Entry)>,
    /// Which of either the step's module wrote itself.
    by_module: BTreeSet<String>,
    /// Which of the entries the unit builder placed.
    placed: BTreeSet<String>,
}

fn read(mut reader: Reader<impl Read>) -> Result<Said, Error> {
    let mut magic = [0u8; MAGIC.len()];
    match reader.fill(&mut magic, "the magic") {
        Ok(()) if magic == *MAGIC => {}
        Ok(()) | Err(Error::Truncated { .. }) => return Err(Error::Foreign),
        Err(error) => return Err(error),
    }
    let mut built = Vec::new();
    for _ in 0..reader.count("the packages atomos built")? {
        built.push(noted(&mut reader)?);
    }
    let mut implied = Vec::new();
    for _ in 0..reader.count("the directories made below a link")? {
        implied.push(Implied {
            package: reader.string("a made directory's package")?,
            member: reader.string("a made directory's member")?,
            link: reader.string("a made directory's link")?,
            target: reader.string("a made directory's link's target")?,
            directory: reader.string("a made directory's path")?,
        });
    }
    let base = based(&mut reader)?;
    let (mut gone, mut kept, mut by_module) = (Vec::new(), Vec::new(), BTreeSet::new());
    let mut placed = BTreeSet::new();

    while !reader.done() {
        let path = reader.string("a path")?;
        // Asked now, of the image's own rule, so that nothing is put back
        // before every path is known to be one the image can take.
        if let Err(error) = atomos_modulekit::rootfs::key_of(&absolute(&path)) {
            return Err(Error::Unusable {
                path,
                why: error.to_string(),
            });
        }
        let marked = reader.byte("a kind")?;
        let kind = marked & !(BY_A_MODULE | BY_THE_UNIT_BUILDER);
        if !matches!(kind, GONE | FILE | DIRECTORY | SYMLINK | HARD_LINK) {
            return Err(Error::Foreign);
        }
        if marked & BY_A_MODULE != 0 {
            by_module.insert(path.clone());
        }
        if marked & BY_THE_UNIT_BUILDER != 0 {
            // What the builder places: a file or a link, in systemd's
            // directories -- asked now, so that nothing is put back first.
            if !matches!(kind, FILE | SYMLINK)
                || !atomos_config::schema::in_systemd_s_directories(&path)
            {
                return Err(Error::Unusable {
                    path,
                    why: "marked as the unit builder's, and no file or link in systemd's \
                          directories, which are all it places"
                        .to_owned(),
                });
            }
            placed.insert(path.clone());
        }
        if kind == GONE {
            gone.push(path);
            continue;
        }

        let mode = reader.number("a mode")?;
        let uid = reader.number("an owner")?;
        let gid = reader.number("a group")?;
        // A kind known above, and not GONE: what is left is a hard link.
        let content = match kind {
            FILE => Content::File(reader.bytes("a file's contents")?),
            DIRECTORY => Content::Directory,
            SYMLINK => Content::Symlink(reader.string("a link's target")?),
            _ => Content::HardLink(reader.string("a link's target")?),
        };

        let count = reader.count("the attributes")?;
        let mut xattrs = BTreeMap::new();
        for _ in 0..count {
            let name = reader.string("an attribute's name")?;
            xattrs.insert(name, reader.bytes("an attribute's value")?);
        }

        kept.push((
            path,
            Entry {
                content,
                mode,
                owner: Owner::user(uid, gid),
                xattrs,
            },
        ));
    }
    Ok(Said {
        built,
        implied,
        base,
        gone,
        kept,
        by_module,
        placed,
    })
}

/// How the step laid the image's base, as a layer notes it
/// ([`encoded_base`]): a kind no layer writes is no layer's, and a recipe's
/// name or version is held to the line's grammar.
fn based(reader: &mut Reader<impl Read>) -> Result<Option<Laid>, Error> {
    match reader.byte("how the base was laid")? {
        NO_BASE => return Ok(None),
        DEBIAN_BASE => return Ok(Some(Laid::Debian)),
        RECIPE_BASE => {}
        _ => return Err(Error::Foreign),
    }
    let mut base = RecipeBase::default();
    for _ in 0..reader.count("the recipes the base was laid from")? {
        let (name, version) = recipe(reader)?;
        base.recipes.insert(name, version);
    }
    for fixed in [&mut base.accounts, &mut base.groups] {
        for _ in 0..reader.count("the names the base fixes")? {
            let name = reader.string("a fixed name")?;
            let id = reader.number("a fixed name's id")?;
            let (recipe, version) = recipe(reader)?;
            let file = reader.string("a fixed name's file")?;
            fixed.insert(
                name,
                Fixed {
                    id,
                    recipe,
                    version,
                    file,
                },
            );
        }
    }
    Ok(Some(Laid::Recipes(base)))
}

/// A recipe a base was laid from, as a layer notes it: its name and its
/// version, each in the line's grammar.
fn recipe(reader: &mut Reader<impl Read>) -> Result<(RecipeName, RecipeVersion), Error> {
    let unbased = |what| {
        move |invalid: atomos_objects::Invalid| Error::Unbased {
            what,
            why: invalid.why,
        }
    };
    let name = RecipeName::read(&reader.string("a recipe's name")?).map_err(unbased("name"))?;
    let version =
        RecipeVersion::read(&reader.string("a recipe's version")?).map_err(unbased("version"))?;
    Ok((name, version))
}

/// One package atomos built, as a layer notes it: five fields, none empty,
/// its SHA-256 in lowercase hexadecimal.
fn noted(reader: &mut Reader<impl Read>) -> Result<Built, Error> {
    let built = Built {
        name: reader.string("a built package's name")?,
        version: reader.string("a built package's version")?,
        architecture: reader.string("a built package's architecture")?,
        sha256: reader.string("a built package's SHA-256")?,
        source: reader.string("a built package's source")?,
    };
    let unnoted = |why| Error::Unnoted {
        name: built.name.clone(),
        why,
    };
    let digest = built.sha256.len() == 64
        && built
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !digest {
        return Err(unnoted("no SHA-256 in lowercase hexadecimal"));
    }
    if [
        &built.name,
        &built.version,
        &built.architecture,
        &built.source,
    ]
    .iter()
    .any(|field| field.is_empty())
    {
        return Err(unnoted("a field left empty"));
    }
    Ok(built)
}

/// The fields of a directory made below a link, in the order a layer holds
/// them.
fn implied_fields(implied: &Implied) -> [&String; 5] {
    [
        &implied.package,
        &implied.member,
        &implied.link,
        &implied.target,
        &implied.directory,
    ]
}

/// A layer names paths the way the image keeps them; the image is written
/// through absolute ones.
fn absolute(path: &str) -> String {
    format!("/{path}")
}

/// One length-prefixed field.
fn field(out: &mut impl Out, bytes: &[u8]) {
    out.put(&(bytes.len() as u64).to_le_bytes());
    out.put(bytes);
}

/// Reading the same fields back, with every end-of-input a named failure
/// rather than a panic.
struct Reader<R> {
    /// Where the layer comes from.
    from: R,
    /// How much of it is left, which nothing in it may promise more than.
    left: u64,
}

impl<R: Read> Reader<R> {
    fn done(&self) -> bool {
        self.left == 0
    }

    /// Exactly enough to fill `buffer`, out of what is left.
    fn fill(&mut self, buffer: &mut [u8], what: &'static str) -> Result<(), Error> {
        let wanted = buffer.len() as u64;
        if wanted > self.left {
            return Err(Error::Truncated { what });
        }
        self.from.read_exact(buffer).map_err(|error| {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                Error::Truncated { what }
            } else {
                Error::Unread(error)
            }
        })?;
        self.left -= wanted;
        Ok(())
    }

    fn byte(&mut self, what: &'static str) -> Result<u8, Error> {
        let mut byte = [0u8; 1];
        self.fill(&mut byte, what)?;
        Ok(byte[0])
    }

    fn number(&mut self, what: &'static str) -> Result<u32, Error> {
        let mut bytes = [0u8; 4];
        self.fill(&mut bytes, what)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn count(&mut self, what: &'static str) -> Result<u64, Error> {
        let mut bytes = [0u8; 8];
        self.fill(&mut bytes, what)?;
        let count = u64::from_le_bytes(bytes);
        // A count is a promise about how much follows; one larger than what is
        // left is a layer that ends in the middle of itself, and believing it
        // would mean allocating for something that is not there.
        if count > self.left {
            return Err(Error::Truncated { what });
        }
        Ok(count)
    }

    fn bytes(&mut self, what: &'static str) -> Result<Vec<u8>, Error> {
        let length = self.count(what)?;
        let wanted = usize::try_from(length).map_err(|_| Error::Truncated { what })?;
        // Read into room that was never filled with zeros first: a file's
        // contents are every byte of most of a layer, and writing each twice
        // was writing a layer twice.
        let mut bytes = Vec::with_capacity(wanted);
        std::io::Read::take(&mut self.from, length)
            .read_to_end(&mut bytes)
            .map_err(Error::Unread)?;
        if bytes.len() != wanted {
            return Err(Error::Truncated { what });
        }
        self.left -= length;
        Ok(bytes)
    }

    fn string(&mut self, what: &'static str) -> Result<String, Error> {
        let bytes = self.bytes(what)?;
        String::from_utf8(bytes).map_err(|_| Error::Truncated { what })
    }
}
