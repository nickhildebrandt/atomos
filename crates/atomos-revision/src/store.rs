// SPDX-License-Identifier: Apache-2.0

//! A repository's objects where Git keeps them: loose, each a file of its
//! own under `objects/`, deflated; and packed, in the packs under
//! `objects/pack/`, found through each pack's index and, where an object is
//! a delta, made from its base. The directories `objects/info/alternates`
//! names are searched after the repository's own, as Git searches them.

use std::fs::File;
use std::io::Read as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use flate2::read::ZlibDecoder;

use crate::object::{self, Kind, Name};
use crate::pack::{self, Header};

/// The most deltas one object is made through. Git's own bound, `pack.depth`,
/// is 4095 at most: a chain longer than this is a loop in a broken pack.
const DEPTH: usize = 4096;

/// The most an object and everything it is made from may hold, inflated --
/// its bases, its deltas and itself: 16 MiB. What is read is `HEAD`'s
/// commit and the objects its deltas are made from, which are commits too
/// (Git deltas an object against one of its own kind only), each some
/// hundreds of bytes; more is a broken pack, or one made to exhaust
/// whoever reads it, and nothing to allocate for.
pub const BUDGET: usize = 16 << 20;

/// What went wrong reading an object.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file of the store could not be read.
    #[error("{} cannot be read", .0.display())]
    Unreadable(PathBuf, #[source] std::io::Error),
    /// The object is in none of the store's directories.
    #[error("the object {0} is in no directory of the repository's objects")]
    Absent(String),
    /// A loose object's envelope is broken.
    #[error("the loose object {0} is malformed")]
    Loose(String, #[source] object::Error),
    /// A pack's index, or an object's header in a pack, is broken.
    #[error("{} is malformed", .0.display())]
    Pack(PathBuf, #[source] pack::Error),
    /// A delta does not apply to its base.
    #[error("a delta of {0} does not apply to its base")]
    Delta(String, #[source] crate::delta::Error),
    /// An object is not the length its header says, or a delta chain too long.
    #[error("the object {0} is not as its pack describes it")]
    Broken(String),
    /// An object, with what it is made from, holds more than [`BUDGET`].
    #[error(
        "the object {0} and what it is made from hold more than {BUDGET} bytes, which no commit does"
    )]
    Large(String),
    /// What was read is not the object asked for.
    #[error("what was read as {0} is another object")]
    Mismatch(String),
}

/// One pack: where it is, and its index, read.
#[derive(Debug)]
struct Pack {
    /// The pack's own file.
    path: PathBuf,
    /// Its index.
    index: pack::Index,
}

/// One directory of objects, with its packs.
#[derive(Debug)]
struct Directory {
    /// The directory itself, `objects/`.
    path: PathBuf,
    /// Its packs, by name.
    packs: Vec<Pack>,
}

/// A repository's objects, opened: every directory of them and every pack's
/// index read.
#[derive(Debug)]
pub struct Store {
    /// The repository's own directory, then each alternate.
    directories: Vec<Directory>,
}

impl Store {
    /// The objects under `objects`, and under every directory its
    /// `info/alternates` names, and theirs in turn, five deep as Git
    /// follows them -- each with its packs' indexes read.
    ///
    /// # Errors
    ///
    /// [`Error`]: a directory, an alternates file or a pack's index that
    /// cannot be read, or an index that is malformed.
    pub fn open(objects: &Path) -> Result<Self, Error> {
        let mut places = vec![objects.to_path_buf()];
        alternates(objects, 0, &mut places)?;
        let directories = places
            .into_iter()
            .map(|path| {
                let packs = packs(&path)?;
                Ok(Directory { path, packs })
            })
            .collect::<Result<_, Error>>()?;
        Ok(Self { directories })
    }

    /// The object `name`: its kind and its bytes, held to its name.
    ///
    /// # Errors
    ///
    /// [`Error`]: it is in no directory, or what is there is broken or is
    /// another object.
    pub fn read(&self, name: &Name) -> Result<(Kind, Vec<u8>), Error> {
        let hexadecimal = hex::encode(name);
        let (kind, mut bytes, deltas) = match self.find(name)? {
            Found::Loose(kind, bytes) => (kind, bytes, Vec::new()),
            Found::Packed(pack, offset) => self.packed(pack, offset, &hexadecimal)?,
        };
        for delta in deltas.iter().rev() {
            bytes = crate::delta::apply(&bytes, delta, BUDGET)
                .map_err(|error| Error::Delta(hexadecimal.clone(), error))?;
        }
        if object::id(kind, &bytes) != *name {
            return Err(Error::Mismatch(hexadecimal));
        }
        Ok((kind, bytes))
    }

    /// Where the object `name` is: loose, read, or in a pack, at an offset.
    fn find(&self, name: &Name) -> Result<Found<'_>, Error> {
        let hexadecimal = hex::encode(name);
        let (fan, rest) = hexadecimal.split_at(2);
        for directory in &self.directories {
            let loose = directory.path.join(fan).join(rest);
            match File::open(&loose) {
                Ok(file) => {
                    let inflated = inflated(file, BUDGET, &loose)?;
                    if inflated.len() > BUDGET {
                        return Err(Error::Large(hexadecimal));
                    }
                    let (kind, bytes) = object::read(&inflated)
                        .map_err(|error| Error::Loose(hexadecimal.clone(), error))?;
                    return Ok(Found::Loose(kind, bytes.to_vec()));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(Error::Unreadable(loose, error)),
            }
            for pack in &directory.packs {
                if let Some(offset) = pack.index.offset(name) {
                    return Ok(Found::Packed(pack, offset));
                }
            }
        }
        Err(Error::Absent(hexadecimal))
    }

    /// The object at `offset` in `pack`, as a base and the deltas that make
    /// it from that base, the first to apply last: each delta's base
    /// followed -- back in the same pack, or by its name to wherever it
    /// is -- until an object of its own.
    fn packed<'s>(&'s self, mut pack: &'s Pack, mut at: u64, name: &str) -> Result<Unmade, Error> {
        let mut deltas: Vec<Vec<u8>> = Vec::new();
        // What the deltas read so far hold: the base and they share one budget.
        let mut spent = 0usize;
        loop {
            if deltas.len() >= DEPTH {
                return Err(Error::Broken(name.to_owned()));
            }
            let file = File::open(&pack.path)
                .map_err(|error| Error::Unreadable(pack.path.clone(), error))?;
            let mut head = [0u8; 32];
            let read = file
                .read_at(&mut head, at)
                .map_err(|error| Error::Unreadable(pack.path.clone(), error))?;
            let (header, used) = Header::read(&head[..read])
                .map_err(|error| Error::Pack(pack.path.clone(), error))?;
            let start = at + u64::try_from(used).unwrap_or(u64::MAX);
            let (size, base) = match header {
                Header::Whole { kind, size } => {
                    let bytes = inflate(&file, &pack.path, (start, size), BUDGET - spent, name)?;
                    return Ok((kind, bytes, deltas));
                }
                Header::OffsetDelta { size, back } => (size, Base::Offset(back)),
                Header::ReferenceDelta { size, base } => (size, Base::Named(base)),
            };
            let delta = inflate(&file, &pack.path, (start, size), BUDGET - spent, name)?;
            spent += delta.len();
            deltas.push(delta);
            match base {
                Base::Offset(back) => {
                    at = at
                        .checked_sub(back)
                        .filter(|_| back != 0)
                        .ok_or_else(|| Error::Broken(name.to_owned()))?;
                }
                Base::Named(base) => match self.find(&base)? {
                    Found::Loose(kind, bytes) => {
                        if bytes.len() > BUDGET - spent {
                            return Err(Error::Large(name.to_owned()));
                        }
                        return Ok((kind, bytes, deltas));
                    }
                    Found::Packed(found, offset) => {
                        pack = found;
                        at = offset;
                    }
                },
            }
        }
    }
}

/// An object not made yet: a base's kind and bytes, and the deltas that
/// make the object of it, the first to apply last.
type Unmade = (Kind, Vec<u8>, Vec<Vec<u8>>);

/// Where an object was found.
enum Found<'s> {
    /// Loose: its kind and bytes, read.
    Loose(Kind, Vec<u8>),
    /// In a pack, at an offset.
    Packed(&'s Pack, u64),
}

/// The `size` bytes deflated at `start` in the pack at `path`, where they
/// are no more than `most`.
fn inflate(
    file: &File,
    path: &Path,
    (start, size): (u64, u64),
    most: usize,
    name: &str,
) -> Result<Vec<u8>, Error> {
    if usize::try_from(size).map_or(true, |size| size > most) {
        return Err(Error::Large(name.to_owned()));
    }
    let bytes = inflated(From { file, at: start }, most, path)?;
    if u64::try_from(bytes.len()).ok() != Some(size) {
        return Err(Error::Broken(name.to_owned()));
    }
    Ok(bytes)
}

/// A file read from a place in it on, as a reader: each read where the
/// last ended, without moving the file's own position.
struct From<'f> {
    /// The file.
    file: &'f File,
    /// Where the next read starts.
    at: u64,
}

impl std::io::Read for From<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.file.read_at(buffer, self.at)?;
        self.at += u64::try_from(read).unwrap_or(u64::MAX);
        Ok(read)
    }
}

/// Where a delta's base is.
enum Base {
    /// That far before the delta, in the same pack.
    Offset(u64),
    /// The object of that name, wherever it is.
    Named(Name),
}

/// What `reader` inflates to, as far as one byte past `most`: whoever
/// asked judges a length past what it expected.
fn inflated(reader: impl std::io::Read, most: usize, path: &Path) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    ZlibDecoder::new(reader)
        .take(u64::try_from(most).map_or(u64::MAX, |most| most.saturating_add(1)))
        .read_to_end(&mut bytes)
        .map_err(|error| Error::Unreadable(path.to_path_buf(), error))?;
    Ok(bytes)
}

/// How deep Git follows the alternates of alternates: past this it says
/// "nesting too deep" and reads no more of them.
const NESTING: usize = 5;

/// The directories `objects/info/alternates` names, `depth` alternates
/// below the repository's own, added to `places` where not there yet --
/// and theirs, as Git adds them.
fn alternates(objects: &Path, depth: usize, places: &mut Vec<PathBuf>) -> Result<(), Error> {
    if depth > NESTING {
        return Ok(());
    }
    let file = objects.join("info/alternates");
    let listed = match std::fs::read(&file) {
        Ok(listed) => listed,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(Error::Unreadable(file, error)),
    };
    for entry in alternate_entries(&listed) {
        let place = objects.join(std::ffi::OsStr::from_bytes(&entry));
        let same = |known: &PathBuf| {
            known == &place
                || std::fs::canonicalize(known)
                    .ok()
                    .zip(std::fs::canonicalize(&place).ok())
                    .is_some_and(|(known, place)| known == place)
        };
        if places.iter().any(same) {
            continue;
        }
        places.push(place.clone());
        alternates(&place, depth + 1, places)?;
    }
    Ok(())
}

/// The paths an alternates file names, as Git's `parse_alt_odb_entry`
/// reads it: a line a path, absolute or from the directory of objects it
/// is in, a line that begins with `#` none; a path that begins with `"`
/// in C's quoting, unquoted -- or, quoted wrongly, taken as it is.
fn alternate_entries(file: &[u8]) -> Vec<Vec<u8>> {
    let mut entries = Vec::new();
    let mut at = 0;
    while at < file.len() {
        let rest = &file[at..];
        let line = rest
            .iter()
            .position(|byte| *byte == b'\n')
            .unwrap_or(rest.len());
        let (entry, used) = if rest[0] == b'#' {
            (Vec::new(), line)
        } else if let Some(unquoted) = (rest[0] == b'"').then(|| unquoted(rest)).flatten() {
            unquoted
        } else {
            (rest[..line].to_vec(), line)
        };
        // Past what the entry took, and the byte after it: its line's end.
        at += used + 1;
        if !entry.is_empty() {
            entries.push(entry);
        }
    }
    entries
}

/// The string quoted as C quotes it at the start of `quoted`, as Git's
/// `unquote_c_style` reads it, and how many bytes it took; none where it is
/// not quoted so.
fn unquoted(quoted: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut at = 1;
    loop {
        let byte = *quoted.get(at)?;
        at += 1;
        match byte {
            b'"' => return Some((out, at)),
            b'\\' => {}
            other => {
                out.push(other);
                continue;
            }
        }
        let escaped = *quoted.get(at)?;
        at += 1;
        out.push(match escaped {
            b'a' => 0x07,
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 0x0b,
            b'\\' | b'"' => escaped,
            b'0'..=b'3' => {
                let digit = |at: usize| quoted.get(at).filter(|byte| (b'0'..=b'7').contains(*byte));
                let (second, third) = (digit(at)?, digit(at + 1)?);
                at += 2;
                ((escaped - b'0') << 6) | ((second - b'0') << 3) | (third - b'0')
            }
            _ => return None,
        });
    }
}

/// The packs under `objects/pack`, in the order of their names: each pack
/// whose index is there, the index read.
fn packs(objects: &Path) -> Result<Vec<Pack>, Error> {
    let directory = objects.join("pack");
    let listed = match std::fs::read_dir(&directory) {
        Ok(listed) => listed,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(Error::Unreadable(directory, error)),
    };
    // An entry the directory cannot say is a pack not searched: an object
    // only it holds is then absent, and what asked for it says so -- never
    // another object in its place.
    let mut indexes: Vec<PathBuf> = listed
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "idx"))
        .collect();
    indexes.sort();
    indexes
        .into_iter()
        .map(|path| {
            let bytes =
                std::fs::read(&path).map_err(|error| Error::Unreadable(path.clone(), error))?;
            let index =
                pack::Index::read(&bytes).map_err(|error| Error::Pack(path.clone(), error))?;
            Ok(Pack {
                path: path.with_extension("pack"),
                index,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::alternate_entries;

    #[test]
    fn an_alternate_quoted_as_c_quotes_it_is_unquoted_as_git_unquotes_it() {
        assert_eq!(
            alternate_entries(b"\"a\\ab\\bf\\fn\\nr\\rt\\tv\\v\\\\\\\"\\101\"\nplain\n#note\n\n"),
            vec![
                b"a\x07b\x08f\x0cn\nr\rt\tv\x0b\\\"A".to_vec(),
                b"plain".to_vec()
            ]
        );
        // Quoted wrongly -- an escape Git has not, an octal cut short, no
        // closing quote -- the line is a path as it is written.
        for line in [&b"\"a\\q\""[..], b"\"a\\1x\"", b"\"a\\"] {
            assert_eq!(alternate_entries(line), vec![line.to_vec()], "{line:?}");
        }
    }
}
