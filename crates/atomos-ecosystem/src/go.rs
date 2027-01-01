// SPDX-License-Identifier: Apache-2.0

//! Go's lock: `go.sum` with `go.mod` ([the Go Modules Reference]), read
//! within their bounds and pinned ([`Lock::pins`]); and the hash `go.sum`
//! pins a module's files by, `h1:` ([`hash_of_zip`], [`hash_of_go_mod`]).
//!
//! - **An entry pinned** is a line of `go.sum`: a module's zip, or its
//!   `go.mod` alone (`/go.mod`), fetched from Go's module proxy,
//!   `proxy.golang.org`, as `go` itself fetches it, and held to its `h1:`.
//! - **Nothing to fetch**: a module `go.mod` replaces by a directory inside
//!   the project's tree is the project's own.
//! - **Refused**, by [`crate::Refusal`]: a replacement by a directory
//!   outside the tree; a requirement whose `go.mod` no line of `go.sum`
//!   pins, which `go` could only fetch unpinned; a line of a hash other
//!   than `h1:`, or one not written as one; a module path or a version Go
//!   would not fetch; and one file pinned twice by different hashes.
//!
//! **`h1:`** is dirhash's `Hash1`: the SHA-256 of a line per file --
//! the file's own SHA-256 in hexadecimal, two spaces, its name -- the
//! files in the order of their names' bytes; a zip's files named as the
//! zip names them (`<module>@<version>/<path>`), a `go.mod` as the one file
//! `go.mod`. `go` holds what it unpacks to it, so a module is held to it by
//! the files its zip holds rather than by the zip's bytes (measurement
//! 0399: every line of five projects' `go.sum` recomputed so).
//!
//! [the Go Modules Reference]: https://go.dev/ref/mod

use std::io::Cursor;

use crate::{Integrity, Pinned, Pins, Refusal, Refusals, Refused};

/// Go's module proxy, which every module is fetched from.
pub const PROXY: &str = "https://proxy.golang.org";

/// The largest `go.sum` or `go.mod` read: a project of a thousand modules
/// sums them in less than a mebibyte.
pub const LARGEST: usize = 16 << 20;

/// What a module's zip may hold, unpacked: Go's own bound (its module zip
/// format's `MaxZipFile`).
pub const LARGEST_MODULE: u64 = 500 << 20;

/// The `h1:` of a `go.mod` of no bytes, which `go` itself passes over in a
/// `go.sum`: an old version of `go` wrote it by mistake.
const EMPTY_GO_MOD: &str = "h1:G7mAYYxgmS0lVkHyy2hEOLQCFB0DlQFTMLWggykrydY=";

/// The suffix of a version whose line pins the module's `go.mod` alone.
const GO_MOD: &str = "/go.mod";

atomos_error::error! {
    /// Why a lock could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// Larger than [`LARGEST`].
        #[error("{file} is {length} bytes, more than the {LARGEST} atomos reads")]
        TooLarge {
            /// `go.sum` or `go.mod`.
            file: &'static str,
            /// Its length, in bytes.
            length: usize,
        },
        /// Not UTF-8, as `go` writes both.
        #[error("{file} is not text in UTF-8, as go writes it")]
        NotText {
            /// `go.sum` or `go.mod`.
            file: &'static str,
            /// Why not.
            #[source]
            source: std::str::Utf8Error,
        },
        /// A line `go` would not read.
        #[error("{file}, line {line}, {text:?}, is {form}")]
        Line {
            /// `go.sum` or `go.mod`.
            file: &'static str,
            /// Which, counting from one.
            line: usize,
            /// What it says.
            text: String,
            /// What it is.
            form: &'static str,
        },
    }
}

/// One line of `go.sum`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sum {
    /// The module's path.
    path: String,
    /// Its version, without `/go.mod`.
    version: String,
    /// Whether it pins the module's `go.mod` alone.
    go_mod: bool,
    /// The hash, as written.
    hash: String,
}

impl Sum {
    /// The entry as `go.sum` names it.
    fn entry(&self) -> String {
        entry(&self.path, &self.version, self.go_mod)
    }
}

/// A line of `go.sum` without its hash: `<path> <version>`, and `/go.mod`
/// after the version where it pins the module's `go.mod` alone.
fn entry(path: &str, version: &str, go_mod: bool) -> String {
    format!("{path} {version}{}", if go_mod { GO_MOD } else { "" })
}

/// What `go.mod` puts in a module's place.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Replacement {
    /// A directory, as written.
    Directory(String),
    /// Another module, at a version.
    Module(String, String),
}

/// A `replace` of `go.mod`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Replace {
    /// The module replaced.
    path: String,
    /// Its version, where only that one is replaced.
    version: Option<String>,
    /// What is put in its place.
    by: Replacement,
}

/// What `go.mod` requires, each module by its path and version, and
/// replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Directives {
    required: Vec<(String, String)>,
    replaced: Vec<Replace>,
}

/// A lock: `go.sum`, and what `go.mod` requires and replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock {
    sums: Vec<Sum>,
    required: Vec<(String, String)>,
    replaced: Vec<Replace>,
}

impl Lock {
    /// `go_sum` and `go_mod`, the project's own, read.
    ///
    /// # Errors
    ///
    /// [`Error`]: a file larger than [`LARGEST`], not UTF-8, or a line
    /// `go` would not read -- a line of `go.sum` of other than three
    /// fields; a `require` or a `replace` of `go.mod` of another shape, a
    /// block not closed, or a string not closed.
    pub fn read(go_sum: &[u8], go_mod: &[u8]) -> Result<Self, Error> {
        let sums = sums(text("go.sum", go_sum)?)?;
        let Directives { required, replaced } = directives(text("go.mod", go_mod)?)?;
        Ok(Self {
            sums,
            required,
            replaced,
        })
    }

    /// What the lock pins: each line of `go.sum` a download from
    /// [`PROXY`], once; each directory `go.mod` replaces a module by inside
    /// the project's tree its own.
    ///
    /// # Errors
    ///
    /// [`Refusals`]: every entry refused, each with its reason.
    pub fn pins(&self) -> Result<Pins, Refusals> {
        let mut pins = Pins::default();
        let mut refused = Vec::new();
        for sum in &self.sums {
            let entry = sum.entry();
            match pinned(sum) {
                Ok(pinned) => match pins.downloads.iter().find(|earlier| earlier.entry == entry) {
                    Some(earlier) if earlier.integrity == pinned.integrity => {}
                    Some(earlier) => refused.push(Refused {
                        entry,
                        refusal: Refusal::Contradictory(
                            earlier.integrity.digest(),
                            pinned.integrity.digest(),
                        ),
                    }),
                    None => pins.downloads.push(pinned),
                },
                Err(refusal) => refused.push(Refused { entry, refusal }),
            }
        }
        for replace in &self.replaced {
            if let Replacement::Directory(directory) = &replace.by {
                let entry = format!("{} => {directory}", replace.path);
                if crate::address::inside(directory) {
                    pins.own.push(entry);
                } else {
                    refused.push(Refused {
                        entry,
                        refusal: Refusal::Path(directory.clone()),
                    });
                }
            }
        }
        for (path, version) in &self.required {
            let (path, version) = match self.replacement(path, version) {
                Some(Replacement::Directory(_)) => continue,
                Some(Replacement::Module(path, version)) => (path, version),
                None => (path, version),
            };
            if !self
                .sums
                .iter()
                .any(|sum| sum.go_mod && sum.path == *path && sum.version == *version)
            {
                refused.push(Refused {
                    entry: entry(path, version, true),
                    refusal: Refusal::Unsummed,
                });
            }
        }
        Refusals::of(refused).map_or(Ok(pins), Err)
    }

    /// What replaces `path` at `version`: a replacement of that version
    /// first, then one of every version, as `go` takes them.
    fn replacement(&self, path: &str, version: &str) -> Option<&Replacement> {
        let of = |exact: bool| {
            self.replaced.iter().find(|replace| {
                replace.path == path
                    && replace.version.as_deref().is_some() == exact
                    && replace
                        .version
                        .as_deref()
                        .is_none_or(|only| only == version)
            })
        };
        of(true).or_else(|| of(false)).map(|replace| &replace.by)
    }
}

/// `bytes`, the file `file`, as text within [`LARGEST`].
fn text<'a>(file: &'static str, bytes: &'a [u8]) -> Result<&'a str, Error> {
    if bytes.len() > LARGEST {
        return Err(Error::TooLarge {
            file,
            length: bytes.len(),
        });
    }
    std::str::from_utf8(bytes).map_err(|source| Error::NotText { file, source })
}

/// The lines of `go.sum`, as `go` reads them: fields apart by white space,
/// an empty line passed over, each other line three fields -- and a line
/// of [`EMPTY_GO_MOD`] passed over, as `go` passes it over.
fn sums(text: &str) -> Result<Vec<Sum>, Error> {
    let mut sums = Vec::new();
    for (at, line) in text.split('\n').enumerate() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [path, version, hash] = fields.as_slice() else {
            if fields.is_empty() {
                continue;
            }
            return Err(Error::Line {
                file: "go.sum",
                line: at + 1,
                text: line.to_owned(),
                form: "a line of other than three fields",
            });
        };
        if *hash == EMPTY_GO_MOD {
            continue;
        }
        let (version, go_mod) = version
            .strip_suffix(GO_MOD)
            .map_or((*version, false), |version| (version, true));
        sums.push(Sum {
            path: (*path).to_owned(),
            version: version.to_owned(),
            go_mod,
            hash: (*hash).to_owned(),
        });
    }
    Ok(sums)
}

/// The download a line of `go.sum` pins.
fn pinned(sum: &Sum) -> Result<Pinned, Refusal> {
    if !module_path(&sum.path) || !module_version(&sum.version) {
        return Err(Refusal::Misnamed(sum.entry()));
    }
    let Some((algorithm, encoded)) = sum.hash.split_once(':') else {
        return Err(Refusal::MalformedHash(sum.hash.clone()));
    };
    if algorithm != "h1" {
        return Err(Refusal::NotH1(algorithm.escape_debug().to_string()));
    }
    let hash = crate::exactly(encoded).ok_or_else(|| Refusal::MalformedHash(sum.hash.clone()))?;
    let (integrity, suffix) = if sum.go_mod {
        (Integrity::GoMod(hash), "mod")
    } else {
        (Integrity::GoZip(hash), "zip")
    };
    Ok(Pinned {
        entry: sum.entry(),
        name: sum.path.clone(),
        version: sum.version.clone(),
        url: format!("{PROXY}/{}", file(&sum.path, &sum.version, suffix)),
        integrity,
        install_script: false,
    })
}

/// Where a module proxy serves the file `<version>.<suffix>` of the module
/// `path` -- `zip`, `mod` or `info` -- below its root:
/// `<path>/@v/<version>.<suffix>`, each [`escaped`].
#[must_use]
pub fn file(path: &str, version: &str, suffix: &str) -> String {
    format!("{}/@v/{}.{suffix}", escaped(path), escaped(version))
}

/// Where a module proxy lists the versions of the module `path` it
/// serves, below its root: `<path>/@v/list`.
#[must_use]
pub fn list(path: &str) -> String {
    format!("{}/@v/list", escaped(path))
}

/// `text`, a module's path or version, as a proxy's files name it: each
/// capital letter written as `!` and the letter in lower case, so that a
/// file system that ignores case keeps two modules apart (the Go Modules
/// Reference, "Module proxies").
#[must_use]
pub fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_ascii_uppercase() {
            out.push('!');
            out.push(character.to_ascii_lowercase());
        } else {
            out.push(character);
        }
    }
    out
}

/// Whether `path` is a module's path `go` fetches (golang.org/x/mod's
/// `CheckPath`): elements apart by `/`, none empty, each of ASCII
/// letters, digits and `-._~` and neither beginning nor ending with a dot,
/// and none, up to its first dot, a name Windows reserves or a short name
/// of Windows' (`~` and digits at its end); the first a host's name --
/// lower case, a dot in it, not beginning with `-`. None of which can name
/// a place outside the proxy's tree.
fn module_path(path: &str) -> bool {
    let mut elements = path.split('/');
    let first = elements.next().unwrap_or_default();
    std::iter::once(first).chain(elements).all(|element| {
        !element.is_empty()
            && !element.starts_with('.')
            && !element.ends_with('.')
            && element
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
            && !windows_name(element)
    }) && first.contains('.')
        && !first.starts_with('-')
        && first
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-.".contains(&byte))
}

/// The names Windows reserves for its devices, which `go` refuses as an
/// element of a module's path in any case of letters.
const WINDOWS_RESERVED: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Whether `element`, up to its first dot, is a name Windows reserves, or
/// looks like a short name of Windows' -- `~` and nothing but digits after
/// it -- which `go` refuses (golang.org/x/mod's `checkElem`).
fn windows_name(element: &str) -> bool {
    let short = element.split('.').next().unwrap_or_default();
    WINDOWS_RESERVED
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(short))
        || short.rsplit_once('~').is_some_and(|(_, digits)| {
            !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// Whether `version` is one `go` fetches by: `v` and Semantic
/// Versioning's characters, which name no place.
fn module_version(version: &str) -> bool {
    version.strip_prefix('v').is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-+".contains(&byte))
    })
}

/// What `go.mod` requires and replaces, read as `go` reads the file: a
/// directive a line, or a block of them, `verb (` to `)`; `//` beginning a
/// comment; a token a word or a quoted string. Every other directive is
/// `go`'s alone and passed over.
fn directives(text: &str) -> Result<Directives, Error> {
    let mut required = Vec::new();
    let mut replaced = Vec::new();
    let mut block: Option<(String, usize)> = None;
    for (at, line) in text.split('\n').enumerate() {
        let refused = |form| Error::Line {
            file: "go.mod",
            line: at + 1,
            text: line.to_owned(),
            form,
        };
        let tokens = tokens(line).ok_or_else(|| refused("a string that is not closed"))?;
        let (verb, arguments) = match (&block, tokens.as_slice()) {
            (_, []) => continue,
            (Some(_), [closing]) if closing == ")" => {
                block = None;
                continue;
            }
            (None, [verb, opening]) if opening == "(" => {
                block = Some((verb.clone(), at + 1));
                continue;
            }
            (Some((verb, _)), arguments) | (None, [verb, arguments @ ..]) => {
                (verb.clone(), arguments)
            }
        };
        match verb.as_str() {
            "require" => match arguments {
                [path, version] => required.push((path.clone(), version.clone())),
                _ => return Err(refused("a requirement other than a path and a version")),
            },
            "replace" => {
                replaced.push(replace(arguments).ok_or_else(|| {
                    refused("a replacement other than `old [version] => new [version]`")
                })?);
            }
            _ => {}
        }
    }
    if let Some((verb, line)) = block {
        return Err(Error::Line {
            file: "go.mod",
            line,
            text: format!("{verb} ("),
            form: "a block that is not closed",
        });
    }
    Ok(Directives { required, replaced })
}

/// A `replace`'s arguments read: `old [version] => new [version]`, the new
/// a directory -- rooted, or beginning with `./` or `../` -- without a
/// version, or a module with one (golang.org/x/mod's `IsDirectoryPath`).
fn replace(arguments: &[String]) -> Option<Replace> {
    let arrow = arguments.iter().position(|token| token == "=>")?;
    let (old, new) = (&arguments[..arrow], &arguments[arrow + 1..]);
    let (path, version) = match old {
        [path] => (path, None),
        [path, version] => (path, Some(version.clone())),
        _ => return None,
    };
    let directory = |new: &str| {
        new.starts_with("./")
            || new.starts_with("../")
            || new.starts_with('/')
            || new == "."
            || new == ".."
    };
    let by = match new {
        [new] if directory(new) => Replacement::Directory(new.clone()),
        [new, version] if !directory(new) => Replacement::Module(new.clone(), version.clone()),
        _ => return None,
    };
    Some(Replace {
        path: path.clone(),
        version,
        by,
    })
}

/// The tokens of a line of `go.mod`: words apart by white space, `(` and
/// `)` each a token of its own, a string quoted in `"` without an escape
/// or in a backquote, and nothing after `//`. None for a string that is not
/// closed, or a quoted one with an escape in it.
fn tokens(line: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut rest = line;
    loop {
        rest = rest.trim_start();
        if rest.is_empty() || rest.starts_with("//") {
            return Some(tokens);
        }
        let mut characters = rest.chars();
        let first = characters.next()?;
        let length = match first {
            '(' | ')' => 1,
            '"' | '`' => {
                let end = characters.as_str().find(first)?;
                let quoted = &rest[1..=end];
                if first == '"' && quoted.contains('\\') {
                    return None;
                }
                tokens.push(quoted.to_owned());
                rest = &rest[end + 2..];
                continue;
            }
            _ => rest
                .char_indices()
                .find(|&(at, character)| {
                    character.is_whitespace()
                        || "()\"`".contains(character)
                        || rest[at..].starts_with("//")
                })
                .map_or(rest.len(), |(at, _)| at),
        };
        tokens.push(rest[..length].to_owned());
        rest = &rest[length..];
    }
}

atomos_error::error! {
    /// Why a module's zip has no `h1:`.
    #[derive(Debug)]
    pub enum Unhashed {
        /// It does not read within its bounds, or a file of it does not: one
        /// named twice, encrypted, or of another method than stored or deflated
        /// among them.
        #[error("the module's zip does not read")]
        Unread(#[source] atomos_archive_read::zip::Error),
        /// A file whose name a line of the hash cannot hold.
        #[error(
            "the module's zip holds {0:?}, whose name has a line break, which no line of h1: holds"
        )]
        LineBreak(String),
    }
}

/// The `h1:` of the files the module's zip `bytes` holds, as `go` hashes
/// them (golang.org/x/mod's `dirhash.HashZip`): every entry by the name the
/// zip gives it, within [`LARGEST_MODULE`]. A zip that names one file twice
/// does not read -- `go` refuses one when it unpacks it -- so that one name
/// is one file.
///
/// # Errors
///
/// [`Unhashed`]: a zip that does not read, a file of it that does not, and
/// a name with a line break, which a line of the hash cannot hold.
pub fn hash_of_zip(bytes: &[u8]) -> Result<[u8; 32], Unhashed> {
    let limits = atomos_archive_read::limits::Limits {
        entry_bytes: LARGEST_MODULE,
        expanded_bytes: LARGEST_MODULE,
        ..atomos_archive_read::limits::Limits::default()
    };
    let mut input = Cursor::new(bytes);
    let archive = atomos_archive_read::zip::read(&mut input, &limits).map_err(Unhashed::Unread)?;
    let mut files = Vec::with_capacity(archive.entries.len());
    for entry in &archive.entries {
        if entry.raw_name.contains(&b'\n') {
            return Err(Unhashed::LineBreak(entry.name.clone()));
        }
        let mut hash = atomos_cryptography::digest::Hashing::content();
        let mut data = entry.data(&mut input).map_err(Unhashed::Unread)?;
        hash.update_from(&mut data)
            .map_err(|error| Unhashed::Unread(atomos_archive_read::zip::Error::Read(error)))?;
        files.push((entry.raw_name.clone(), hash.finish()));
    }
    files.sort();
    Ok(hash1(
        files.iter().map(|(name, hash)| (name.as_slice(), hash)),
    ))
}

/// The `h1:` of a module's `go.mod`, `bytes`: of the one file `go.mod`
/// (golang.org/x/mod's `modfetch` hashes it so).
#[must_use]
pub fn hash_of_go_mod(bytes: &[u8]) -> [u8; 32] {
    hash1(std::iter::once((
        &b"go.mod"[..],
        &atomos_cryptography::digest::content(bytes),
    )))
}

/// dirhash's `Hash1` of `files`, each a name and its SHA-256, in the order
/// of their names: the SHA-256 of a line each, the file's hash in
/// hexadecimal, two spaces and its name.
fn hash1<'a>(files: impl Iterator<Item = (&'a [u8], &'a [u8; 32])>) -> [u8; 32] {
    let mut summary = atomos_cryptography::digest::Hashing::standard(
        atomos_cryptography::digest::Standard::GoModuleHash,
    );
    for (name, hash) in files {
        summary.update(atomos_hexadecimal::encode(hash).as_bytes());
        summary.update(b"  ");
        summary.update(name);
        summary.update(b"\n");
    }
    summary.finish()
}

#[cfg(test)]
mod tests {
    use super::{escaped, module_path, module_version, tokens};

    /// Verifies: REQ-ECOSYSTEM-12. Technique: partition, boundary -- a
    /// path of each kind `go` fetches, and each rule of `CheckPath` broken
    /// at its edge. Oracle: reference -- golang.org/x/mod's
    /// `module.CheckPath`.
    #[test]
    fn a_module_path_go_fetches_names_no_place_outside_the_proxy() {
        for path in [
            "golang.org/x/text",
            "github.com/BurntSushi/toml",
            "gopkg.in/yaml.v3",
            "example.com/a~b/c_d",
            "example.com/a~1b",
            "example.com/console",
            "example.com/com10",
        ] {
            assert!(module_path(path), "{path}");
        }
        for path in [
            "",
            "example.com/",
            "/example.com",
            "example.com//a",
            "example.com/../a",
            "example.com/.a",
            "example.com/a.",
            "Example.com/a",
            "examplecom/a",
            "-example.com/a",
            "example.com/a b",
            "example.com/a!b",
            "example.com/caf\u{e9}",
            "example.com/con",
            "example.com/CON.txt",
            "example.com/Lpt9",
            "example.com/a~1",
            "example.com/progra~12.d",
        ] {
            assert!(!module_path(path), "{path:?}");
        }
        for version in [
            "v1.2.3",
            "v0.0.0-20210101000000-abcdef123456",
            "v2.0.0+incompatible",
        ] {
            assert!(module_version(version), "{version}");
        }
        for version in ["", "v", "1.2.3", "v1/../x", "v1.2.3 "] {
            assert!(!module_version(version), "{version:?}");
        }
    }

    /// Verifies: REQ-ECOSYSTEM-12. Technique: partition -- a path of no
    /// capital, and capitals in a path and a version. Oracle: reference --
    /// golang.org/x/mod's `module.EscapePath`, which a proxy's files are
    /// named by.
    #[test]
    fn a_capital_is_written_as_a_mark_and_its_lower_case() {
        assert_eq!(escaped("golang.org/x/text"), "golang.org/x/text");
        assert_eq!(
            escaped("github.com/BurntSushi/toml"),
            "github.com/!burnt!sushi/toml"
        );
        assert_eq!(escaped("v1.0.0-RC1"), "v1.0.0-!r!c1");
    }

    /// Verifies: REQ-ECOSYSTEM-12. Technique: partition -- words, a block's
    /// marks, both quotes, a comment after a word and alone, and each
    /// string `go` would not read. Oracle: reference -- golang.org/x/mod's
    /// `modfile` lexer.
    #[test]
    fn a_line_of_go_mod_is_its_words_and_strings_up_to_a_comment() {
        let words = |line| tokens(line).map(|tokens| tokens.join("|"));
        assert_eq!(
            words("require example.com/a v1.0.0 // indirect"),
            Some("require|example.com/a|v1.0.0".to_owned())
        );
        assert_eq!(words("require ("), Some("require|(".to_owned()));
        assert_eq!(words("\t)"), Some(")".to_owned()));
        assert_eq!(words("replace a(b)c"), Some("replace|a|(|b|)|c".to_owned()));
        assert_eq!(
            words("replace \"example.com/a b\" => `../c d`"),
            Some("replace|example.com/a b|=>|../c d".to_owned())
        );
        assert_eq!(words("a//b"), Some("a".to_owned()));
        assert_eq!(words("// all of it"), Some(String::new()));
        assert_eq!(words("module \"a"), None);
        assert_eq!(words("module `a"), None);
        assert_eq!(words("module \"a\\u0041\""), None);
    }
}
