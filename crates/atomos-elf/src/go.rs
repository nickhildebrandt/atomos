// SPDX-License-Identifier: Apache-2.0

//! A Go program's build information, as Go's linker embeds it in the
//! section `.go.buildinfo` and Go's own `debug/buildinfo` reads it, Go 1.18
//! to Go 1.26: the Go release that built the program, the path of its main
//! package, its main module, and every module it was built from, each at
//! its version, with its checksum and what replaces it -- what `go version
//! -m` lists. The image build reads it of a Go program it downloads, k3s
//! among them, to list the Go modules the program holds in the image's
//! bill of materials (roadmap M15.69, M4.82).
//!
//! The section begins with a header of 32 bytes: Go's magic, `\xff Go
//! buildinf:`, the size of a pointer, and a byte of flags. Since Go 1.18
//! the flags say that the build information follows the header inline
//! (`0x2`): the version, then the module lines, each a length -- an
//! unsigned varint, as Go's `encoding/binary` writes one -- and that many
//! bytes. Before Go 1.18 two pointers into the program's data stood there
//! instead, which this reader does not follow: such a program is refused,
//! never read as one without modules.
//!
//! The module lines stand between two frames of 16 bytes each, which Go's
//! command writes around them (`cmd/go`'s `infoStart` and `infoEnd`) and
//! Go's reader finds by their place alone: the lines are read where there
//! are at least 33 bytes and the byte before the end frame ends a line.
//! Where they are not -- a program built outside a module, whose module
//! lines are empty -- the program says its Go release alone, as
//! `debug/buildinfo` reads it. Each line is a word, a tab, and its fields,
//! a tab between each, as `runtime/debug`'s `BuildInfo.String` writes them:
//!
//! - `go`, the release, which the version before the lines says too, and
//!   which is passed by;
//! - `path`, the main package's path;
//! - `mod`, the main module, and `dep`, a module it depends on: a path, a
//!   version, and the module's checksum where Go wrote one -- an empty
//!   field none;
//! - `=>`, what replaces the module of the line just before it: a path,
//!   its version -- none where a directory replaces it -- and its
//!   checksum;
//! - `build`, a setting of the build, `key=value`, the key quoted as Go
//!   quotes a string where it is empty or holds a space, a tab, a line's
//!   end, a quote, a backquote or `=`, the value where it holds any of these
//!   but `=`: read, and passed by in the build information, which lists
//!   modules.
//!
//! An empty line is passed by: Go writes one after each replacement. A
//! line of any other form, and a second `path` or `mod` line, is refused by
//! its number -- never passed by, as Go's own reader passes it, since a
//! module that is not read is not listed.
//!
//! The same lines are what `go version -m` lists of each program after the
//! program's own line, `<file>: <its Go>`, a tab before each
//! ([`read_listed`]): the one reader of them reads both, the section of a
//! program an image holds and the listing a recipe's Go build records of
//! the programs it made (`atomos_recipe::effective`).

use super::Error;

/// The section Go's linker writes the build information into.
pub(super) const SECTION: &[u8] = b".go.buildinfo";

/// Go's magic, which the section begins with; the `\xff` is no UTF-8, so
/// that no text is taken for it.
const MAGIC: &[u8] = b"\xff Go buildinf:";

/// The length of the header: the magic, the size of a pointer and the
/// flags, padded with zeros.
const HEADER: usize = 32;

/// The alignment of the header's address, which a search for it without
/// the section keeps to (`debug/buildinfo`'s `buildInfoAlign`).
const ALIGN: u64 = 16;

/// Where in the header the flags are, and the flag that says the build
/// information follows the header inline (`flagsVersionInl`).
const FLAGS: usize = 15;
const INLINE: u8 = 0x2;

/// The bytes of each frame around the module lines.
const FRAME: usize = 16;

/// The most bytes a length of 64 bits is written in (Go's
/// `binary.MaxVarintLen64`).
const LONGEST: usize = 10;

/// A Go program's build information, as its section `.go.buildinfo`
/// holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Build {
    /// The Go release that built it, as embedded: `go1.26.12`.
    pub go: String,
    /// The path of its main package (`path`); none where it was built
    /// without module information.
    pub path: Option<String>,
    /// Its main module (`mod`); none where it was built without module
    /// information.
    pub main: Option<Module>,
    /// Every module it depends on (`dep`), in the order of their lines.
    pub modules: Vec<Module>,
}

/// A Go module a program was built from, as a line `mod` or `dep` of its
/// build information names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    /// Its path, as its `go.mod` names it.
    pub path: String,
    /// Its version: a semantic version, or `(devel)` for a main module Go
    /// found no version of in its version control -- before Go 1.24, every
    /// main module.
    pub version: String,
    /// Its checksum, as `go.sum` holds it (`h1:` and a SHA-256 in base64);
    /// none where Go wrote none, as of a main module or of a module
    /// replaced.
    pub sum: Option<String>,
    /// What replaces it, where the main module's `go.mod` replaces it.
    pub replacement: Option<Replacement>,
}

/// What replaces a module, as the line `=>` after the module's own says
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    /// Its path: another module's, or a directory's.
    pub path: String,
    /// Its version; none where a directory replaces the module.
    pub version: Option<String>,
    /// Its checksum, where Go wrote one.
    pub sum: Option<String>,
}

impl Module {
    /// The module whose code the program holds, by its path and version:
    /// the replacement's where one replaces it -- a directory's path, with
    /// no version --, else its own.
    #[must_use]
    pub fn linked(&self) -> (&str, Option<&str>) {
        match &self.replacement {
            Some(replacement) => (&replacement.path, replacement.version.as_deref()),
            None => (&self.path, Some(&self.version)),
        }
    }
}

/// Where Go's build information begins in `segment`, the bytes of a
/// program's segment loaded at `address`, as `debug/buildinfo` searches a
/// program without the section: the first place whose address is a
/// multiple of 16 that begins with Go's magic; none where none does.
pub(super) fn found(segment: &[u8], address: u64) -> Option<&[u8]> {
    let first = usize::try_from(address.wrapping_neg() % ALIGN).ok()?;
    let step = usize::try_from(ALIGN).ok()?;
    (first..segment.len())
        .step_by(step)
        .find_map(|at| segment.get(at..).filter(|rest| rest.starts_with(MAGIC)))
}

/// The build information a section `.go.buildinfo`, `section`, holds, read
/// alone: what [`crate::go_build`] reads of the section it finds.
///
/// # Errors
///
/// [`Error::GoMagic`] for a section that does not begin with Go's magic,
/// [`Error::GoHeaderCut`] for a header cut short, [`Error::GoPointers`]
/// for the form of a Go before 1.18, [`Error::GoLengthOutside`] or
/// [`Error::GoLengthOverflow`] for a length that cannot be read,
/// [`Error::GoVersionMissing`] or [`Error::GoVersionNotText`] for a version
/// that names no release, [`Error::GoModulesNotText`] for module lines
/// that are not text, and [`Error::GoLineUnknown`],
/// [`Error::GoReplacementAlone`] or [`Error::GoSettingUnread`] for a line
/// that cannot be read.
pub fn read(section: &[u8]) -> Result<Build, Error> {
    // Too short for the magic: a header cut short where what there is of
    // it is the magic's beginning.
    let magic = section.get(..MAGIC.len()).unwrap_or(section);
    if !MAGIC.starts_with(magic) {
        return Err(Error::GoMagic);
    }
    let (header, rest) = section.split_at_checked(HEADER).ok_or(Error::GoHeaderCut)?;
    if header.get(FLAGS).copied().unwrap_or_default() & INLINE == 0 {
        return Err(Error::GoPointers);
    }
    let (version, rest) = counted(rest)?;
    let (lines, _padding) = counted(rest)?;
    let go = std::str::from_utf8(version).map_err(|_| Error::GoVersionNotText)?;
    if go.is_empty() {
        return Err(Error::GoVersionMissing);
    }
    let mut build = Build {
        go: go.to_owned(),
        path: None,
        main: None,
        modules: Vec::new(),
    };
    if let Some(text) = framed(lines) {
        let text = std::str::from_utf8(text).map_err(|_| Error::GoModulesNotText)?;
        modules(text, &mut build)?;
    }
    Ok(build)
}

/// The module lines between the frames of `lines`, as `debug/buildinfo`
/// finds them: none where there are fewer than 33 bytes, or the byte
/// before the end frame ends no line.
fn framed(lines: &[u8]) -> Option<&[u8]> {
    let end = lines.len().checked_sub(FRAME)?;
    let text = lines.get(FRAME..end)?;
    (text.last() == Some(&b'\n')).then_some(text)
}

/// The bytes `bytes` begin with after their length, and the bytes after
/// them.
///
/// # Errors
///
/// As [`length`], and [`Error::GoLengthOutside`] for a length past the
/// bytes after it.
fn counted(bytes: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let (count, rest) = length(bytes)?;
    usize::try_from(count)
        .ok()
        .and_then(|count| rest.split_at_checked(count))
        .ok_or(Error::GoLengthOutside)
}

/// The length `bytes` begin with, as Go's `binary.Uvarint` reads one --
/// seven bits a byte, the lowest first, the high bit set on every byte but
/// the last, ten bytes at most --, and the bytes after it.
///
/// # Errors
///
/// [`Error::GoLengthOverflow`] for a length past 64 bits, and
/// [`Error::GoLengthOutside`] for one whose bytes end before it does.
fn length(bytes: &[u8]) -> Result<(u64, &[u8]), Error> {
    let mut value = 0_u64;
    for (index, byte) in bytes.iter().enumerate() {
        if index == LONGEST {
            return Err(Error::GoLengthOverflow);
        }
        let low = u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            // The tenth byte holds the 64th bit alone.
            if index == LONGEST - 1 && *byte > 1 {
                return Err(Error::GoLengthOverflow);
            }
            let rest = bytes.get(index + 1..).unwrap_or_default();
            return Ok((value | low, rest));
        }
        value |= low;
    }
    Err(Error::GoLengthOutside)
}

/// The module a replacement on the next line replaces: the main module,
/// or the last one it depends on.
#[derive(Clone, Copy)]
enum Replaced {
    /// The main module, of a line `mod`.
    Main,
    /// The last module it depends on, of a line `dep`.
    Dependency,
}

/// One of a program's module lines, as Go writes it
/// (`runtime/debug`'s `BuildInfo.String`) and [`read_listed`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// `go`, the release that built the program, said again.
    Go(String),
    /// `path`, the path of its main package.
    Path(String),
    /// `mod`, its main module.
    Main(Module),
    /// `dep`, a module it depends on.
    Dependency(Module),
    /// `=>`, what replaces the module of the line just before it, a `mod`
    /// or a `dep` line.
    Replaced(Replacement),
    /// `build`, a setting of its build: the key and the value, each
    /// unquoted where Go quoted it.
    Setting(String, String),
    /// An empty line, which Go writes after each replacement.
    Empty,
}

/// What the lines of one program read so far let its next line be.
#[derive(Default)]
struct Reading {
    /// The module the next line may replace: that of the line just read.
    before: Option<Replaced>,
    /// Whether a line `path` was read.
    path: bool,
    /// Whether a line `mod` was read.
    main: bool,
}

impl Reading {
    /// The line `line`, the line numbered `number`.
    ///
    /// # Errors
    ///
    /// [`Error::GoLineUnknown`] for a line none of Go's, a second `path` or
    /// `mod` among them; [`Error::GoReplacementAlone`] for a replacement on
    /// a line after no `mod` or `dep` line; and [`Error::GoSettingUnread`]
    /// for a setting that is no `key=value` as Go writes one.
    fn line(&mut self, number: usize, line: &str) -> Result<Line, Error> {
        let unknown = Error::GoLineUnknown { line: number };
        // Only the line just before a replacement says what it replaces.
        let before = self.before.take();
        if line.is_empty() {
            return Ok(Line::Empty);
        }
        let (word, fields) = line.split_once('\t').ok_or(unknown)?;
        match word {
            "go" if !fields.is_empty() => Ok(Line::Go(fields.to_owned())),
            // A package's path, one field: Go writes no tab in one.
            "path" if !fields.is_empty() && !fields.contains('\t') && !self.path => {
                self.path = true;
                Ok(Line::Path(fields.to_owned()))
            }
            "mod" if !self.main => {
                let main = module(fields).ok_or(unknown)?;
                self.main = true;
                self.before = Some(Replaced::Main);
                Ok(Line::Main(main))
            }
            "dep" => {
                let dependency = module(fields).ok_or(unknown)?;
                self.before = Some(Replaced::Dependency);
                Ok(Line::Dependency(dependency))
            }
            "=>" => {
                if before.is_none() {
                    return Err(Error::GoReplacementAlone { line: number });
                }
                // Three fields, as Go's own reader holds a replacement to:
                // a directory's empty version and checksum written out.
                let (path, version, sum) = columns(fields)
                    .filter(|(_, version, sum)| version.is_some() && sum.is_some())
                    .ok_or(unknown)?;
                Ok(Line::Replaced(Replacement {
                    path: path.to_owned(),
                    version: present(version),
                    sum: present(sum),
                }))
            }
            "build" => setting(fields)
                .map(|(key, value)| Line::Setting(key, value))
                .ok_or(Error::GoSettingUnread { line: number }),
            _ => Err(unknown),
        }
    }
}

/// The module lines `text` read into `build`, line by line.
///
/// # Errors
///
/// As [`Reading::line`], by the line's number.
fn modules(text: &str, build: &mut Build) -> Result<(), Error> {
    let mut reading = Reading::default();
    let mut last: Option<Replaced> = None;
    for (index, line) in text.split('\n').enumerate() {
        let read = reading.line(index + 1, line)?;
        let replaced = std::mem::take(&mut last);
        match read {
            Line::Path(path) => build.path = Some(path),
            Line::Main(main) => {
                build.main = Some(main);
                last = Some(Replaced::Main);
            }
            Line::Dependency(dependency) => {
                build.modules.push(dependency);
                last = Some(Replaced::Dependency);
            }
            Line::Replaced(replacement) => {
                let module = match replaced {
                    Some(Replaced::Main) => build.main.as_mut(),
                    Some(Replaced::Dependency) => build.modules.last_mut(),
                    None => None,
                };
                if let Some(module) = module {
                    module.replacement = Some(replacement);
                }
            }
            Line::Go(_) | Line::Setting(..) | Line::Empty => {}
        }
    }
    Ok(())
}

/// A program as `go version -m` lists it: its own line and the module
/// lines after it ([`read_listed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The number of its own line, `<file>: <its Go>`, the first 1.
    pub line: usize,
    /// The Go release that built it, as its own line names it.
    pub go: String,
    /// Each of its module lines, by its number in the listing.
    pub lines: Vec<(usize, Line)>,
}

/// The programs `text` lists, as `go version -m` lists each program a Go
/// build made (`cmd/go/internal/version`): a line `<file>: <its Go>`, then
/// the program's module lines, each after a tab, as the section
/// `.go.buildinfo` holds them and [`read`] reads them -- but the release's
/// own line, which the listing says before them; none where it lists none.
///
/// # Errors
///
/// [`Error::GoListedProgram`] for a line without a tab that is not a
/// program's, [`Error::GoListedBefore`] for a module line before any
/// program's, and as [`read`] for a module line that cannot be read, each
/// by its number in the listing.
pub fn read_listed(text: &str) -> Result<Vec<Listed>, Error> {
    let mut programs: Vec<Listed> = Vec::new();
    let mut reading = Reading::default();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let Some(said) = line.strip_prefix('\t') else {
            let go = line
                .rsplit_once(": ")
                .filter(|(file, go)| !file.is_empty() && release(go))
                .map(|(_, go)| go)
                .ok_or(Error::GoListedProgram { line: number })?;
            reading = Reading::default();
            programs.push(Listed {
                line: number,
                go: go.to_owned(),
                lines: Vec::new(),
            });
            continue;
        };
        let program = programs
            .last_mut()
            .ok_or(Error::GoListedBefore { line: number })?;
        program.lines.push((number, reading.line(number, said)?));
    }
    Ok(programs)
}

/// Whether `go` names a Go release as the go command says it: `go1.26.12`,
/// `go1.27rc1`, printable ASCII after `go1`.
fn release(go: &str) -> bool {
    go.strip_prefix("go1")
        .is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_graphic()))
}

/// A `build` line's `KEY=VALUE`, each unquoted where Go quoted it; none
/// where it is not one Go writes.
fn setting(text: &str) -> Option<(String, String)> {
    let (key, rest) = if text.starts_with('"') {
        let (key, length) = go_unquoted(text)?;
        (key, text.get(length..)?.strip_prefix('=')?)
    } else {
        let (key, rest) = text.split_once('=')?;
        (key.to_owned(), rest)
    };
    let value = if rest.starts_with('"') {
        let (value, length) = go_unquoted(rest)?;
        (length == rest.len()).then_some(value)?
    } else {
        rest.to_owned()
    };
    (!key.is_empty()).then_some((key, value))
}

/// The Go string quoted at the start of `text` (`strconv.Quote`'s form), and
/// how many bytes its quotes take: its escapes undone -- `\a \b \f \n \r
/// \t \v \\ \"`, `\xHH`, `\uHHHH`, `\UHHHHHHHH` -- or none where it is not one,
/// or holds a byte that is no UTF-8 (`\x80` and above, which Go writes for
/// such a byte): a request is UTF-8 text, so no value of the record that is
/// not can be one asked.
fn go_unquoted(text: &str) -> Option<(String, usize)> {
    let mut out = String::new();
    // Each character's place is counted after the opening quote.
    let mut characters = text.strip_prefix('"')?.char_indices();
    while let Some((at, character)) = characters.next() {
        match character {
            '"' => return Some((out, at + 2)),
            '\\' => {
                let (_, escape) = characters.next()?;
                let digits = match escape {
                    'x' => 2,
                    'u' => 4,
                    'U' => 8,
                    _ => {
                        out.push(match escape {
                            'a' => '\u{7}',
                            'b' => '\u{8}',
                            'f' => '\u{c}',
                            'n' => '\n',
                            'r' => '\r',
                            't' => '\t',
                            'v' => '\u{b}',
                            '\\' | '"' => escape,
                            _ => return None,
                        });
                        continue;
                    }
                };
                let mut code = 0_u32;
                for _ in 0..digits {
                    code = code * 16 + characters.next()?.1.to_digit(16)?;
                }
                if escape == 'x' && code >= 0x80 {
                    return None;
                }
                out.push(char::from_u32(code)?);
            }
            other => out.push(other),
        }
    }
    None
}

/// The module a line `mod` or `dep` says, by its fields: a path, a version
/// and perhaps a checksum; none where they are not that.
fn module(fields: &str) -> Option<Module> {
    let (path, version, sum) = columns(fields)?;
    Some(Module {
        path: path.to_owned(),
        version: version?.to_owned(),
        sum: present(sum),
        replacement: None,
    })
}

/// The fields of a module's line, a tab between each: a path, which is
/// never empty, then a version and a checksum where the line has them;
/// none for an empty path or more than three fields.
fn columns(fields: &str) -> Option<(&str, Option<&str>, Option<&str>)> {
    let mut each = fields.split('\t');
    let path = each.next().filter(|path| !path.is_empty())?;
    let version = each.next();
    let sum = each.next();
    each.next().is_none().then_some((path, version, sum))
}

/// A field that says something: none for one that is not there and for an
/// empty one, which Go writes for a checksum or a version it has not.
fn present(field: Option<&str>) -> Option<String> {
    field.filter(|field| !field.is_empty()).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use atomos_testkit::elf::{Builder, SHT_PROGBITS};
    use proptest::prelude::*;

    use super::{Build, Line, Listed, Module, Replacement, read, read_listed};
    use crate::{Error, go_build};

    /// The frames Go's command writes before and after the module lines
    /// (`cmd/go/internal/modload`'s `infoStart` and `infoEnd`).
    const START: [u8; 16] = [
        0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18,
        0xe6,
    ];
    const END: [u8; 16] = [
        0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8,
        0xf2,
    ];

    /// A section's type: the symbol table (`SHT_SYMTAB`), which a program
    /// stripped of its symbols has not.
    const SHT_SYMTAB: u32 = 2;

    /// `value` as a length Go writes before a string (`binary.PutUvarint`):
    /// seven bits a byte, the lowest first, the high bit set on every byte
    /// but the last.
    fn length(mut value: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        while value >= 0x80 {
            bytes.push(u8::try_from(value & 0x7f).expect("seven bits") | 0x80);
            value >>= 7;
        }
        bytes.push(u8::try_from(value).expect("seven bits"));
        bytes
    }

    /// The section Go's linker lays out (`cmd/link`'s `buildinfo`): the
    /// magic, the size of a pointer, the flag of the inline form, zeros to
    /// 32 bytes, then `version` and `lines` each after its length, padded
    /// with zeros to a multiple of 16 bytes.
    fn laid(version: &str, lines: &[u8]) -> Vec<u8> {
        let mut section = b"\xff Go buildinf:\x08\x02".to_vec();
        section.resize(32, 0);
        for string in [version.as_bytes(), lines] {
            section.extend(length(u64::try_from(string.len()).expect("a length")));
            section.extend_from_slice(string);
        }
        section.resize(section.len().next_multiple_of(16), 0);
        section
    }

    /// The module lines `text` between Go's frames.
    fn framed(text: &str) -> Vec<u8> {
        [&START[..], text.as_bytes(), &END[..]].concat()
    }

    /// A program as Go links one for x86-64 -- linked statically, at a
    /// fixed address -- holding its code and `section` as `.go.buildinfo`,
    /// and a symbol table where it has `symbols`, as one not stripped has.
    fn program(section: &[u8], symbols: bool) -> Vec<u8> {
        let mut program = Builder::new();
        program
            .file_type(2)
            .statically_linked()
            .section(".text", SHT_PROGBITS, b"\x0f\x05")
            .section(".go.buildinfo", SHT_PROGBITS, section);
        if symbols {
            program.section(".symtab", SHT_SYMTAB, &[0; 24]);
        }
        program.bytes()
    }

    /// A module at `version`, with the checksum `sum` where it has one.
    fn module(path: &str, version: &str, sum: Option<&str>) -> Module {
        Module {
            path: path.to_owned(),
            version: version.to_owned(),
            sum: sum.map(str::to_owned),
            replacement: None,
        }
    }

    /// The module lines of a program of a Go release whose main module is
    /// at `main`, as Go writes them: since Go 1.24 its version control's
    /// version and settings, before it `(devel)` and none.
    fn hello(main: &str) -> String {
        let control = if main == "(devel)" {
            ""
        } else {
            "build\tvcs=git\nbuild\tvcs.revision=0123456789abcdef0123456789abcdef01234567\n\
             build\tvcs.time=2026-12-01T12:00:00Z\nbuild\tvcs.modified=false\n"
        };
        format!(
            "path\texample.com/hello/cmd/hello\n\
             mod\texample.com/hello\t{main}\t\n\
             dep\tgolang.org/x/sys\tv0.30.0\th1:QT4XYZexample=\n\
             dep\tgolang.org/x/text\tv0.28.0\th1:Cc1exampletext=\n\
             build\t-buildmode=exe\nbuild\t-compiler=gc\nbuild\tCGO_ENABLED=0\n\
             build\tGOARCH=amd64\nbuild\tGOOS=linux\nbuild\tGOAMD64=v1\n{control}"
        )
    }

    /// Verifies: REQ-IMAGE-383. Technique: partition. Oracle: specification.
    /// A program of each Go release from 1.22 to 1.26 says the release, its
    /// main package, its main module -- `(devel)` before Go 1.24, its
    /// version control's version since -- and every module it depends on
    /// with its checksum, stripped of its symbols or not; the settings of
    /// its build passed by. Held to: `runtime/debug`'s `BuildInfo.String`,
    /// which writes the lines, and `cmd/link`'s layout of the section.
    #[test]
    fn every_go_release_s_build_information_is_read_whole() {
        for (go, main) in [
            ("go1.22.12", "(devel)"),
            ("go1.23.4", "(devel)"),
            ("go1.24.0", "v1.2.3"),
            ("go1.25.3", "v1.2.3"),
            ("go1.26.12", "v1.2.4-0.20261201120000-0123456789ab"),
        ] {
            let section = laid(go, &framed(&hello(main)));
            let expected = Build {
                go: go.to_owned(),
                path: Some("example.com/hello/cmd/hello".to_owned()),
                main: Some(module("example.com/hello", main, None)),
                modules: vec![
                    module("golang.org/x/sys", "v0.30.0", Some("h1:QT4XYZexample=")),
                    module("golang.org/x/text", "v0.28.0", Some("h1:Cc1exampletext=")),
                ],
            };
            for symbols in [true, false] {
                assert_eq!(
                    go_build(&program(&section, symbols)),
                    Ok(Some(expected.clone())),
                    "{go}"
                );
            }
            assert_eq!(read(&section), Ok(expected), "{go}");
        }
    }

    /// The module lines of k3s v1.37.4+k3s1's server, built by Go 1.26.12,
    /// as `go version -m` lists them, a module of each kind among them, and
    /// a replacement by a directory, as Go writes one.
    const K3S: &str = "path\tgithub.com/k3s-io/k3s/cmd/server\n\
        mod\tgithub.com/k3s-io/k3s\t(devel)\t\n\
        dep\tgithub.com/containerd/console\tv1.0.5\th1:R0ymNeydRqH2DmakFNdmjR2k0t7UPuiOV/N/27/qqsc=\n\
        dep\tgithub.com/containerd/containerd/v2\tv2.4.2\n\
        =>\tgithub.com/k3s-io/containerd/v2\tv2.3.8-k3s1\th1:eY0fJSKCCaGO24zc1d+UPOjWM9rUezIA7b16X8PSva4=\n\
        \n\
        dep\tgithub.com/golang/protobuf\tv1.5.4\n\
        =>\tgithub.com/golang/protobuf\tv1.5.4\th1:i7eJL8qZTpSEXOPTxNKhASYpMn+8e5Q6AdndVa1dWek=\n\
        \n\
        dep\tgithub.com/Microsoft/hcsshim\tv0.15.0\n\
        =>\tgithub.com/Microsoft/hcsshim\tv0.15.0-rc.1\th1:FbbwtQmiD+BVHynGkx5S65JkLyhkEiiTP8nrpmg2SZw=\n\
        \n\
        dep\texample.com/local\tv0.1.0\n\
        =>\t../local\t\t\n\
        \n\
        dep\tgithub.com/containerd/go-runc\tv1.1.0\th1:OX4f+/i2y5sUT7LhmcJH7GYrjjhHa1QI4e8yO0gGleA=\n\
        build\t-buildmode=pie\n\
        build\t-ldflags=\"-X github.com/k3s-io/k3s/pkg/version.Version=v1.37.4+k3s1 -w -s\"\n\
        build\tCGO_ENABLED=1\n\
        build\tCGO_CPPFLAGS=\n\
        build\tGOARCH=amd64\n\
        build\tGOOS=linux\n\
        build\tGOAMD64=v3\n";

    /// The section `.go.buildinfo` of k3s v1.37.4+k3s1's download as its
    /// publisher posts it -- its launcher, `cmd/k3s`, which unpacks the
    /// server from its data archive --, its bytes as `objcopy
    /// --dump-section` took them of the release's binary (SHA-256
    /// `ad6b0a99...`) on a build machine, 2026-12-30.
    const LAUNCHER: &[u8] =
        include_bytes!("../tests/fixtures/go/k3s-v1.37.4-launcher.go.buildinfo");

    /// A module's line as written out below: its path, version and sum,
    /// and what replaces it, by its version and sum.
    type Written = (
        &'static str,
        &'static str,
        Option<&'static str>,
        Option<(&'static str, &'static str)>,
    );

    /// The launcher's modules, as k3s v1.37.4+k3s1's section names them,
    /// written out by hand from its lines.
    const LAUNCHER_MODULES: [Written; 16] = [
        (
            "github.com/containerd/stargz-snapshotter/estargz",
            "v0.18.2",
            Some("h1:yXkZFYIzz3eoLwlTUZKz2iQ4MrckBxJjkmD16ynUTrw="),
            None,
        ),
        (
            "github.com/google/go-containerregistry",
            "v0.20.2",
            Some("h1:B1wPJ1SN/S7pB+ZAimcciVD+r+yV/l/DSArMxlbwseo="),
            None,
        ),
        (
            "github.com/klauspost/compress",
            "v1.20.5",
            Some("h1:rJj5VjH4xQxbnLphg6eqUcDxRFCw1jpMdDY9qXlrwSs="),
            None,
        ),
        (
            "github.com/opencontainers/go-digest",
            "v1.0.0",
            Some("h1:apOUWs51W5PlhuyGyz9FCeeBIOUDA/6nW8Oi/yOhh5U="),
            None,
        ),
        (
            "github.com/opencontainers/image-spec",
            "v1.1.1",
            Some("h1:y0fUlFfIZhPF1W537XOLg0/fcx6zcHCJwooC2xJA040="),
            None,
        ),
        (
            "github.com/pierrec/lz4",
            "v2.6.0+incompatible",
            Some("h1:Ix9yFKn1nSPBLFl/yZknTp8TU5G4Ps0JDmguYK6iH1A="),
            None,
        ),
        (
            "github.com/rancher/wharfie",
            "v0.7.1",
            Some("h1:/4MPrr71I7aXESB0C5DVf7an4H1TYOYv1yx6vA6eKko="),
            None,
        ),
        (
            "github.com/sirupsen/logrus",
            "v1.10.2",
            Some("h1:G2SED73/qrAu6YwbdxOD6peLkCBI3z7L+ykJFTXJBBo="),
            None,
        ),
        (
            "github.com/spf13/pflag",
            "v1.1.0",
            None,
            Some(("v1.0.10", "h1:4EBh2KAYBwaONj6b2Ye1GiHfwjqyROoF4RwYO+vPwFk=")),
        ),
        (
            "github.com/urfave/cli/v2",
            "v2.27.7",
            Some("h1:bH59vdhbjLv3LAvIu6gd0usJHgoTTPhCFib8qqOwXYU="),
            None,
        ),
        (
            "github.com/vbatts/tar-split",
            "v0.12.2",
            Some("h1:w/Y6tjxpeiFMR47yzZPlPj/FcPLpXbTUi/9H7d3CPa4="),
            None,
        ),
        (
            "github.com/xrash/smetrics",
            "v0.0.0-20240521201337-686a1a2994c1",
            Some("h1:gEOO8jv9F4OT7lGCjxCBTO/36wtF6j2nSip77qHd4x4="),
            None,
        ),
        (
            "golang.org/x/sync",
            "v0.25.0",
            Some("h1:dJnifr0nMV8/SBnBvdo4eSGGnrc3O4FFx6IqvtLcmRs="),
            None,
        ),
        (
            "golang.org/x/sys",
            "v0.50.0",
            None,
            Some(("v0.47.0", "h1:o7XGOvZQCADBQQ4Y7VNq2dRWQR7JmOUW8Kxx4ZsNgWs=")),
        ),
        (
            "google.golang.org/grpc",
            "v1.85.0",
            None,
            Some(("v1.83.2", "h1:EManeRomTObA0BU7I8vXgg/78uE5MJ9M8B39EX2WscU=")),
        ),
        (
            "gopkg.in/yaml.v2",
            "v2.4.0",
            Some("h1:D8xgwECY7CYvx+Y2n4sBz93Jn9JRvxdiyyo8CTfuKaY="),
            None,
        ),
    ];

    /// [`LAUNCHER_MODULES`] as the reader names them.
    fn launcher_modules() -> Vec<Module> {
        LAUNCHER_MODULES
            .into_iter()
            .map(|(path, version, sum, replaced)| Module {
                replacement: replaced.map(|(version, sum)| Replacement {
                    path: path.to_owned(),
                    version: Some(version.to_owned()),
                    sum: Some(sum.to_owned()),
                }),
                ..module(path, version, sum)
            })
            .collect()
    }

    /// Verifies: REQ-IMAGE-383. Technique: example. Oracle: k3s's release
    /// binary: its section's lines as decoded on their own by hand (a
    /// length, the release; a length, the lines between Go's frames), each
    /// module written out below. k3s's download is its launcher: its
    /// sixteen modules, three replaced by older versions of their own, and
    /// none of the server's -- no containerd, no Kubernetes -- which the
    /// module that lays it says it carries.
    #[test]
    fn k3s_s_download_is_its_launcher_and_links_none_of_the_server_s_modules() {
        let build = read(LAUNCHER).expect("read");
        assert_eq!(build.go, "go1.26.12");
        assert_eq!(build.path.as_deref(), Some("github.com/k3s-io/k3s/cmd/k3s"));
        assert_eq!(
            build.main,
            Some(module("github.com/k3s-io/k3s", "(devel)", None))
        );
        assert_eq!(build.modules, launcher_modules());
        // Laid in a program as the release lays it: read alike.
        assert_eq!(go_build(&program(LAUNCHER, false)), Ok(Some(build)));
    }

    /// Verifies: REQ-IMAGE-383. Technique: partition. Oracle: specification.
    /// A replacement names the module whose code the program holds: of the
    /// same path at another version or at its own, of another path, and of
    /// a directory, with no version; a module replaced by none holds its
    /// own. Held to: `runtime/debug`'s `BuildInfo.String`, and k3s's own
    /// lines as `go version -m` lists them.
    #[test]
    fn a_replacement_names_the_module_whose_code_the_program_holds() {
        let build = go_build(&program(&laid("go1.26.12", &framed(K3S)), false))
            .expect("read")
            .expect("a Go program");
        assert_eq!(build.go, "go1.26.12");
        assert_eq!(
            build.main,
            Some(module("github.com/k3s-io/k3s", "(devel)", None))
        );
        let linked: Vec<_> = build.modules.iter().map(Module::linked).collect();
        assert_eq!(
            linked,
            [
                ("github.com/containerd/console", Some("v1.0.5")),
                ("github.com/k3s-io/containerd/v2", Some("v2.3.8-k3s1")),
                ("github.com/golang/protobuf", Some("v1.5.4")),
                ("github.com/Microsoft/hcsshim", Some("v0.15.0-rc.1")),
                ("../local", None),
                ("github.com/containerd/go-runc", Some("v1.1.0")),
            ]
        );
        assert_eq!(
            build.modules[1],
            Module {
                replacement: Some(Replacement {
                    path: "github.com/k3s-io/containerd/v2".to_owned(),
                    version: Some("v2.3.8-k3s1".to_owned()),
                    sum: Some("h1:eY0fJSKCCaGO24zc1d+UPOjWM9rUezIA7b16X8PSva4=".to_owned()),
                }),
                ..module("github.com/containerd/containerd/v2", "v2.4.2", None)
            }
        );
        let directory = Some(Replacement {
            path: "../local".to_owned(),
            version: None,
            sum: None,
        });
        assert_eq!(build.modules[4].replacement, directory);
        assert_eq!(build.modules[4].path, "example.com/local");
        assert_eq!(build.modules[5].replacement, None);
        // The main module replaced, as a line after `mod` says it.
        let main = read(&laid(
            "go1.26.12",
            &framed("mod\texample.com/a\t(devel)\t\n=>\t../a\t\t\n\n"),
        ))
        .expect("read")
        .main
        .expect("a main module");
        assert_eq!(main.linked(), ("../a", None));
    }

    /// Verifies: REQ-IMAGE-383. Technique: partition. Oracle: specification.
    /// A program without the section -- of another language, linked
    /// statically or a library, or one without section headers and with
    /// no segment written to -- has no build information; what is no ELF
    /// file is refused as every reader of the crate refuses it.
    #[test]
    fn a_program_without_go_s_section_has_no_build_information() {
        let mut other = Builder::new();
        other
            .file_type(2)
            .statically_linked()
            .section(".text", SHT_PROGBITS, b"\x0f\x05");
        assert_eq!(go_build(&other.bytes()), Ok(None));
        let mut library = Builder::new();
        library
            .named(14, "liba.so.1")
            .section(".text", SHT_PROGBITS, b"\x0f\x05");
        assert_eq!(go_build(&library.bytes()), Ok(None));
        // A Go program whose section headers are gone, its section with
        // them, and no segment of it written to, to search instead.
        let mut headless = program(&laid("go1.26.12", &framed(&hello("v1.2.3"))), false);
        headless[0x28..0x30].copy_from_slice(&[0; 8]);
        assert_eq!(go_build(&headless), Ok(None));
        assert_eq!(go_build(b"#!/bin/sh\n"), Err(Error::NotElf));
        assert_eq!(go_build(b""), Err(Error::Short));
    }

    /// Verifies: REQ-IMAGE-383. Technique: partition. Oracle: specification.
    /// A Go program stripped of its section headers is searched as Go's own
    /// reader searches it: its first segment loaded to be written and not
    /// run, at each address a multiple of 16, for Go's magic -- found after
    /// 16 bytes of other data, and read as the section is; at an address
    /// of no multiple of 16, or in a segment run too, not found; a segment
    /// past the file refused. Held to: `debug/buildinfo`'s
    /// `elfExe.DataStart` and `searchMagic`.
    #[test]
    fn a_program_without_section_headers_is_searched_as_go_searches_it() {
        /// A loaded segment's type, and its flags: read, written, run.
        const PT_LOAD: u32 = 1;
        const READ: u32 = 4;
        const WRITTEN: u32 = 2;
        const RUN: u32 = 1;
        let information = laid("go1.26.12", &framed(&hello("v1.2.3")));
        let sectioned = go_build(&program(&information, false)).expect("read");
        assert!(sectioned.is_some(), "a Go program");
        // A program linked at Go's address whose segment `flags` holds
        // `before` bytes of other data, then the build information.
        let headless = |flags: u32, before: usize| {
            let data = [vec![0x5a; before], information.clone()].concat();
            let mut program = Builder::new();
            program.file_type(2).statically_linked().load_at(0x40_0000);
            let at = program.blob(&data);
            program.flagged_segment(
                PT_LOAD,
                flags,
                at,
                u64::try_from(data.len()).expect("a length"),
                0x1000,
            );
            program.bytes()
        };
        assert_eq!(
            go_build(&headless(READ | WRITTEN, 16)),
            Ok(sectioned.clone())
        );
        assert_eq!(go_build(&headless(READ | WRITTEN, 0)), Ok(sectioned));
        assert_eq!(go_build(&headless(READ | WRITTEN, 8)), Ok(None));
        assert_eq!(go_build(&headless(READ | WRITTEN | RUN, 16)), Ok(None));
        assert_eq!(go_build(&headless(READ, 16)), Ok(None));
        let mut past = Builder::new();
        past.file_type(2).statically_linked().flagged_segment(
            PT_LOAD,
            READ | WRITTEN,
            0x10_0000,
            64,
            0x1000,
        );
        assert_eq!(go_build(&past.bytes()), Err(Error::GoSegmentOutside));
    }

    /// Verifies: REQ-IMAGE-383. Technique: boundary. Oracle: specification.
    /// Module lines without their frames -- none at all, as of a program
    /// built outside a module, the two frames alone, 32 bytes, or 33 bytes
    /// whose last before the end frame ends no line -- say the Go release
    /// alone, as Go's own reader reads them; 33 bytes whose one line is
    /// empty, and 34 whose one line is read and refused, are read. Held
    /// to: `debug/buildinfo`'s test of the frames.
    #[test]
    fn module_lines_without_their_frames_say_the_go_release_alone() {
        let alone = Build {
            go: "go1.26.12".to_owned(),
            path: None,
            main: None,
            modules: Vec::new(),
        };
        for lines in [
            Vec::new(),
            framed("")[..31].to_vec(),
            framed(""),
            framed("x"),
            framed("\n"),
            // A line not ended before the end frame: none of it is read,
            // whatever its lines.
            framed("version\t1\nx"),
        ] {
            assert_eq!(
                read(&laid("go1.26.12", &lines)),
                Ok(alone.clone()),
                "{lines:?}"
            );
        }
        assert_eq!(
            read(&laid("go1.26.12", &framed("x\n"))),
            Err(Error::GoLineUnknown { line: 1 })
        );
    }

    /// Verifies: REQ-IMAGE-383. Technique: partition. Oracle: specification.
    /// The form of a Go before 1.18, whose build information lies behind
    /// two pointers, little-endian or big-endian, is refused, never read as
    /// a program without modules; the inline form of either order is read.
    #[test]
    fn the_pointer_form_of_a_go_before_1_18_is_refused() {
        let mut section = laid("go1.26.12", &framed(&hello("v1.2.3")));
        for flags in [0, 1] {
            section[15] = flags;
            assert_eq!(read(&section), Err(Error::GoPointers));
            assert_eq!(go_build(&program(&section, true)), Err(Error::GoPointers));
        }
        section[15] = 3;
        assert!(read(&section).is_ok());
        assert_eq!(
            Error::GoPointers.to_string(),
            "its Go build information is of a Go before 1.18, whose build information lies \
             behind pointers, which this reader does not follow"
        );
    }

    /// Verifies: REQ-IMAGE-383. Technique: boundary. Oracle: specification.
    /// A section that is not Go's, a header cut short, a length whose
    /// bytes run past the section or past 64 bits, a string past the
    /// section by one byte, and a version or module lines that are not
    /// text are refused, each for what it is; a string that ends with the
    /// section is read; and every truncation is an answer, never a panic.
    /// Held to: `encoding/binary`'s `Uvarint` and `debug/buildinfo`.
    #[test]
    fn a_header_or_a_length_past_the_section_is_refused() {
        let whole = laid("go1.26.12", &framed(&hello("v1.2.3")));
        let header = &whole[..32];
        assert_eq!(read(b"\x7fELF\x02\x01\x01"), Err(Error::GoMagic));
        assert_eq!(
            read(&[&b"\xfe"[..], &whole[1..]].concat()),
            Err(Error::GoMagic)
        );
        for cut in 0..32 {
            assert_eq!(read(&whole[..cut]), Err(Error::GoHeaderCut), "{cut}");
        }
        let not_text = [&START[..], &b"path\t\xff\n"[..], &END[..]].concat();
        for (after, why) in [
            (&b""[..], Err(Error::GoLengthOutside)),
            (b"\x80", Err(Error::GoLengthOutside)),
            // The largest length 64 bits hold, and one bit past it.
            (
                b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01",
                Err(Error::GoLengthOutside),
            ),
            (
                b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\x02",
                Err(Error::GoLengthOverflow),
            ),
            // An eleventh byte.
            (
                b"\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x00",
                Err(Error::GoLengthOverflow),
            ),
            (b"\x05go1.", Err(Error::GoLengthOutside)),
            (b"\x04go1.", Err(Error::GoLengthOutside)),
            (b"\x04go1.\x01", Err(Error::GoLengthOutside)),
            (b"\x00\x00", Err(Error::GoVersionMissing)),
            (b"\x02\xff\xfe\x00", Err(Error::GoVersionNotText)),
            // A length of more bytes than it needs, as Go reads one.
            (
                b"\x84\x00go1.\x00",
                Ok(Build {
                    go: "go1.".to_owned(),
                    path: None,
                    main: None,
                    modules: Vec::new(),
                }),
            ),
        ] {
            assert_eq!(read(&[header, after].concat()), why, "{after:?}");
        }
        assert_eq!(
            read(&laid("go1.26.12", &not_text)),
            Err(Error::GoModulesNotText)
        );
        for cut in 0..whole.len() {
            let _ = read(&whole[..cut]);
            let _ = go_build(&program(&whole[..cut], false));
        }
    }

    /// Verifies: REQ-IMAGE-383. Technique: syntax. Oracle: specification.
    /// A line none of Go's -- of another word, without a tab, of too few
    /// or too many fields, without a path, a setting without its key, a
    /// second main package or main module -- and a replacement after no
    /// `mod` or `dep` line are refused, by the line's number; every form
    /// Go writes is read. Held to: `runtime/debug`'s `BuildInfo.String`
    /// and `ParseBuildInfo`.
    #[test]
    fn a_line_none_of_go_s_is_refused_by_its_number() {
        let unknown = |line| Err(Error::GoLineUnknown { line });
        let alone = |line| Err(Error::GoReplacementAlone { line });
        let unread = |line| Err(Error::GoSettingUnread { line });
        for (text, why) in [
            ("path\ta\nversion\t1\n", unknown(2)),
            ("path a\n", unknown(1)),
            ("path\t\n", unknown(1)),
            ("path\ta\tb\n", unknown(1)),
            ("go\t\n", unknown(1)),
            ("path\ta\npath\tb\n", unknown(2)),
            ("mod\ta\n", unknown(1)),
            ("mod\ta\tv1\th1:x\tmore\n", unknown(1)),
            ("mod\ta\tv1\t\nmod\tb\tv1\t\n", unknown(2)),
            ("dep\t\tv1\n", unknown(1)),
            ("DEP\ta\tv1\n", unknown(1)),
            ("build\tCGO_ENABLED\n", unread(1)),
            ("build\t=1\n", unread(1)),
            ("build\ta=\"b\"c\n", unread(1)),
            ("build\t\"a\"b=c\n", unread(1)),
            ("build\ta=\"\\x80\"\n", unread(1)),
            ("=>\ta\tv1\t\n", alone(1)),
            ("path\ta\n=>\tb\n", alone(2)),
            ("dep\ta\tv1\n\n=>\tb\n", alone(3)),
            ("dep\ta\tv1\nbuild\tGOOS=linux\n=>\tb\n", alone(3)),
            ("dep\ta\tv1\n=>\tb\tv2\t\n=>\tc\n", alone(3)),
            ("dep\ta\tv1\n=>\t\tv2\t\n", unknown(2)),
            ("dep\ta\tv1\n=>\tb\n", unknown(2)),
            ("dep\ta\tv1\n=>\tb\tv2\n", unknown(2)),
            ("dep\ta\tv1\n=>\tb\tv2\th1:x\tmore\n", unknown(2)),
        ] {
            assert_eq!(read(&laid("go1.26.12", &framed(text))), why, "{text:?}");
        }
        let every = "go\tgo1.26.12\npath\ta/cmd\nmod\ta\tv1.0.0\t\n\
                     dep\tb\tv2.0.0\th1:b=\ndep\tc\tv3.0.0\n=>\td\tv4.0.0\th1:d=\n\n\
                     build\t-ldflags=\"-X a=b\"\nbuild\t\"key with space\"=x\nbuild\tCGO_CPPFLAGS=\n";
        let build = read(&laid("go1.26.12", &framed(every))).expect("read");
        assert_eq!(build.path.as_deref(), Some("a/cmd"));
        assert_eq!(build.modules.len(), 2);
        assert_eq!(build.modules[1].linked(), ("d", Some("v4.0.0")));
        assert_eq!(
            Error::GoLineUnknown { line: 7 }.to_string(),
            "line 7 of its Go build information is none Go writes"
        );
    }

    /// Verifies: REQ-IMAGE-383. Technique: partition. Oracle: specification.
    /// What `go version -m` lists of two programs -- each its own line,
    /// `<file>: <its Go>`, and its module lines after a tab -- is read by
    /// the reader of the section's lines: each program by its line, each
    /// line by its number in the listing, a setting's key and value
    /// unquoted as Go quoted them; a line that is no program's, a module
    /// line before any program's and a module line none of Go's are
    /// refused by their number in the listing. Held to: `cmd/go`'s `version
    /// -m`, `runtime/debug`'s `BuildInfo.String` and `strconv.Quote`.
    #[test]
    fn what_go_version_m_lists_is_read_by_the_same_lines() {
        let listed = "bin/a: go1.26.12\n\tpath\ta/cmd\n\tmod\ta\t(devel)\t\n\
                      \tdep\tb\tv1.0.0\n\t=>\t../b\t\t\n\t\n\
                      \tbuild\t\"key with space\"=\"x\\ty\"\nbin/b: go1.26.12\n";
        let module = |path: &str, version: &str| Module {
            path: path.to_owned(),
            version: version.to_owned(),
            sum: None,
            replacement: None,
        };
        assert_eq!(
            read_listed(listed),
            Ok(vec![
                Listed {
                    line: 1,
                    go: "go1.26.12".to_owned(),
                    lines: vec![
                        (2, Line::Path("a/cmd".to_owned())),
                        (3, Line::Main(module("a", "(devel)"))),
                        (4, Line::Dependency(module("b", "v1.0.0"))),
                        (
                            5,
                            Line::Replaced(Replacement {
                                path: "../b".to_owned(),
                                version: None,
                                sum: None,
                            })
                        ),
                        (6, Line::Empty),
                        (
                            7,
                            Line::Setting("key with space".to_owned(), "x\ty".to_owned())
                        ),
                    ],
                },
                Listed {
                    line: 8,
                    go: "go1.26.12".to_owned(),
                    lines: Vec::new(),
                },
            ])
        );
        assert_eq!(read_listed(""), Ok(Vec::new()));
        for (text, why) in [
            ("bin/a go1.26\n", Error::GoListedProgram { line: 1 }),
            ("bin/a: 1.26\n", Error::GoListedProgram { line: 1 }),
            (": go1.26\n", Error::GoListedProgram { line: 1 }),
            ("\tpath\ta\n", Error::GoListedBefore { line: 1 }),
            ("a: go1.26\n\tpath\n", Error::GoLineUnknown { line: 2 }),
            (
                "a: go1.26\n\tpath\ta\n\t=>\tb\tv1\t\n",
                Error::GoReplacementAlone { line: 3 },
            ),
            (
                "a: go1.26\n\tbuild\tab\n",
                Error::GoSettingUnread { line: 2 },
            ),
            // Each program's lines are its own: a second program may say
            // its main package again.
            (
                "a: go1.26\n\tpath\ta\nb: go1.26\n\tpath\tb\n\tpath\tc\n",
                Error::GoLineUnknown { line: 5 },
            ),
        ] {
            assert_eq!(read_listed(text), Err(why), "{text:?}");
        }
    }

    /// The module lines of `build` as Go's `BuildInfo.String` writes them,
    /// the release first and a setting of the build last -- and a module's
    /// checksum beside its replacement too, where it has one, which Go's
    /// own writer leaves off and its reader reads.
    fn written(build: &Build) -> String {
        let mut lines = vec![format!("go\t{}", build.go)];
        if let Some(path) = &build.path {
            lines.push(format!("path\t{path}"));
        }
        let main = build.main.iter().map(|main| ("mod", main));
        for (word, module) in main.chain(build.modules.iter().map(|each| ("dep", each))) {
            let sum = module.sum.as_deref().unwrap_or_default();
            let (path, version) = (&module.path, &module.version);
            match &module.replacement {
                None => lines.push(format!("{word}\t{path}\t{version}\t{sum}")),
                Some(replacement) => {
                    let sum = module.sum.as_deref().map(|sum| format!("\t{sum}"));
                    lines.push(format!(
                        "{word}\t{path}\t{version}{}",
                        sum.unwrap_or_default()
                    ));
                    lines.push(format!(
                        "=>\t{}\t{}\t{}",
                        replacement.path,
                        replacement.version.as_deref().unwrap_or_default(),
                        replacement.sum.as_deref().unwrap_or_default()
                    ));
                    lines.push(String::new());
                }
            }
        }
        lines.push("build\tCGO_ENABLED=0".to_owned());
        lines.into_iter().map(|line| line + "\n").collect()
    }

    /// A path, a version or a checksum: any text without the tab and the
    /// line's end that part the fields and the lines.
    const TEXT: &str = "[^\\t\\n]{1,24}";

    /// Any module, replaced or not; its version empty too.
    fn any_module() -> impl Strategy<Value = Module> {
        let replacement = (TEXT, prop::option::of(TEXT), prop::option::of(TEXT))
            .prop_map(|(path, version, sum)| Replacement { path, version, sum });
        (
            TEXT,
            "[^\\t\\n]{0,24}",
            prop::option::of(TEXT),
            prop::option::of(replacement),
        )
            .prop_map(|(path, version, sum, replacement)| Module {
                path,
                version,
                sum,
                replacement,
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-IMAGE-383. Technique: property. Oracle: relation.
        /// What Go's writer writes of any build information -- any release,
        /// main package and modules, each replaced or not, by a module or a
        /// directory -- laid out as Go's linker lays it, is read back as it
        /// was, of the section alone and of a program holding it.
        #[test]
        fn what_go_s_writer_writes_is_read_back_as_it_was(
            go in TEXT,
            path in prop::option::of(TEXT),
            main in prop::option::of(any_module()),
            modules in prop::collection::vec(any_module(), 0..8),
        ) {
            let build = Build { go, path, main, modules };
            let section = laid(&build.go, &framed(&written(&build)));
            prop_assert_eq!(read(&section), Ok(build.clone()));
            prop_assert_eq!(go_build(&program(&section, false)), Ok(Some(build)));
        }
    }
}
