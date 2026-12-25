// SPDX-License-Identifier: Apache-2.0

//! Every library once, shared (D-20261223-2358): what the audit's rule of
//! linkage reads of a finished image's binaries ([`crate::audit`]).
//!
//! Every program atomos puts into an image is linked dynamically against
//! glibc (decision 0039), and the owner's decision of 2026-12-23 asks it to
//! be validated: no library linked statically in one part of atomos that
//! other parts carry too. A finished image holds it of every file, whoever
//! wrote it -- a package's, a recipe's, atomos's own -- in the root and in
//! the initramfs:
//!
//! - every program is started through glibc's loader, [`LOADER`]: none is
//!   linked statically ([`Finding::Static`]), and none names another C
//!   library's loader ([`Finding::Loader`]), musl's or klibc's;
//! - every shared object's name (`DT_SONAME`) is one file's: a second file
//!   of the same name is a second copy of a library the image carries
//!   already ([`Finding::Soname`]).
//!
//! What a decision lets be otherwise is a row of the exceptions,
//! `data/linkage-exceptions.tsv` ([`Exceptions`]): its part of the image,
//! its file or every file of its provider, the provider -- a Debian
//! package or a recipe -- that put it there, which finding it excuses, the
//! decision that lets it, and the roadmap row whose work ends it. A row
//! excuses only a file its provider installed, so that a file of the same
//! path from elsewhere is refused all the same.
//!
//! A library compiled into a program is not refused: its bytes cannot prove
//! that the copy is there, let alone that it is not. Where a program carries
//! the texts only a library's own code holds ([`FINGERPRINTS`]) and neither needs
//! nor loads that library, the build says it found a copy, and whether the
//! image carries the library as a shared object too -- detected and warned,
//! never refused (D-20261223-0423-2): Chromium's build is Google's, and its
//! own copies are a named exception (D-20261224-0138-4).

use std::collections::BTreeMap;

/// glibc's loader for x86-64, by the path every program names it by
/// (`PT_INTERP`): the System V ABI's x86-64 supplement.
pub const LOADER: &str = "/lib64/ld-linux-x86-64.so.2";

/// The exceptions as the engine carries them.
const EXCEPTIONS: &str = include_str!("../data/linkage-exceptions.tsv");

/// The part of an image a binary is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Part {
    /// The root file system, packed into the system's slot.
    Root,
    /// The initramfs, in the UKI beside the kernel.
    Initramfs,
}

impl Part {
    /// As a row and a message name it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Initramfs => "initramfs",
        }
    }
}

/// What the rule refuses of a binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Finding {
    /// A program linked statically: it carries its C library, and whatever
    /// else it was linked with, in itself.
    Static,
    /// A program started through a loader other than glibc's: another C
    /// library.
    Loader,
    /// A shared object whose name another file of the same part has too.
    Soname,
    /// A binary for this machine the reader cannot read: what it is
    /// linked with is not known, and no row excuses that.
    Unreadable,
}

impl Finding {
    /// As a row and the build record name it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Loader => "loader",
            Self::Soname => "soname",
            Self::Unreadable => "unreadable",
        }
    }
}

/// Who put a file into the image: a Debian package, or a recipe of the
/// base, as a row names it -- `debian:<package>`, `recipe:<name>` -- so
/// that a row takes either, before the Debian exit and after.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Provider {
    /// A Debian package, by its name.
    Debian(String),
    /// A recipe of the base, by its name.
    Recipe(String),
}

impl std::fmt::Display for Provider {
    /// As a row and the build record name it: `debian:<package>`,
    /// `recipe:<name>`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Debian(package) => write!(formatter, "debian:{package}"),
            Self::Recipe(recipe) => write!(formatter, "recipe:{recipe}"),
        }
    }
}

/// What a row excuses: one file, by its absolute path, or every file its
/// provider installed (`*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// The file at this path.
    Path(String),
    /// Every file of the row's provider.
    Every,
}

/// One row of the exceptions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exception {
    /// The part of the image.
    pub part: Part,
    /// The file, or every file of the provider.
    pub subject: Subject,
    /// Who put it there.
    pub provider: Provider,
    /// What it excuses.
    pub finding: Finding,
    /// The owner's decision, or the settled question, that lets it be.
    pub decision: String,
    /// The roadmap row whose work ends it; `None` where the decision keeps
    /// it.
    pub ends: Option<String>,
    /// Why.
    pub why: String,
}

/// Every row of the exceptions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exceptions(pub Vec<Exception>);

/// Why the exceptions do not read: the line, counted from one, and what is
/// wrong with it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line} of the linkage exceptions {why}")]
pub struct Unread {
    /// The line.
    pub line: usize,
    /// What is wrong with it.
    pub why: String,
}

/// The columns of a row, in their order.
const COLUMNS: usize = 7;

impl Exceptions {
    /// The exceptions the engine carries, read.
    ///
    /// # Errors
    ///
    /// [`Unread`], naming the first line that is no row.
    pub fn carried() -> Result<Self, Unread> {
        Self::read(EXCEPTIONS)
    }

    /// The exceptions `text` holds: comment lines (`#`) and empty ones
    /// passed by, every other line a row of seven columns, a tab between
    /// each -- the part (`root`, `initramfs`), an absolute path or `*`, the
    /// provider (`debian:<package>`, `recipe:<name>`), the finding
    /// (`static`, `loader`, `soname`), the decision, the row that ends it
    /// or `-`, and why. A path is one file's, so `*` excuses every file of
    /// its provider; no two rows say the same of the same.
    ///
    /// # Errors
    ///
    /// [`Unread`], naming the first line that is no row.
    pub fn read(text: &str) -> Result<Self, Unread> {
        let mut rows = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let wrong = |why: &str| Unread {
                line: index + 1,
                why: why.to_owned(),
            };
            let columns: Vec<&str> = line.split('\t').collect();
            let [part, path, provider, finding, decision, ends, why] = columns[..] else {
                return Err(wrong(&format!(
                    "has {} column(s), and a row has {COLUMNS}: part, path, provider, finding, \
                     decision, ends and why",
                    columns.len()
                )));
            };
            if [part, path, provider, finding, decision, ends, why]
                .iter()
                .any(|column| column.trim().is_empty() || column.trim() != *column)
            {
                return Err(wrong(
                    "has an empty column, or blanks around one: each says its part",
                ));
            }
            let part = match part {
                "root" => Part::Root,
                "initramfs" => Part::Initramfs,
                _ => return Err(wrong("names no part of an image: root or initramfs")),
            };
            let subject = match path {
                "*" => Subject::Every,
                path if path.starts_with('/') && !path.ends_with('/') => {
                    Subject::Path(path.to_owned())
                }
                _ => {
                    return Err(wrong(
                        "names neither a file by its absolute path nor every file of its \
                         provider, *",
                    ));
                }
            };
            let provider = match provider.split_once(':') {
                Some(("debian", name)) if !name.is_empty() => Provider::Debian(name.to_owned()),
                Some(("recipe", name)) if !name.is_empty() => Provider::Recipe(name.to_owned()),
                _ => {
                    return Err(wrong(
                        "names no provider: debian:<package> or recipe:<name>",
                    ));
                }
            };
            let finding = match finding {
                "static" => Finding::Static,
                "loader" => Finding::Loader,
                "soname" => Finding::Soname,
                _ => return Err(wrong("names no finding: static, loader or soname")),
            };
            let row = Exception {
                part,
                subject,
                provider,
                finding,
                decision: decision.to_owned(),
                ends: (ends != "-").then(|| ends.to_owned()),
                why: why.to_owned(),
            };
            if rows.iter().any(|other: &Exception| {
                (other.part, &other.subject, &other.provider, other.finding)
                    == (row.part, &row.subject, &row.provider, row.finding)
            }) {
                return Err(wrong("says again what a row above it says"));
            }
            rows.push(row);
        }
        Ok(Self(rows))
    }

    /// The row that excuses `finding` of the file at `path` in `part`, which
    /// `provider` installed: one of its part and finding that names the
    /// file, or every file of that provider.
    #[must_use]
    pub fn excusing(
        &self,
        (part, path): (Part, &str),
        finding: Finding,
        provider: Option<&Provider>,
    ) -> Option<&Exception> {
        let provider = provider?;
        self.0.iter().find(|row| {
            row.part == part
                && row.finding == finding
                && row.provider == *provider
                && match &row.subject {
                    Subject::Path(named) => named == path,
                    Subject::Every => true,
                }
        })
    }
}

/// A binary that is refused unless a row excuses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The binary, by its absolute path in its part.
    pub path: String,
    /// What is refused of it.
    pub finding: Finding,
    /// The loader it names, for [`Finding::Loader`]; its name, for
    /// [`Finding::Soname`]; why it cannot be read, for
    /// [`Finding::Unreadable`].
    pub said: Option<String>,
}

/// What the rule reads of the binaries of one part: each it refuses, and
/// each shared object's name with the files that bear it.
#[derive(Debug, Default)]
pub struct Read {
    /// Each program linked statically or started by another loader, in the
    /// order of their paths.
    pub programs: Vec<Found>,
    /// Each name of a shared object, with every file of the part that has
    /// it, in the order of their paths.
    pub sonames: BTreeMap<String, Vec<String>>,
}

/// What the rule reads of `files`, each a regular file of one part by its
/// absolute path, with its bytes. A file that is no binary the loader of
/// this machine loads -- no ELF, an object file or a kernel's module,
/// another machine's firmware, of another class or byte order -- is not its
/// subject: the kernel does not start it, and no loader loads it. A binary
/// for this machine the reader cannot read is refused, saying why.
#[must_use]
pub fn read<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Read {
    use atomos_image::elf::Error;
    let mut read = Read::default();
    for (path, bytes) in files {
        if !bytes.starts_with(b"\x7fELF") {
            continue;
        }
        // Read whole, and how it is started: the second reads what the
        // first did, and fails only where it does.
        let read_whole = atomos_image::elf::read(bytes)
            .and_then(|object| Ok((object, atomos_image::elf::linkage(bytes)?)));
        let (object, linkage) = match read_whole {
            Ok(read) => read,
            Err(why) if why.foreign() || matches!(why, Error::BigEndian | Error::NotProgram) => {
                continue;
            }
            Err(why) => {
                read.programs.push(Found {
                    path: path.to_owned(),
                    finding: Finding::Unreadable,
                    said: Some(why.to_string()),
                });
                continue;
            }
        };
        match linkage {
            atomos_image::elf::Linkage::Interpreted(loader) if loader == LOADER => {}
            atomos_image::elf::Linkage::Interpreted(loader) => read.programs.push(Found {
                path: path.to_owned(),
                finding: Finding::Loader,
                said: Some(loader),
            }),
            atomos_image::elf::Linkage::Static => read.programs.push(Found {
                path: path.to_owned(),
                finding: Finding::Static,
                said: None,
            }),
            atomos_image::elf::Linkage::Shared => {}
        }
        // A library that may be run -- glibc's -- has an interpreter and a
        // name: its name is asked of every binary.
        if let Some(soname) = object.soname {
            read.sonames
                .entry(soname)
                .or_default()
                .push(path.to_owned());
        }
    }
    read.programs
        .sort_by(|one, other| one.path.cmp(&other.path));
    for paths in read.sonames.values_mut() {
        paths.sort();
    }
    read
}

/// Who put each file of a part there, by its absolute path: a file of no
/// provider's is not named.
pub type Owners = BTreeMap<String, Provider>;

/// A file a row let be: where it is, what the rule found of it, who put
/// it there and the decision of the row that excused it -- what the build
/// record keeps, so that a row which excuses nothing shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excused {
    /// The part of the image.
    pub part: Part,
    /// The file, by its absolute path in its part.
    pub path: String,
    /// What the rule found of it.
    pub finding: Finding,
    /// Who put it there.
    pub provider: Provider,
    /// The decision of the row.
    pub decision: String,
}

/// What the rule makes of one part.
#[derive(Debug, Default)]
pub struct Judged {
    /// Each binary no row excuses: each program refused, and each file of
    /// a name two files or more bear unexcused.
    pub refused: Vec<Found>,
    /// Each file a row excused, in the order of the findings.
    pub excused: Vec<Excused>,
}

/// What the rule makes of a finished image's part, `owners` saying who put
/// each file there. Of the files of one name, all but one may be excused:
/// the one left is the image's own.
#[must_use]
pub fn judged(part: Part, read: &Read, exceptions: &Exceptions, owners: &Owners) -> Judged {
    let mut judged = Judged::default();
    let mut weigh = |path: &str, finding| -> bool {
        let provider = owners.get(path);
        match exceptions.excusing((part, path), finding, provider) {
            Some(row) => {
                judged.excused.push(Excused {
                    part,
                    path: path.to_owned(),
                    finding,
                    provider: row.provider.clone(),
                    decision: row.decision.clone(),
                });
                true
            }
            None => false,
        }
    };
    let mut refused: Vec<Found> = read
        .programs
        .iter()
        .filter(|found| !weigh(&found.path, found.finding))
        .cloned()
        .collect();
    for (soname, paths) in &read.sonames {
        if paths.len() < 2 {
            continue;
        }
        let unexcused: Vec<&String> = paths
            .iter()
            .filter(|path| !weigh(path, Finding::Soname))
            .collect();
        if unexcused.len() > 1 {
            refused.extend(unexcused.into_iter().map(|path| Found {
                path: path.clone(),
                finding: Finding::Soname,
                said: Some(soname.clone()),
            }));
        }
    }
    judged.refused = refused;
    judged
}

/// A library whose own code carries texts no other code does: its name,
/// those texts -- all of them, so that a program that only mentions one is
/// not taken for a copy -- and the prefixes of the names its shared objects
/// bear, by which a program needs or loads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint {
    /// The library, as a person names it.
    pub library: &'static str,
    /// Texts its own code carries, every one.
    pub texts: &'static [&'static str],
    /// The beginnings of its shared objects' names.
    pub sonames: &'static [&'static str],
}

/// The libraries whose copies the build looks for: texts their code
/// carries for its own messages, its copyright or its version, which a
/// program that only calls the library never holds -- the names of its
/// functions are no such texts, since a program that calls one names it.
pub const FINGERPRINTS: &[Fingerprint] = &[
    Fingerprint {
        library: "zlib",
        texts: &[" deflate 1.", " Jean-loup Gailly and Mark Adler "],
        sonames: &["libz.so."],
    },
    Fingerprint {
        library: "bzip2",
        texts: &["bzip2/libbzip2: internal error number"],
        sonames: &["libbz2.so."],
    },
    Fingerprint {
        library: "zstd",
        texts: &["Frame requires too much memory for decoding"],
        sonames: &["libzstd.so."],
    },
    Fingerprint {
        library: "SQLite",
        texts: &["SQLite format 3", "sqlite_master"],
        sonames: &["libsqlite3.so."],
    },
    Fingerprint {
        library: "libpng",
        texts: &["libpng version 1."],
        sonames: &["libpng16.so."],
    },
    Fingerprint {
        library: "libjpeg-turbo",
        texts: &["JPEG datastream contains no image"],
        sonames: &["libjpeg.so.", "libturbojpeg.so."],
    },
    Fingerprint {
        library: "libvpx",
        texts: &["WebM Project VP"],
        sonames: &["libvpx.so."],
    },
    Fingerprint {
        library: "FFmpeg",
        texts: &["Invalid data found when processing input"],
        sonames: &[
            "libavutil.so.",
            "libavcodec.so.",
            "libavformat.so.",
            "libavfilter.so.",
            "libavdevice.so.",
            "libswscale.so.",
            "libswresample.so.",
        ],
    },
    Fingerprint {
        library: "ICU",
        texts: &["icudt7"],
        sonames: &["libicuuc.so.", "libicudata.so.", "libicui18n.so."],
    },
    Fingerprint {
        library: "libxml2",
        texts: &[
            "xmlParseCharRef: invalid xmlChar value",
            "Document is empty",
        ],
        sonames: &["libxml2.so."],
    },
    Fingerprint {
        library: "BoringSSL",
        texts: &["BoringSSL"],
        sonames: &[],
    },
    Fingerprint {
        library: "jemalloc",
        texts: &["<jemalloc>:"],
        sonames: &["libjemalloc.so."],
    },
    Fingerprint {
        library: "mimalloc",
        texts: &["mimalloc: "],
        sonames: &["libmimalloc.so."],
    },
];

/// A copy of a library found in a binary: which binary, which library, and
/// the shared objects of that library the same part carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    /// The binary, by its absolute path.
    pub path: String,
    /// The library.
    pub library: &'static str,
    /// The files of the part that are that library as a shared object, by
    /// their paths; none where the part carries none.
    pub shared: Vec<String>,
}

/// Every copy of a library of [`FINGERPRINTS`] the binaries of one part carry --
/// `files` and what [`read`] read of them -- each in a binary that is not
/// that library, and neither needs (`DT_NEEDED`) nor loads (its dlopen
/// notes) it; in the order of their paths, the libraries in [`FINGERPRINTS`]'
/// order. Every core takes the next binary, the largest first, until none
/// is left: a desktop's binaries are more than a gigabyte, a third of it
/// Chromium's one program.
#[must_use]
pub fn copies(files: &[(&str, &[u8])], read: &Read) -> Vec<Carried> {
    let finders: Vec<Vec<memchr::memmem::Finder<'static>>> = FINGERPRINTS
        .iter()
        .map(|copy| {
            copy.texts
                .iter()
                .map(|text| memchr::memmem::Finder::new(text.as_bytes()))
                .collect()
        })
        .collect();
    let mut binaries: Vec<(&str, &[u8])> = files
        .iter()
        .copied()
        .filter(|(_, bytes)| bytes.starts_with(b"\x7fELF"))
        .collect();
    binaries.sort_by_key(|(_, bytes)| std::cmp::Reverse(bytes.len()));
    let of = |prefixes: &[&str], name: &str| prefixes.iter().any(|prefix| name.starts_with(prefix));
    let found_in = |(path, bytes): (&str, &[u8])| -> Vec<Carried> {
        let Ok(object) = atomos_image::elf::read(bytes) else {
            return Vec::new();
        };
        let loaded: Vec<String> = atomos_image::elf::dlopen(bytes)
            .unwrap_or_default()
            .into_iter()
            .flat_map(|dlopen| dlopen.sonames)
            .collect();
        FINGERPRINTS
            .iter()
            .zip(&finders)
            .filter(|(copy, finders)| {
                object
                    .soname
                    .as_deref()
                    .is_none_or(|own| !of(copy.sonames, own))
                    && !object
                        .needed
                        .iter()
                        .chain(&loaded)
                        .any(|name| of(copy.sonames, name))
                    && finders.iter().all(|finder| finder.find(bytes).is_some())
            })
            .map(|(copy, _)| Carried {
                path: path.to_owned(),
                library: copy.library,
                shared: read
                    .sonames
                    .iter()
                    .filter(|(name, _)| of(copy.sonames, name))
                    .flat_map(|(_, paths)| paths.iter().cloned())
                    .collect(),
            })
            .collect()
    };
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let (found_in, next, binaries) = (&found_in, &next, &binaries);
    let mut out: Vec<Carried> = std::thread::scope(|scope| {
        let shares: Vec<_> = (0..cores.min(binaries.len()))
            .map(|_| {
                scope.spawn(move || {
                    let mut found = Vec::new();
                    while let Some(binary) =
                        binaries.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                    {
                        found.extend(found_in(*binary));
                    }
                    found
                })
            })
            .collect();
        shares.into_iter().flat_map(joined).collect()
    });
    out.sort_by(|one, other| one.path.cmp(&other.path));
    out
}

/// What the thread `share` returned; its panic, where it panicked, the
/// caller's: a share that panicked is not one that found nothing.
fn joined<T>(share: std::thread::ScopedJoinHandle<'_, T>) -> T {
    share
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[cfg(test)]
mod tests {
    use super::{Exceptions, Finding, Part, Provider, Subject};

    /// Verifies: REQ-IMAGE-343. Technique: partition -- each provider and
    /// finding a row names, said again as the build record says it, is the
    /// row's own text; and the reader's own finding, which no row may name,
    /// has a word of its own. Oracle: the table's header.
    #[test]
    fn a_row_s_provider_and_finding_are_said_as_the_row_names_them() {
        let read = Exceptions::read(
            "root\t/a\tdebian:libc-bin\tstatic\tD\t-\twhy\n\
             root\t/b\trecipe:busybox\tloader\tD\t-\twhy\n\
             root\t/c\tdebian:p\tsoname\tD\t-\twhy\n",
        )
        .expect("three rows");
        let said: Vec<(String, &str)> = read
            .0
            .iter()
            .map(|row| (row.provider.to_string(), row.finding.word()))
            .collect();
        assert_eq!(
            said,
            [
                ("debian:libc-bin".to_owned(), "static"),
                ("recipe:busybox".to_owned(), "loader"),
                ("debian:p".to_owned(), "soname"),
            ]
        );
        assert_eq!(Finding::Unreadable.word(), "unreadable");
        assert!(Exceptions::read("root\t/a\tdebian:p\tunreadable\tD\t-\twhy\n").is_err());
    }

    /// Verifies: REQ-IMAGE-338. Technique: syntax -- every column of a row
    /// in its forms, and each way a line is no row. Oracle: specification,
    /// the table's header.
    #[test]
    fn the_exceptions_read_as_rows_of_seven_columns_and_refuse_each_other_line() {
        let read = Exceptions::read(
            "# a comment\n\nroot\t/usr/sbin/ldconfig\tdebian:libc-bin\tstatic\tD-1\t-\twhy\n\
             initramfs\t*\trecipe:busybox\tloader\tQ-2\tM8.42\tbecause\n",
        )
        .expect("two rows");
        assert_eq!(read.0.len(), 2);
        assert_eq!(read.0[0].part, Part::Root);
        assert_eq!(
            read.0[0].subject,
            Subject::Path("/usr/sbin/ldconfig".to_owned())
        );
        assert_eq!(read.0[0].provider, Provider::Debian("libc-bin".to_owned()));
        assert_eq!(
            (read.0[0].finding, read.0[0].ends.as_deref()),
            (Finding::Static, None)
        );
        assert_eq!(read.0[1].part, Part::Initramfs);
        assert_eq!(read.0[1].subject, Subject::Every);
        assert_eq!(read.0[1].provider, Provider::Recipe("busybox".to_owned()));
        assert_eq!(read.0[1].finding, Finding::Loader);
        assert_eq!(read.0[1].ends.as_deref(), Some("M8.42"));
        let row = |columns: &[&str]| columns.join("\t");
        let good = ["root", "/a", "debian:p", "soname", "D", "-", "why"];
        for (index, bad, why) in [
            (0, "usr", "names no part"),
            (1, "a", "names neither a file"),
            (1, "/a/", "names neither a file"),
            (2, "debian:", "names no provider"),
            (2, "rpm:p", "names no provider"),
            (2, "p", "names no provider"),
            (3, "dynamic", "names no finding"),
            (4, "", "an empty column"),
            (6, " why", "blanks around one"),
        ] {
            let mut columns = good;
            columns[index] = bad;
            let refused = Exceptions::read(&row(&columns)).expect_err(bad);
            assert_eq!(refused.line, 1, "{bad}");
            assert!(
                atomos_error::said(&refused).contains(why),
                "{bad}: {}",
                atomos_error::said(&refused)
            );
        }
        let short = Exceptions::read(&row(&good[..6])).expect_err("six columns");
        assert!(
            atomos_error::said(&short).contains("has 6 column(s)"),
            "{}",
            atomos_error::said(&short)
        );
        let twice =
            Exceptions::read(&format!("{}\n{}\n", row(&good), row(&good))).expect_err("said twice");
        assert_eq!(twice.line, 2);
        assert!(
            atomos_error::said(&twice).contains("says again"),
            "{}",
            atomos_error::said(&twice)
        );
    }

    /// Verifies: REQ-IMAGE-339. Technique: error guessing -- a share of
    /// the scan that panics. Oracle: specification -- its panic is the
    /// caller's, never an empty share.
    #[test]
    fn a_share_of_the_scan_that_panics_hands_its_panic_on() {
        std::thread::scope(|scope| {
            assert_eq!(super::joined(scope.spawn(|| 7)), 7);
            let panicking = scope.spawn(|| -> u8 { std::panic::panic_any("a share's panic") });
            let caught =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| super::joined(panicking)))
                    .expect_err("handed on");
            assert_eq!(caught.downcast_ref::<&str>(), Some(&"a share's panic"));
        });
    }

    /// Verifies: REQ-IMAGE-339. Technique: inspection of the fingerprints.
    /// Oracle: specification -- a fingerprint is texts, every one of them
    /// found, so that one without any would find a copy in every binary.
    #[test]
    fn every_fingerprint_has_texts_and_names_its_library() {
        for fingerprint in super::FINGERPRINTS {
            assert!(!fingerprint.texts.is_empty(), "{}", fingerprint.library);
            // Six bytes are met by chance once in 2^48 places: in a desktop's
            // 2^30 bytes of binaries, about once in 2^18 images.
            assert!(
                fingerprint.texts.iter().all(|text| text.len() >= 6),
                "{}: a text short enough to be met by chance",
                fingerprint.library
            );
        }
    }

    /// Verifies: REQ-IMAGE-338. Technique: syntax. Oracle: specification --
    /// the table the engine carries is rows, each naming a decision.
    #[test]
    fn the_exceptions_the_engine_carries_read() {
        let carried = Exceptions::carried().expect("the engine's own table reads");
        assert_ne!(carried.0.len(), 0);
        assert!(carried.0.iter().all(|row| !row.decision.is_empty()));
    }
}
