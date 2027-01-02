// SPDX-License-Identifier: Apache-2.0

//! The atomos website (roadmap M14.47, CONTRIBUTING §8b): `site/`, built
//! with the manual into one directory ready to upload -- `public/`, which a
//! static web server publishes as it is: the start page, the download page,
//! the manual beneath `manual/`, and what browsers, search engines and the
//! server are told about them; and beside it how each common server is to
//! send it, and what is still to be done before it is published.
//!
//! Nothing on a page is typed twice: every number is counted in the
//! repository or read from a measurement at this build, the key's
//! fingerprints are computed from the keys, a release is offered only as
//! its own sums describe it, and every claim names the roadmap rows that
//! build it and the decisions it was written from. The pages ask nothing
//! of another site: no font, no script, no style, no image of anyone
//! else's, and a Content Security Policy that allows the site's own files
//! alone.

mod audit;
pub(crate) mod checking;
mod claims;
pub(crate) mod facts;
mod figures;
mod mark;
mod pages;
mod release;
mod serving;
mod sources;
mod stylesheet;
mod terminals;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::{Brotli, Gzip};
use atomos_jinja::Value;
use atomos_output::{Output, Summary};
use atomos_quantity_notation::{Count, Notation, Numbers, Stored};
use atomos_uri::Reference;

use crate::pictures;
use pages::object;

pub(crate) use claims::{Roadmap, roadmap};

/// The site's sources, beneath the workspace.
pub(crate) const SOURCE: &str = "site";

/// How the site, which is English, writes a quantity (§5d rule 55): its
/// thousands set apart by commas, as British English does.
const ENGLISH: Notation<'static> = Notation {
    numbers: Numbers {
        radix: '.',
        group_separator: Some(','),
    },
    ..Notation::ENGLISH
};

/// The partial every terminal of the start page is drawn with, beneath the
/// templates.
const TERMINAL: &str = "terminal.html";

/// The file a build leaves in the directory it built into: what says that
/// the next build may empty it.
const MARK: &str = ".atomos-site-build";

/// The repository's security policy (Q-611): where `security.txt`'s
/// `Policy` points, as the forge shows the repository's files.
const POLICY: &str = "SECURITY.md";

/// The directory of a build that is uploaded, whole, into a web server's
/// root.
pub(crate) const PUBLIC: &str = "public";

/// The address a site is built for where none is given: a name that is no
/// host's (`.invalid`, RFC 2606), which a release build refuses.
pub(crate) const PLACEHOLDER: &str = "https://atomos.invalid/";

/// The colours a browser draws around the site before it is drawn: the
/// page's ground in the light scheme, which the manifest names.
const GROUND: &str = "#f6f7f9";

/// The preview card's size, as Open Graph and X recommend it.
const CARD: (u32, u32) = (1200, 630);

/// The side of the icon a phone keeps, as Apple's guidelines size it.
const ICON: u32 = 180;

/// The most the start page and everything it loads may weigh, in bytes as
/// they are written: what a first visit costs a reader on a slow line.
const BUDGET: usize = 250_000;

/// The most the pictures the start page loads only as a reader scrolls to
/// them may weigh, each at its widest: what reading the whole page costs
/// besides, about as much again as two seconds of a 4G line carry.
const LATER: usize = 600_000;

/// How a build is made beyond its sources (CONTRIBUTING §8b): where the
/// site is published, the day it is dated by, its Impressum, and whether it
/// is a draft.
#[derive(Debug, Default)]
pub(crate) struct Settings {
    /// Where the site is published, `https://`, with its final `/`; the
    /// placeholder where none is given.
    pub(crate) url: Option<String>,
    /// The day the build is dated by, `YYYY-MM-DD`: the revision's, which
    /// the pipeline states as `ATOMOS_COMMIT_DATE` (decision 0068).
    pub(crate) date: Option<String>,
    /// The Impressum: a text file of the publisher's details, kept outside
    /// the repository, its paragraphs apart by an empty line.
    pub(crate) impressum: Option<PathBuf>,
    /// Whether a figure not measured yet may be shown as its gap: a build
    /// to look at, never one to publish.
    pub(crate) draft: bool,
}

/// What the site's tasks fail with.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// A file of the site or the repository that could not be read or
    /// written.
    #[error("{doing} {}", path.display())]
    File {
        /// What was being done: `reading`, `writing`, `listing`,
        /// `compressing`.
        doing: &'static str,
        /// The file.
        path: PathBuf,
        /// Why it could not be.
        #[source]
        source: std::io::Error,
    },
    /// A file that is not what the site reads it as.
    #[error("{}: {why}", path.display())]
    Malformed {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        why: String,
    },
    /// A template that does not compile or render.
    #[error("rendering the template {template}")]
    Template {
        /// The template's name.
        template: String,
        /// What the engine said.
        #[source]
        source: atomos_jinja::Error,
    },
    /// What the build found, a line each.
    #[error("the site breaks {} of its rules (CONTRIBUTING §8b):\n  {}", .0.len(), .0.join("\n  "))]
    Faults(Vec<String>),
    /// A destination the build would empty that is not its own to empty.
    #[error("the site is not built into {}: {why}", path.display())]
    Destination {
        /// The destination, as it was named.
        path: PathBuf,
        /// Why not.
        why: &'static str,
    },
}

/// Where the forge that shows the repository's files at `files` shows its
/// security policy.
fn policy(files: &str) -> String {
    format!("{files}{POLICY}")
}

/// What an input or output error met while `doing` something to `path`
/// is: the error that names both.
fn failed(doing: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> Error {
    let path = path.to_owned();
    move |source| Error::File {
        doing,
        path,
        source,
    }
}

/// A file read, or the error that names it.
fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(failed("reading", path))
}

/// A file written, its directory made first, or the error that names it.
fn write(path: &Path, contents: &[u8]) -> Result<(), Error> {
    if let Some(directory) = path.parent() {
        std::fs::create_dir_all(directory).map_err(failed("writing", directory))?;
    }
    std::fs::write(path, contents).map_err(failed("writing", path))
}

/// Every file of `directory`, its name and its bytes, in the order of
/// their names.
fn files(directory: &Path) -> Result<BTreeMap<String, Vec<u8>>, Error> {
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(directory).map_err(failed("listing", directory))? {
        let path = entry.map_err(failed("listing", directory))?.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|name| name.to_str())
        {
            let bytes = std::fs::read(&path).map_err(failed("reading", &path))?;
            found.insert(name.to_owned(), bytes);
        }
    }
    Ok(found)
}

/// Every file beneath `directory`, at any depth, as a path from it.
fn walked(directory: &Path, beneath: &str, found: &mut Vec<String>) -> Result<(), Error> {
    for entry in std::fs::read_dir(directory).map_err(failed("listing", directory))? {
        let entry = entry.map_err(failed("listing", directory))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = format!("{beneath}{name}");
        if entry.path().is_dir() {
            walked(&entry.path(), &format!("{path}/"), found)?;
        } else {
            found.push(path);
        }
    }
    Ok(())
}

/// The manual built in `manual` by `cargo xtask build manual`, held to
/// being one and to lying outside `into`, which a build empties first.
fn built(manual: &Path, into: &Path) -> Result<(), Error> {
    if !manual.join(crate::manual::BUILT).is_file() {
        return Err(Error::Malformed {
            path: manual.to_owned(),
            why: format!(
                "it is no manual `cargo xtask build manual` built: it holds no {}",
                crate::manual::BUILT
            ),
        });
    }
    if resolved(manual)?.starts_with(resolved(into)?) {
        return Err(Error::Destination {
            path: into.to_owned(),
            why: "it holds the manual the site is built with, which a build would empty",
        });
    }
    Ok(())
}

/// Every file of the manual built in `manual` copied beneath `into`, but
/// the mark of its build and mdBook's page of an address that has none,
/// which the server never sends -- the site's own answers every address --
/// and whose links lead from the server's root: the paths of its files, in
/// the order of their names.
fn copied(manual: &Path, into: &Path) -> Result<Vec<String>, Error> {
    let mut found = Vec::new();
    walked(manual, "", &mut found)?;
    found.retain(|path| path != crate::manual::BUILT && path != "404.html");
    found.sort();
    for path in &found {
        let from = manual.join(path);
        write(
            &into.join(path),
            &std::fs::read(&from).map_err(failed("reading", &from))?,
        )?;
    }
    Ok(found)
}

/// Everything a build reads, read.
struct Inputs {
    /// `site.yaml`.
    site: sources::Site,
    /// The templates, by name.
    templates: BTreeMap<String, String>,
    /// The assets, by name.
    assets: BTreeMap<String, Vec<u8>>,
    /// What was counted.
    facts: facts::Facts,
    /// The figures, each read or a gap.
    figures: BTreeMap<String, figures::Quoted>,
    /// The roadmap's rows.
    roadmap: claims::Roadmap,
    /// The decisions the claims were written from, with their digests now
    /// and as pinned.
    decisions: (BTreeMap<String, String>, BTreeMap<String, String>),
    /// The terminals, by name, each as its partial shows it.
    terminals: BTreeMap<String, Value>,
    /// The pictures, by name, each as made at every width it is offered
    /// at, the narrowest first.
    pictures: BTreeMap<String, Vec<pictures::Made>>,
    /// The release key's halves.
    halves: Vec<release::Half>,
    /// How a release is checked, as `docs/releases.md` says it.
    checking: checking::Checking,
    /// The release, where one is given.
    release: Option<release::Release>,
}

/// What the site of `workspace` is built from, and the release in
/// `release`, where one is given.
fn inputs(workspace: &Path, release: Option<&Path>) -> Result<Inputs, Error> {
    let source = workspace.join(SOURCE);
    let site = sources::site(&source)?;
    let templates = files(&source.join("templates"))?
        .into_iter()
        .map(|(name, bytes)| (name, String::from_utf8_lossy(&bytes).into_owned()))
        .collect();
    let assets = files(&source.join("assets"))?;
    let pages = atomos_roadmap::Files::read(&workspace.join(atomos_roadmap::DIRECTORY)).map_err(
        |unread| Error::File {
            doing: "reading",
            path: workspace.join(&unread.path),
            source: unread.source,
        },
    )?;
    let roadmap = claims::roadmap(&pages.roadmap());
    let lock = source.join(claims::LOCK);
    let pinned = match std::fs::read_to_string(&lock) {
        Ok(text) => claims::pins(&text).map_err(|why| Error::Malformed {
            path: lock.clone(),
            why,
        })?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
        Err(source) => return Err(failed("reading", &lock)(source)),
    };
    let mut terminals = BTreeMap::new();
    for terminal in &site.terminals {
        let path = workspace.join(&terminal.source);
        let lines = terminals::cut(&read(&path)?, &terminal.command, terminal.until.as_deref())
            .ok_or_else(|| Error::Malformed {
                path: path.clone(),
                why: format!(
                    "it holds no transcript from {:?} to {} within its block",
                    terminal.command,
                    terminal.until.as_ref().map_or_else(
                        || "the block's end".to_owned(),
                        |until| format!("a line that starts with {until:?}")
                    )
                ),
            })?;
        terminals.insert(terminal.id.clone(), terminals::shown(&lines));
    }
    let mut made = BTreeMap::new();
    // A picture not made yet has no file to read: it is a gap.
    for (picture, source) in site
        .pictures
        .iter()
        .filter_map(|picture| Some((picture, picture.source.as_ref()?)))
    {
        let path = workspace.join(source);
        let bytes = std::fs::read(&path).map_err(failed("reading", &path))?;
        let files = pictures::read(source, &bytes)
            .and_then(|pixels| pictures::made(&pixels, &picture.widths))
            .map_err(|why| Error::Malformed {
                path: path.clone(),
                why,
            })?;
        made.insert(picture.id.clone(), files);
    }
    Ok(Inputs {
        facts: facts::counted(workspace)?,
        figures: figures::read(workspace, &site.figures)?,
        decisions: (claims::decided(workspace, &site.claims), pinned),
        terminals,
        pictures: made,
        halves: release::halves(workspace)?,
        checking: checking::read(&read(&workspace.join(release::RELEASES))?).map_err(|why| {
            Error::Malformed {
                path: workspace.join(release::RELEASES),
                why,
            }
        })?,
        release: release.map(release::release).transpose()?,
        site,
        templates,
        assets,
        roadmap,
    })
}

/// `path` absolute, from the working directory, with its links resolved
/// as far as it exists.
fn resolved(path: &Path) -> Result<PathBuf, Error> {
    let absolute = std::path::absolute(path).map_err(failed("finding", path))?;
    Ok(absolute.canonicalize().unwrap_or(absolute))
}

/// Where the site of `source` may be built, `into` named, emptied: neither
/// in the sources nor above them, nor a directory of other files outside
/// `target`, cargo's target directory, whose contents cargo makes again.
fn destination(source: &Path, into: &Path, target: &Path) -> Result<PathBuf, Error> {
    let refused = |why| Error::Destination {
        path: into.to_owned(),
        why,
    };
    let (absolute, sources) = (resolved(into)?, resolved(source)?);
    if absolute.starts_with(&sources) {
        return Err(refused(
            "it is in the site's sources, which a build would empty it of",
        ));
    }
    if sources.starts_with(&absolute) {
        return Err(refused(
            "it holds the site's sources, which a build would empty",
        ));
    }
    if let Ok(mut entries) = std::fs::read_dir(&absolute) {
        let target = resolved(target)?;
        let within = absolute.ancestors().skip(1).any(|above| above == target);
        if entries.next().is_some() && !absolute.join(MARK).is_file() && !within {
            return Err(refused(
                "it holds files no build of the site made, and a build empties it first",
            ));
        }
        std::fs::remove_dir_all(&absolute).map_err(failed("removing", &absolute))?;
    }
    write(
        &absolute.join(MARK),
        b"Built by `cargo xtask build site`: the next build empties this directory and builds \
          the site into it again.\n",
    )?;
    Ok(absolute)
}

/// An asset's name with the first eight hexadecimal digits of its SHA-256
/// before its extension, `site-0123abcd.css`: a name that changes with its
/// bytes, which a browser may therefore keep for good.
fn digested(name: &str, bytes: &[u8]) -> String {
    let digest = atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes));
    match name.rsplit_once('.') {
        Some((stem, extension)) => format!("{stem}-{}.{extension}", &digest[..8]),
        None => format!("{name}-{}", &digest[..8]),
    }
}

/// One width of a picture as the pages name it: its files, each by its
/// digest, and its size.
struct Named {
    /// Its PNG file, from the site's root.
    png: String,
    /// Its lossless WebP file, from the site's root.
    webp: String,
    /// Its width.
    width: u32,
    /// Its height.
    height: u32,
}

/// What the build wrote, for its summary.
struct Written {
    /// The pages written, the manual's not counted.
    pages: usize,
    /// The manual's pages.
    manual: usize,
    /// The bytes of the start page and of everything it loads, and the
    /// same compressed with gzip, as a server sends them.
    start: (usize, usize),
    /// The pictures written, and the bytes of those the start page loads
    /// only as a reader scrolls to them, each at its widest.
    pictures: (usize, usize),
    /// The files written with a gzip copy beside them.
    compressed: usize,
    /// What is still to be done before the site is published, a line each.
    gaps: usize,
    /// What the claims' check notes.
    notes: Vec<String>,
}

/// The pages of a manual of `files`, each a path from its directory: its
/// HTML but the two that are not a page of their own -- every page at
/// once, and the table of contents.
fn manual_pages(files: &[String]) -> Vec<&String> {
    files
        .iter()
        .filter(|path| {
            Path::new(path)
                .extension()
                .is_some_and(|extension| extension == "html")
                && !matches!(path.as_str(), "print.html" | "toc.html")
        })
        .collect()
}

/// `sheet` with every `url()` that names an asset of `assets` by its name
/// -- a font beside it -- naming it by its file as written,
/// `assets/<name>-<digest>.<extension>`.
fn renamed(sheet: &str, assets: &BTreeMap<String, String>) -> String {
    let mut sheet = sheet.to_owned();
    for (name, path) in assets {
        let file = path.strip_prefix("assets/").unwrap_or(path);
        for quote in ["\"", "'", ""] {
            sheet = sheet.replace(
                &format!("url({quote}{name}{quote})"),
                &format!("url({quote}{file}{quote})"),
            );
        }
    }
    sheet
}

/// The site's address `url` read by the one reader of URI references (RFC
/// 3986): an `https` URI of a host, its path ending in `/`, with no query
/// and no fragment; none where `url` is no such address.
fn address(url: &str) -> Option<Reference> {
    Reference::read(url).ok().filter(|read| {
        read.scheme() == Some("https")
            && read
                .authority()
                .is_some_and(|authority| authority.host().is_some())
            && read.path().ends_with('/')
            && read.query().is_none()
            && read.fragment().is_none()
    })
}

/// What a build of `settings` breaks of what it is given -- an address
/// that is not one, a day that is not one -- and, for a release, of what
/// only a site to publish has: its real address, its day and its
/// Impressum. A figure not measured yet is refused apart, unless the build
/// is a draft.
fn settings_faults(settings: &Settings, release: bool) -> Vec<String> {
    let mut faults = Vec::new();
    let url = settings.url.as_deref().unwrap_or(PLACEHOLDER);
    if address(url).is_none() {
        faults.push(format!(
            "the site's address is to be an https:// address of a host that ends in `/`, not \
             {url:?}"
        ));
    }
    if let Some(date) = &settings.date
        && pages::day(date).is_none()
    {
        faults.push(format!(
            "the day the build is dated by is to be one, written YYYY-MM-DD, not {date:?}"
        ));
    }
    if release {
        for (lacking, why) in [
            (
                url == PLACEHOLDER,
                "is built for the placeholder address: give it --url",
            ),
            (
                settings.date.is_none(),
                "is dated by no day, and its security.txt would expire nowhere: give it --date",
            ),
            (
                settings.impressum.is_none(),
                "has no Impressum, which a site published from Germany is to have: give it \
                 --impressum",
            ),
        ] {
            if lacking {
                faults.push(format!("a release build {why}"));
            }
        }
    }
    faults
}

/// Every figure not measured yet and every picture not made yet of
/// `inputs`, each named with its kind -- `figure desktop_image` -- and who
/// makes it.
fn pending(inputs: &Inputs) -> Vec<(String, &str)> {
    let figures = inputs
        .figures
        .iter()
        .filter_map(|(id, quoted)| match quoted {
            figures::Quoted::Pending(by) => Some((format!("figure {id}"), by.as_str())),
            figures::Quoted::Measured(_) => None,
        });
    let pictures = inputs.site.pictures.iter().filter_map(|picture| {
        Some((
            format!("picture {}", picture.id),
            picture.pending.as_deref()?,
        ))
    });
    figures.chain(pictures).collect()
}

/// The paragraphs of an Impressum's `text`, each its lines.
fn paragraphs(text: &str) -> Vec<Value> {
    text.split("\n\n")
        .map(|paragraph| {
            paragraph
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(Value::from)
                .collect::<Vec<_>>()
        })
        .filter(|lines| !lines.is_empty())
        .map(Value::from)
        .collect()
}

/// The gzip copy of `bytes`, at gzip's best, level 9, its header with no
/// name and no time: the same copy of the same file at every build; or
/// what the encoder said where it could not compress.
fn gzip_copy(bytes: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut compressor = Encoder::new(Encoding::Gzip(Gzip(9)), Vec::new())?;
    compressor.write_all(bytes)?;
    compressor.finish()
}

/// The Brotli copy of `bytes`, as a server would send it at its best:
/// quality 11 and a window of 4 MiB less 16 bytes (RFC 7932, 9.1), the
/// same bytes for the same file at every build; or what the encoder said
/// where it could not compress.
fn brotli_copy(bytes: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let encoding = Encoding::Brotli(Brotli {
        quality: 11,
        window: 22,
    });
    let mut compressor = Encoder::new(encoding, Vec::new())?;
    compressor.write_all(bytes)?;
    compressor.finish()
}

/// The file `path` of `public` with a gzip and a Brotli copy written
/// beside it, each where it is the smaller: whether either is.
fn compressed_beside(public: &Path, path: &str) -> Result<bool, Error> {
    let file = public.join(path);
    let bytes = std::fs::read(&file).map_err(failed("reading", &file))?;
    let gzip = gzip_copy(&bytes).map_err(failed("compressing", &file))?;
    let brotli = brotli_copy(&bytes).map_err(failed("compressing", &file))?;
    let mut smaller = false;
    for (copy, extension) in [(gzip, "gz"), (brotli, "br")] {
        if copy.len() < bytes.len() {
            write(&public.join(format!("{path}.{extension}")), &copy)?;
            smaller = true;
        }
    }
    Ok(smaller)
}

/// Every file of `public` with a gzip and a Brotli copy written beside it,
/// of the kinds `serving::COMPRESSED` names, each where it is the smaller:
/// how many files have one. The files are shared out among as many threads
/// as the machine runs at once, the largest first -- Brotli at its best is
/// the build's longest step -- each copy the same whichever thread makes
/// it.
fn compressed(public: &Path) -> Result<usize, Error> {
    let mut found = Vec::new();
    walked(public, "", &mut found)?;
    found.retain(|path| {
        let kind = Path::new(path)
            .extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or_default();
        serving::COMPRESSED
            .iter()
            .any(|(extension, _)| *extension == kind)
    });
    // The largest first, so that no thread is left with one at the end.
    found.sort_by_cached_key(|path| {
        std::cmp::Reverse(std::fs::metadata(public.join(path)).map_or(0, |file| file.len()))
    });
    let next = std::sync::atomic::AtomicUsize::new(0);
    let written = std::sync::atomic::AtomicUsize::new(0);
    let failed = std::sync::OnceLock::new();
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    // The threads are not joined by hand: the scope joins them, and panics
    // on as one of them did, so that a copy left out is never counted as
    // none to make. The first error stops every thread at its next file.
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while failed.get().is_none() {
                    // Ordering: Relaxed -- a counter that hands out unique indices into
                    // `found`, which is not written while the threads run; nothing is
                    // published through it.
                    let Some(path) =
                        found.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                    else {
                        break;
                    };
                    match compressed_beside(public, path) {
                        Ok(made) => {
                            // Ordering: Relaxed -- a count read only once the scope has
                            // joined the threads, which synchronises; nothing else is
                            // published through it.
                            written
                                .fetch_add(usize::from(made), std::sync::atomic::Ordering::Relaxed);
                        }
                        Err(error) => {
                            let _ = failed.set(error);
                        }
                    }
                }
            });
        }
    });
    failed
        .into_inner()
        .map_or_else(|| Ok(written.into_inner()), Err)
}

/// Each of `ids`, the names of a kind of what `site.yaml` lists --
/// `figures`, `pictures` -- that no template names as `<kind>.<id>`, said
/// as a fault: what no page shows is not listed. (The terminals are named
/// by a list of the start page's claims, as `terminals[name]`.)
fn unnamed<'a>(
    kind: &str,
    ids: impl Iterator<Item = &'a str>,
    templates: &BTreeMap<String, String>,
) -> Vec<String> {
    let named = |id: &str| {
        let name = format!("{kind}.{id}");
        templates.values().any(|text| {
            text.match_indices(&name).any(|(at, _)| {
                !text[at + name.len()..]
                    .starts_with(|next: char| next.is_ascii_alphanumeric() || next == '_')
            })
        })
    };
    ids.filter(|id| !named(id))
        .map(|id| {
            format!(
                "no page shows the {kind} entry {id}: take it out of site.yaml, or show it as \
                 {kind}.{id}"
            )
        })
        .collect()
}

/// What the page `file`, its HTML `html`, breaks of the site's own rules:
/// anything inline the site's policy refuses, and an element where HTML's
/// content model does not allow it.
fn page_faults(file: &str, html: &str) -> Vec<String> {
    let found = pages::inline(html);
    let mut faults: Vec<String> = [
        ("an inline script", &found.scripts),
        ("a `style` attribute", &found.styles),
        ("a `<style>` element", &found.sheets),
        (
            "an event handler or a `javascript:` address",
            &found.handlers,
        ),
    ]
    .into_iter()
    .flat_map(|(what, texts)| {
        texts.iter().map(move |text| {
            format!(
                "{file} has {what}, which the site's Content Security Policy refuses: {:?}",
                text.chars().take(60).collect::<String>()
            )
        })
    })
    .collect();
    faults.extend(
        pages::misplaced(html)
            .into_iter()
            .map(|misplaced| format!("{file} sets {misplaced}")),
    );
    faults
}

/// The pages, the assets, the keys, the release and what browsers, search
/// engines and the server are told, written from `inputs` as `settings`
/// say into `public/` of `into`, beside the manual already copied there,
/// of the files `manual`; and beside `public/` how each server is to send
/// it, and what is still to be done before it is published.
#[expect(
    clippy::too_many_lines,
    reason = "one page after another, each part a few lines"
)]
fn written(
    inputs: &Inputs,
    settings: &Settings,
    into: &Path,
    manual: &[String],
) -> Result<Written, Error> {
    let Inputs { site, facts, .. } = inputs;
    let public = into.join(PUBLIC);
    let url = settings.url.as_deref().unwrap_or(PLACEHOLDER);
    let manual_pages = manual_pages(manual);
    let impressum = settings
        .impressum
        .as_deref()
        .map(read)
        .transpose()?
        .map(|text| paragraphs(&text));
    // The assets, each named by its digest -- a style sheet once the files
    // it loads are named so in it -- with those drawn from the mark.
    let drawn = mark::svg(&mark::mark(mark::ON_PAGE), mark::SIDE);
    let mut sources = inputs.assets.clone();
    for (name, bytes) in [
        ("mark.svg", drawn.as_bytes().to_vec()),
        ("card.png", mark::card(CARD.0, CARD.1)?),
        ("touch-icon.png", mark::icon(ICON)?),
        ("icon-192.png", mark::icon(192)?),
        ("icon-512.png", mark::icon(512)?),
    ] {
        sources.insert(name.to_owned(), bytes);
    }
    let sheet = |name: &str| {
        Path::new(name)
            .extension()
            .is_some_and(|extension| extension == "css")
    };
    let mut assets = BTreeMap::new();
    let mut asset_files = Vec::new();
    for (name, bytes) in sources.iter().filter(|(name, _)| !sheet(name)) {
        assets.insert(name.clone(), format!("assets/{}", digested(name, bytes)));
        asset_files.push((name.clone(), bytes.clone()));
    }
    for (name, bytes) in sources.iter().filter(|(name, _)| sheet(name)) {
        let bytes = renamed(&String::from_utf8_lossy(bytes), &assets).into_bytes();
        assets.insert(name.clone(), format!("assets/{}", digested(name, &bytes)));
        asset_files.push((name.clone(), bytes));
    }
    let mut start = Vec::new();
    for bytes in inputs.assets.values() {
        start.extend_from_slice(bytes);
    }
    start.extend_from_slice(drawn.as_bytes());
    // The pictures: each width's PNG and WebP named by their digests, the
    // widest WebP -- what a browser that reads it loads -- measured with
    // the page where it is loaded with it, and apart where it waits for
    // the reader.
    let mut pictured = Vec::new();
    let mut later = 0;
    for picture in &site.pictures {
        let Some(files) = inputs.pictures.get(&picture.id) else {
            continue;
        };
        let named: Vec<Named> = files
            .iter()
            .map(|made| {
                let file = |kind: &str, bytes: &[u8]| {
                    let name = digested(&format!("{}-{}.{kind}", picture.id, made.width), bytes);
                    format!("assets/pictures/{name}")
                };
                Named {
                    png: file("png", &made.png),
                    webp: file("webp", &made.webp),
                    width: made.width,
                    height: made.height,
                }
            })
            .collect();
        // Every picture is made at one width at least: the file read
        // says so.
        let widest: &[u8] = files.last().map_or(&[], |widest| &widest.webp);
        if picture.eager {
            start.extend_from_slice(widest);
        } else {
            later += widest.len();
        }
        pictured.push((picture, named));
    }

    // The terminals, each drawn by its partial, escaped as a page is, and
    // set into the pages as they are.
    let partial = inputs
        .templates
        .get(TERMINAL)
        .ok_or_else(|| Error::Malformed {
            path: PathBuf::from(SOURCE).join("templates").join(TERMINAL),
            why: "the partial every terminal is drawn with is not there".to_owned(),
        })?;
    let mut terminals = BTreeMap::new();
    for terminal in &site.terminals {
        let drawn = pages::rendered(
            TERMINAL,
            partial,
            [
                ("terminal", inputs.terminals[&terminal.id].clone()),
                ("title", Value::from(terminal.title.as_str())),
                ("about", Value::from(terminal.about.as_str())),
            ]
            .into_iter()
            .collect(),
        )?;
        terminals.insert(terminal.id.clone(), drawn);
    }

    let grouped = |number: usize| Value::from(Count(number as u64).written(&ENGLISH));
    let common = |root: &str| {
        let halves: Vec<Value> = inputs
            .halves
            .iter()
            .map(|half| {
                object([
                    ("name", Value::from(half.name)),
                    ("file", Value::from(half.file)),
                    ("fingerprint", Value::from(half.fingerprint.as_str())),
                    ("href", Value::from(format!("{root}download/{}", half.file))),
                    (
                        "source",
                        Value::from(format!("{}docs/{}", site.files, half.file)),
                    ),
                ])
            })
            .collect();
        // How a release is checked: the paragraphs as the page of releases
        // writes them, each step's commands in the page's own frame.
        let checking = object([
            (
                "before",
                Value::from(inputs.checking.before.as_str().to_owned()),
            ),
            (
                "steps",
                inputs
                    .checking
                    .steps
                    .iter()
                    .map(|step| {
                        step.iter()
                            .map(|part| match part {
                                checking::Part::Said(html) => {
                                    object([("said", Value::from(html.clone()))])
                                }
                                checking::Part::Run(commands) => {
                                    object([("run", Value::from(commands.clone()))])
                                }
                            })
                            .collect::<Value>()
                    })
                    .collect::<Value>(),
            ),
            ("after", Value::from(inputs.checking.after.clone())),
        ]);
        // The files of a release: the one the site is built with, or those
        // every release holds, by their names with the version left open.
        let holds: Vec<Value> = match &inputs.release {
            Some(release) => release
                .files
                .iter()
                .map(|file| {
                    object([
                        ("kind", Value::from(file.kind)),
                        ("name", Value::from(file.name.as_str())),
                        ("size", Value::from(Stored(file.size).written(&ENGLISH))),
                        ("digest", Value::from(file.digest.clone())),
                        (
                            "href",
                            Value::from(format!(
                                "{root}releases/{}/{}",
                                release.version, file.name
                            )),
                        ),
                    ])
                })
                .collect(),
            None => release::KINDS
                .iter()
                .map(|(kind, name)| {
                    object([("kind", Value::from(*kind)), ("name", Value::from(*name))])
                })
                .collect(),
        };
        let release = inputs.release.as_ref().map_or(Value::from(()), |release| {
            object([
                ("version", Value::from(release.version.as_str())),
                ("package", Value::from(release.package.as_str())),
                (
                    "href",
                    Value::from(format!("{root}releases/{}/", release.version)),
                ),
            ])
        });
        vec![
            ("root", Value::from(root)),
            (
                "site",
                object([
                    ("url", Value::from(url)),
                    ("claim", Value::from(site.claim.as_str())),
                    ("description", Value::from(site.description.as_str())),
                    ("repository", Value::from(site.repository.as_str())),
                    ("files", Value::from(site.files.as_str())),
                    ("address", Value::from(atomos_namespace::ADDRESS)),
                    ("policy", Value::from(policy(&site.files))),
                ]),
            ),
            (
                "facts",
                object([
                    ("crates", grouped(facts.crates)),
                    ("rust_lines", grouped(facts.rust_lines)),
                    ("tests", grouped(facts.tests)),
                    ("fuzz_targets", grouped(facts.fuzz_targets)),
                    ("decisions", grouped(facts.decisions)),
                    ("measurements", grouped(facts.measurements)),
                    ("safe_crates", grouped(facts.safe_crates)),
                    ("programs", grouped(facts.programs)),
                    ("modules", grouped(facts.modules)),
                    ("examples", grouped(facts.examples)),
                    ("manual_pages", grouped(manual_pages.len())),
                ]),
            ),
            (
                "figures",
                pages::listed(&inputs.figures, |quoted| match quoted {
                    figures::Quoted::Measured(figure) => {
                        let (amount, unit) = figures::split(&figure.value);
                        object([
                            ("pending", Value::from(())),
                            ("value", Value::from(figure.value.as_str())),
                            ("amount", Value::from(amount)),
                            ("unit", Value::from(unit)),
                            ("number", Value::from(figure.number)),
                            ("measurement", Value::from(figure.measurement.as_str())),
                            ("date", Value::from(figure.date.as_str())),
                            (
                                "href",
                                Value::from(format!("{}{}", site.files, figure.source)),
                            ),
                        ])
                    }
                    // A gap says who measures it, and nothing a page could
                    // show as a number.
                    figures::Quoted::Pending(by) => object([("pending", Value::from(by.as_str()))]),
                }),
            ),
            (
                "impressum",
                impressum.clone().map_or(Value::from(()), Value::from),
            ),
            (
                "terminals",
                pages::listed(&terminals, |drawn| Value::from(drawn.as_str())),
            ),
            (
                "pictures",
                pictured
                    .iter()
                    .map(|(picture, named)| {
                        let set = |path: fn(&Named) -> &String| {
                            named
                                .iter()
                                .map(|named| format!("{root}{} {}w", path(named), named.width))
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        let widest = named.last();
                        (
                            picture.id.as_str(),
                            object([
                                ("pending", Value::from(())),
                                (
                                    "src",
                                    Value::from(format!(
                                        "{root}{}",
                                        widest.map_or("", |widest| widest.png.as_str())
                                    )),
                                ),
                                ("srcset", Value::from(set(|named| &named.png))),
                                ("webp", Value::from(set(|named| &named.webp))),
                                (
                                    "width",
                                    Value::from(widest.map_or(0, |widest| widest.width)),
                                ),
                                (
                                    "height",
                                    Value::from(widest.map_or(0, |widest| widest.height)),
                                ),
                                ("alt", Value::from(picture.alt.as_str())),
                                (
                                    "caption",
                                    Value::from(picture.caption.as_deref().unwrap_or_default()),
                                ),
                                (
                                    "loading",
                                    Value::from(if picture.eager { "eager" } else { "lazy" }),
                                ),
                            ]),
                        )
                    })
                    .chain(site.pictures.iter().filter_map(|picture| {
                        // A gap says who makes it, and what it is to show.
                        let by = picture.pending.as_deref()?;
                        Some((
                            picture.id.as_str(),
                            object([
                                ("pending", Value::from(by)),
                                ("alt", Value::from(picture.alt.as_str())),
                            ]),
                        ))
                    }))
                    .collect::<Value>(),
            ),
            ("verity", pages::verity()),
            ("halves", Value::from(halves)),
            ("checking", checking),
            ("release", release),
            ("holds", Value::from(holds)),
            (
                "assets",
                pages::listed(&assets, |path| Value::from(path.as_str())),
            ),
            ("policy", Value::from(pages::POLICY)),
            (
                "card",
                object([
                    ("width", Value::from(CARD.0)),
                    ("height", Value::from(CARD.1)),
                ]),
            ),
        ]
    };

    // The pages, each set into the layout.
    let mut faults = settings_faults(settings, inputs.release.is_some());
    let layout = inputs
        .templates
        .get("layout.html")
        .ok_or_else(|| Error::Malformed {
            path: PathBuf::from(SOURCE).join("templates/layout.html"),
            why: "the layout every page is set into is not there".to_owned(),
        })?;
    let mut made = BTreeSet::new();
    let mut addresses = Vec::new();
    let mut rendered = Vec::new();
    // The path of the site's root on its server, for the page of an address
    // that has none, which is sent at any address: `/` of
    // `https://atomos.ts13.de/`.
    let served = address(url).map_or_else(|| "/".to_owned(), |read| read.path().to_owned());
    for page in &site.pages {
        let template = inputs
            .templates
            .get(&page.template)
            .ok_or_else(|| Error::Malformed {
                path: PathBuf::from(SOURCE).join("templates").join(&page.template),
                why: "site.yaml lists it as a page's template, and it is not there".to_owned(),
            })?;
        let root = if page.address == site.missing {
            served.clone()
        } else {
            "../".repeat(page.address.matches('/').count())
        };
        let shared = common(&root);
        let title = page.title.clone().unwrap_or_else(|| {
            site.claim
                .strip_suffix('.')
                .unwrap_or(&site.claim)
                .to_owned()
        });
        let description = page.description.as_deref().unwrap_or(&site.description);
        let context = |body: Option<&str>| {
            let mut pairs = shared.clone();
            pairs.push((
                "page",
                object([
                    ("title", Value::from(title.as_str())),
                    ("description", Value::from(description)),
                    ("address", Value::from(page.address.as_str())),
                    ("canonical", Value::from(format!("{url}{}", page.address))),
                    ("indexed", Value::from(page.indexed)),
                ]),
            ));
            if let Some(body) = body {
                pairs.push(("body", Value::from(body)));
            }
            pairs.into_iter().collect::<Value>()
        };
        let body = pages::rendered(&page.template, template, context(None))?;
        let html = pages::rendered("layout.html", layout, context(Some(&body)))?;
        made.extend(claims::made(&html));
        let file = if page.address.is_empty() || page.address.ends_with('/') {
            format!("{}index.html", page.address)
        } else {
            page.address.clone()
        };
        faults.extend(page_faults(&file, &html));
        let canonical = format!("{url}{}", page.address);
        faults.extend(audit::page_faults(
            &file,
            &html,
            page.indexed.then_some(canonical.as_str()),
        ));
        if page.address.is_empty() {
            start.extend_from_slice(html.as_bytes());
        }
        if page.indexed {
            addresses.push(page.address.clone());
        }
        rendered.push((file, html));
    }
    match inputs.assets.get(stylesheet::FILE) {
        Some(sheet) => faults.extend(stylesheet::faults(&String::from_utf8_lossy(sheet))),
        None => faults.push(format!(
            "{SOURCE}/assets/{} is not there, which every page loads",
            stylesheet::FILE
        )),
    }
    if later > LATER {
        faults.push(format!(
            "the pictures the start page loads as a reader scrolls to them are {}, and reading \
             it whole is to cost at most {} besides",
            Stored(later as u64).written(&ENGLISH),
            Stored(LATER as u64).written(&ENGLISH)
        ));
    }
    if !settings.draft {
        faults.extend(pending(inputs).into_iter().map(|(what, by)| {
            format!(
                "the {what} is still to come ({by}), and a site is published with no gap: \
                 build it with --draft to see it"
            )
        }));
    }
    if start.len() > BUDGET {
        faults.push(format!(
            "the start page and what it loads are {}, and a first visit is to cost at most {}",
            Stored(start.len() as u64).written(&ENGLISH),
            Stored(BUDGET as u64).written(&ENGLISH)
        ));
    }

    // The claims, held to the roadmap and the decisions.
    let held = claims::held(
        &site.claims,
        &inputs.roadmap,
        (&inputs.decisions.0, &inputs.decisions.1),
        &made,
    );
    faults.extend(held.faults);
    faults.extend(unnamed(
        "figures",
        site.figures.iter().map(|figure| figure.id.as_str()),
        &inputs.templates,
    ));
    faults.extend(unnamed(
        "pictures",
        site.pictures.iter().map(|picture| picture.id.as_str()),
        &inputs.templates,
    ));
    if !faults.is_empty() {
        return Err(Error::Faults(faults));
    }

    // Everything checked: the release, the key's halves, the assets, the
    // pictures and the pages written.
    if let Some(release) = &inputs.release {
        for file in &release.files {
            let bytes = std::fs::read(&file.path).map_err(failed("reading", &file.path))?;
            write(
                &public
                    .join("releases")
                    .join(&release.version)
                    .join(&file.name),
                &bytes,
            )?;
        }
    }
    for half in &inputs.halves {
        write(&public.join("download").join(half.file), &half.pem)?;
    }
    for (name, bytes) in &asset_files {
        write(&public.join(&assets[name]), bytes)?;
    }
    for (picture, named) in &pictured {
        for (named, made) in named.iter().zip(&inputs.pictures[&picture.id]) {
            write(&public.join(&named.png), &made.png)?;
            write(&public.join(&named.webp), &made.webp)?;
        }
    }
    for (file, html) in &rendered {
        write(&public.join(file), html.as_bytes())?;
    }

    // The manual: its pages in the sitemap, and its own policy, from what
    // every one of its HTML files runs inline.
    let mut inline = pages::Inline::default();
    for path in manual.iter().filter(|path| {
        Path::new(path)
            .extension()
            .is_some_and(|extension| extension == "html")
    }) {
        let found = pages::inline(&read(&public.join("manual").join(path))?);
        inline.scripts.extend(found.scripts);
        inline.styles.extend(found.styles);
        inline.sheets.extend(found.sheets);
        inline.handlers.extend(found.handlers);
    }
    addresses.extend(manual_pages.iter().map(|path| format!("manual/{path}")));

    // What browsers and search engines are told of the site as a whole.
    write(
        &public.join("sitemap.xml"),
        pages::sitemap(url, &addresses).as_bytes(),
    )?;
    write(
        &public.join("robots.txt"),
        pages::robots(url, &served).as_bytes(),
    )?;
    let dated = settings.date.as_deref().and_then(pages::day);
    if let Some(dated) = dated {
        write(
            &public.join(".well-known/security.txt"),
            pages::security(url, &policy(&site.files), dated).as_bytes(),
        )?;
    }
    let manifest = pages::manifest(
        &site.claim,
        (GROUND, GROUND),
        &[
            (&assets["icon-192.png"], "192x192", "image/png"),
            (&assets["icon-512.png"], "512x512", "image/png"),
            (&assets["mark.svg"], "any", "image/svg+xml"),
        ],
    )?;
    write(&public.join("manifest.webmanifest"), manifest.as_bytes())?;
    write(&public.join("favicon.ico"), &mark::favicon(32)?)?;

    // What the server is told, in each common server's form.
    let manual_policy = pages::manual_policy(&inline);
    let served_as = serving::Served {
        url,
        path: &served,
        policy: pages::POLICY,
        manual: &manual_policy,
        pages: site
            .pages
            .iter()
            .map(|page| page.address.as_str())
            .collect(),
        missing: &site.missing,
    };
    write(
        &public.join(".htaccess"),
        serving::htaccess(&served_as).as_bytes(),
    )?;
    write(
        &public.join("manual/.htaccess"),
        serving::manual_htaccess(&served_as).as_bytes(),
    )?;
    write(
        &public.join("_headers"),
        serving::headers_file(&served_as).as_bytes(),
    )?;

    // The output as a whole: every link of it followed, every asset loaded
    // by something -- the card and the manifest's icons by their names.
    let mut tree = BTreeMap::new();
    let mut found = Vec::new();
    walked(&public, "", &mut found)?;
    // The gzip and Brotli copies are made once the output holds, and are no
    // file of its own.
    found.retain(|path| {
        Path::new(path)
            .extension()
            .is_none_or(|extension| extension != "gz" && extension != "br")
    });
    for path in found {
        let file = public.join(&path);
        tree.insert(
            path,
            std::fs::read(&file).map_err(failed("reading", &file))?,
        );
    }
    let named: BTreeSet<String> = ["card.png", "icon-192.png", "icon-512.png"]
        .into_iter()
        .map(|name| assets[name].clone())
        .collect();
    let faults = audit::output_faults(&tree, &served, &named);
    if !faults.is_empty() {
        return Err(Error::Faults(faults));
    }
    let gzipped = compressed(&public)?;

    // Beside what is uploaded: how each other server is to send it, and
    // what is still to be done before it is published.
    let pending = pending(inputs);
    let built = serving::Built {
        url: (url, url == PLACEHOLDER),
        date: settings.date.as_deref(),
        release: inputs
            .release
            .as_ref()
            .map(|release| release.version.as_str()),
        impressum: impressum.is_some(),
        pending: pending
            .iter()
            .map(|(what, by)| (what.as_str(), *by))
            .collect(),
    };
    let gaps = usize::from(built.url.1)
        + usize::from(!built.impressum)
        + usize::from(built.date.is_none())
        + built.pending.len();
    write(
        &into.join("nginx.conf"),
        serving::nginx(&served_as).as_bytes(),
    )?;
    write(
        &into.join("README-DEPLOY.txt"),
        serving::readme(&served_as, &built).as_bytes(),
    )?;

    let compressed = gzip_copy(&start)
        .map_err(failed(
            "compressing",
            &into.join("public").join("index.html"),
        ))?
        .len();
    Ok(Written {
        pages: site.pages.len(),
        manual: manual_pages.len(),
        start: (start.len(), compressed),
        pictures: (
            pictured.iter().map(|(_, named)| 2 * named.len()).sum(),
            later,
        ),
        compressed: gzipped,
        gaps,
        notes: held.notes,
    })
}

/// `cargo xtask build site`: the website of `workspace` built as
/// `settings` say into `public/` of `into`, ready to upload, with the
/// manual `cargo xtask build manual` built in `manual` copied beneath it
/// and the release in `release`, where one is given; `target`, cargo's
/// target directory, where a build may empty what it finds.
pub(crate) fn build(
    workspace: &Path,
    (into, manual): (&Path, &Path),
    (release, settings): (Option<&Path>, &Settings),
    target: &Path,
    output: &Output,
) -> Result<(), Error> {
    let route = output.route("Build the website");
    let reading = route.add("Read the site, count the repository, read the figures and the key");
    let copying = route.add(format!(
        "Copy the manual built in {} into it",
        manual.display()
    ));
    let writing = route.add(format!("Write the pages into {}", into.display()));
    route.plan();
    let inputs = route.run(reading, || inputs(workspace, release))?;
    let (into, files) = route.run(copying, || {
        built(manual, into)?;
        let into = destination(&workspace.join(SOURCE), into, target)?;
        let files = copied(manual, &into.join(PUBLIC).join("manual"))?;
        Ok::<_, Error>((into, files))
    })?;
    let written = route.run(writing, || written(&inputs, settings, &into, &files))?;
    for note in &written.notes {
        output.note(note);
    }
    let mut summary = Summary::new("Website built");
    summary.row([
        "Pages",
        &format!("{}, and the manual's {}", written.pages, written.manual),
    ]);
    summary.row([
        "Start page",
        &format!(
            "{} with what it loads, {} as a server sends it compressed",
            Stored(written.start.0 as u64).written(&ENGLISH),
            Stored(written.start.1 as u64).written(&ENGLISH)
        ),
    ]);
    summary.row([
        "Pictures",
        &format!(
            "{}, {} loaded as a reader scrolls to them",
            written.pictures.0,
            Stored(written.pictures.1 as u64).written(&ENGLISH)
        ),
    ]);
    summary.row([
        "Release",
        &inputs.release.as_ref().map_or_else(
            || "none given".to_owned(),
            |release| release.version.clone(),
        ),
    ]);
    summary.row([
        "Claims",
        &format!(
            "{}, {} noted for whoever keeps the site",
            inputs.site.claims.len(),
            written.notes.len()
        ),
    ]);
    summary.row([
        "Compressed",
        &format!(
            "{} files, with a gzip and a Brotli copy beside each where smaller",
            written.compressed
        ),
    ]);
    summary.row([
        "Gaps",
        &format!(
            "{}, each to be filled before it is published: README-DEPLOY.txt names them",
            written.gaps
        ),
    ]);
    summary.row(["Upload", &into.join(PUBLIC).display().to_string()]);
    summary.row([
        "Open",
        &into.join(PUBLIC).join("index.html").display().to_string(),
    ]);
    output.summary(&summary);
    Ok(())
}

/// `cargo xtask site update`: every decision the claims of the site in
/// `workspace` were written from, recorded with its SHA-256 in
/// `site/claims.lock`, once the claims' words are read against them.
pub(crate) fn pin(workspace: &Path, output: &Output) -> Result<(), Error> {
    let source = workspace.join(SOURCE);
    let site = sources::site(&source)?;
    let decided = claims::decided(workspace, &site.claims);
    write(
        &source.join(claims::LOCK),
        claims::lock(&decided).as_bytes(),
    )?;
    output.note(&format!(
        "{} pins {} decisions",
        Path::new(SOURCE).join(claims::LOCK).display(),
        decided.len()
    ));
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
    use atomos_archive_methods::{Brotli, Gzip};
    use atomos_png::picture::{self, Pixels};
    use atomos_quantity_notation::{Count, Stored};
    use atomos_syscall_process::random::Seeded;

    use super::{
        ENGLISH, Error, MARK, PLACEHOLDER, Settings, Written, address, built, copied, destination,
        digested, files, inputs, paragraphs, renamed, resolved, walked, write, written,
    };
    use crate::site::release;

    /// `contents` written at `path` beneath `root`, its directories made.
    fn put(root: &Path, path: &str, contents: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("its directory")).expect("made");
        std::fs::write(path, contents).expect("written");
    }

    /// The transcripts and the window the site of a workspace in `root`
    /// shows: a check and a run that breaks claims, and a window of four
    /// pixels by two, which the page shows at two widths, and again at one,
    /// once the reader scrolls to it.
    fn documented(root: &Path) {
        put(
            root,
            "site/terminals.md",
            "```\n$ atomos validate x\n ✓ [1/1] Read  [..] s\n│ threats\n```\n\n\
             ```\nBreak what x claims · 1 step\n ✓ [1/1] Break it        1.0 s\n```\n",
        );
        std::fs::write(
            root.join("docs/window.png"),
            picture::encoded(&Pixels {
                width: 4,
                height: 2,
                rgba: [20, 40, 80, 255].repeat(8),
            })
            .expect("a PNG"),
        )
        .expect("written");
    }

    /// A small workspace with a sound site: one crate, one decision, one
    /// measurement, two roadmap rows, the repository's release key and
    /// three pages that say what they were given.
    pub(crate) fn workspace() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        for (file, repository) in release::tests::PUBLISHED {
            put(
                root,
                file,
                &std::fs::read_to_string(repository).expect("the repository's"),
            );
        }
        put(root, "crates/one/Cargo.toml", "");
        put(
            root,
            "crates/one/src/lib.rs",
            "#![forbid(unsafe_code)]\n#[test]\nfn a() {}\n",
        );
        put(root, "fuzz/targets/read_a.rs", "");
        put(root, "docs/modules/ssh.md", "");
        put(root, "examples/office/atomos.project.yaml", "");
        put(root, "docs/decisions/0001-a.md", "a decision");
        put(
            root,
            "docs/measurements/0001-m.md",
            "**Date:** 2026-12-01\n| Build | 4.8 s |\n",
        );
        put(
            root,
            "docs/planning/roadmap/M1.md",
            "| M1.1 | built | 1 | s |\n| M1.2 | planned | 1 | s |\n",
        );
        put(root, "docs/planning/roadmap/done.tsv", "M1.1\t100\n");
        documented(root);
        put(
            root,
            "site/site.yaml",
            "claim: atomos says what it is.\n\
             description: d\n\
             repository: https://example.org/r\n\
             files: https://example.org/r/blob/main/\n\
             pages:\n\
             \x20 - {template: index.html, address: ''}\n\
             \x20 - {template: about.html, address: about/, title: t, description: d}\n\
             \x20 - {template: missing.html, address: 404.html, title: t, description: d, \
             indexed: false}\n\
             missing: 404.html\n\
             terminals:\n\
             \x20 - {id: validate, source: site/terminals.md, command: $ atomos validate x, \
             until: │ threats, title: atomos validate, about: a check}\n\
             \x20 - {id: breaking, source: site/terminals.md, command: Break what x claims · 1 step, \
             title: atomos test, about: claims broken}\n\
             pictures:\n\
             \x20 - {id: window, source: docs/window.png, alt: a window, widths: [2, 4], \
             eager: true}\n\
             \x20 - {id: later, source: docs/window.png, alt: the window again, widths: [2], \
             caption: where it came from}\n\
             figures:\n\
             \x20 - {id: build, source: docs/measurements/0001-m.md, row: '| Build |', cell: 1}\n\
             claims:\n\
             \x20 - {id: built, rows: [M1.1], decisions: [0001-a]}\n\
             \x20 - {id: planned, rows: [M1.2], decisions: []}\n",
        );
        put(root, "site/templates/layout.html", LAYOUT);
        put(
            root,
            "site/templates/index.html",
            "<h1>a</h1><p data-claim=\"built\">{{ figures.build.value }} {{ facts.crates }} \
             {{ facts.manual_pages }}</p>{{ terminals.validate|safe }}{{ terminals.breaking|safe }}\
             <source srcset=\"{{ pictures.window.webp }}\">\
             <img src=\"{{ pictures.window.src }}\" srcset=\"{{ pictures.window.srcset }}\" \
             width=\"{{ pictures.window.width }}\" height=\"{{ pictures.window.height }}\" \
             alt=\"{{ pictures.window.alt }}\" loading=\"{{ pictures.later.loading }}\">\
             <picture><source srcset=\"{{ pictures.later.webp }}\"><img src=\"{{ pictures.later.src }}\" \
             alt=\"{{ pictures.later.alt }}\"></picture>[{{ pictures.later.caption }}|\
             {{ pictures.window.caption }}]\
             {{ '<x>' }}{% for half in halves %} {{ half.fingerprint }}{% endfor %}\
             {{ verity.root }} {{ release.version if release else 'none' }}",
        );
        put(
            root,
            "site/templates/about.html",
            "<h1>b</h1><p data-claim=\"planned\">{% for file in holds %}{{ file.kind }} \
             {{ file.name }}{% if release %} {{ file.size }} {{ file.href }}{% endif %};\
             {% endfor %}</p>{% for lines in impressum or [] %}<p>{% for line in lines %}\
             {{ line }}|{% endfor %}</p>{% endfor %}",
        );
        put(root, "site/templates/missing.html", "<h1>c</h1>");
        put(
            root,
            "site/templates/terminal.html",
            "<pre title=\"{{ title }}: {{ about }}\" data-columns=\"{{ terminal.columns }}\">\
             {% for line in terminal.lines %}<i class=\"{{ line.kind }}\">{{ line.mark }}\
             {{ line.rest }}</i>{% endfor %}</pre>",
        );
        put(root, "site/assets/site.css", "body {}");
        put(root, "site/assets/site.js", "\"use strict\";");
        directory
    }

    /// The layout of the small workspace's pages: what each is said to be
    /// at its start, and what a page holds for a search engine and loads.
    const LAYOUT: &str = "<!--{{ page.title }}|{{ root }}|--><title>{{ page.title }}</title>\
        <meta name=\"description\" content=\"{{ page.description }}\">\
        {% if page.indexed %}<link rel=\"canonical\" href=\"{{ page.canonical }}\">{% endif %}\
        <link rel=\"stylesheet\" href=\"{{ root }}{{ assets['site.css'] }}\">\
        <link rel=\"icon\" href=\"{{ root }}{{ assets['mark.svg'] }}\">\
        <link rel=\"apple-touch-icon\" href=\"{{ root }}{{ assets['touch-icon.png'] }}\">\
        <link rel=\"manifest\" href=\"{{ root }}manifest.webmanifest\">\
        <p><a href=\"mailto:{{ site.address }}\">{{ site.address }}</a>, \
        <a href=\"{{ site.policy }}\">the policy</a></p>\
        <script src=\"{{ root }}{{ assets['site.js'] }}\" defer></script>{{ body|safe }}";

    /// A build of the small workspace's site, for its address.
    fn settings() -> Settings {
        Settings {
            url: Some("https://example.org/".to_owned()),
            ..Settings::default()
        }
    }

    /// A build to publish, of the small workspace in `root`: dated, with
    /// an Impressum of two paragraphs.
    fn published(root: &Path) -> Settings {
        put(
            root,
            "impressum.txt",
            "A publisher\n A street 1 \n\n\nA line\n",
        );
        Settings {
            date: Some("2026-12-21".to_owned()),
            impressum: Some(root.join("impressum.txt")),
            ..settings()
        }
    }

    /// A release of the five files a release holds, held to their sums.
    pub(crate) fn released() -> tempfile::TempDir {
        release::tests::released(&release::tests::RELEASE)
    }

    /// A manual as `cargo xtask build manual` leaves it, in `manual`: pages
    /// that run a script, set a style and handle an event inline, the
    /// three that are no page of their own, and the mark of its build.
    fn manual(manual: &Path) {
        put(
            manual,
            "index.html",
            "<script>let a;</script><p style=\"clear: both\"><style>p {}</style>\
             <a onclick=\"b()\">",
        );
        put(manual, "sub/page.html", "<p>a page</p>");
        put(manual, "sub/page.css", "p {}");
        put(manual, "print.html", "<p>every page</p>");
        put(manual, "toc.html", "<p>the contents</p>");
        put(manual, "404.html", "<p>not here</p>");
        put(manual, crate::manual::BUILT, "built");
    }

    /// The manual of `workspace` copied into `into`, as a build copies it.
    fn copied_into(workspace: &Path, into: &Path) -> Vec<String> {
        let source = workspace.join("target/manual/html");
        manual(&source);
        copied(&source, &into.join("public/manual")).expect("copied")
    }

    /// That the start page `start` of the site built into `into` offers
    /// the window at both its widths, as WebP and PNG, each named by its
    /// digest, loaded with the page and so measured with it; and the other
    /// loaded later, its WebP measured apart.
    fn pictured(start: &str, into: &Path, outcome: &Written) {
        assert!(
            start.contains(".webp 2w, assets/pictures/window-4-")
                && start.contains("<img src=\"assets/pictures/window-4-")
                && start.contains(".png 2w, assets/pictures/window-4-")
                && start.contains("width=\"4\" height=\"2\" alt=\"a window\" loading=\"lazy\">"),
            "{start}"
        );
        // A caption where one is given, and none where it is not.
        assert!(start.contains("</picture>[where it came from|]"), "{start}");
        let pictures = files(&into.join("public/assets/pictures")).expect("written");
        assert_eq!(pictures.len(), 6, "{:?}", pictures.keys());
        assert_eq!(outcome.pictures.0, 6);
        let later = pictures
            .iter()
            .find(|(name, _)| {
                name.starts_with("later-2-")
                    && Path::new(name)
                        .extension()
                        .is_some_and(|extension| extension == "webp")
            })
            .map(|(_, bytes)| bytes.len());
        assert_eq!(Some(outcome.pictures.1), later);
    }

    /// That the site built into `into`, its start page `start`, tells
    /// browsers, search engines and every server what it is: the headers,
    /// `robots.txt`, `security.txt`, the manifest naming its icons by their
    /// digests, a gzip copy of each text file, and beside `public/` the
    /// other servers' headers and `README-DEPLOY.txt`, with no gap left.
    fn told(into: &Path, start: &str) {
        let page =
            |file: &str| std::fs::read_to_string(into.join("public").join(file)).expect("a page");
        assert!(page(".htaccess").contains("ErrorDocument 404 /404.html"));
        assert!(page("_headers").contains("/about/index.html\n"));
        assert!(page("robots.txt").contains("Sitemap: https://example.org/sitemap.xml"));
        assert!(
            page(".well-known/security.txt").contains("Expires: 2027-12-20T00:00:00Z\n"),
            "{}",
            page(".well-known/security.txt")
        );
        // Where a weakness is reported, said alike by security.txt and by
        // every page: the project's one address (Q-420), and the policy as
        // the forge shows the repository's files (Q-611).
        assert!(
            page(".well-known/security.txt").contains(
                "Contact: mailto:info@ts13.de\n\
                 Expires: 2027-12-20T00:00:00Z\n\
                 Policy: https://example.org/r/blob/main/SECURITY.md\n"
            ),
            "{}",
            page(".well-known/security.txt")
        );
        assert!(
            start.contains(
                "<a href=\"mailto:info@ts13.de\">info@ts13.de</a>, \
                 <a href=\"https://example.org/r/blob/main/SECURITY.md\">the policy</a>"
            ),
            "{start}"
        );
        // Every asset named by its digest, the manifest's icons by theirs.
        let manifest = page("manifest.webmanifest");
        let assets = files(&into.join("public/assets")).expect("written");
        for name in [
            "card-",
            "icon-192-",
            "icon-512-",
            "mark-",
            "site-",
            "touch-icon-",
        ] {
            let file = assets
                .keys()
                .find(|file| file.starts_with(name))
                .unwrap_or_else(|| panic!("{name}: {:?}", assets.keys()));
            if name.starts_with("icon-") {
                assert!(
                    manifest.contains(&format!("\"assets/{file}\"")),
                    "{manifest}"
                );
            }
        }
        assert!(manifest.contains("\"start_url\": \"./\""), "{manifest}");
        // A gzip copy beside each text file, where it is the smaller.
        let bounds = Bounds {
            expanded_bytes: u64::MAX,
            memory_bytes: PRESET_MEMORY,
        };
        let copy = std::fs::read(into.join("public/index.html.gz")).expect("written");
        let plain = decode(Gzip::default(), &copy, bounds).expect("gzip");
        assert_eq!(String::from_utf8(plain).expect("text"), start);
        // And a Brotli copy, the smaller of the two.
        let brotli = std::fs::read(into.join("public/index.html.br")).expect("written");
        let unpacked = decode(Brotli::default(), &brotli, bounds).expect("Brotli");
        assert_eq!(String::from_utf8(unpacked).expect("text"), start);
        assert!(brotli.len() < copy.len(), "{} {}", brotli.len(), copy.len());
        for kind in ["gz", "br"] {
            assert!(
                !into
                    .join(format!("public/download/release-key-mldsa87.pem.{kind}"))
                    .exists()
            );
            // A file the copy would not make smaller has none.
            let script = assets
                .keys()
                .find(|file| {
                    file.starts_with("site-")
                        && Path::new(file)
                            .extension()
                            .is_some_and(|extension| extension == "js")
                })
                .expect("the script");
            assert!(
                !into.join(format!("public/assets/{script}.{kind}")).exists(),
                "{script}.{kind}"
            );
        }
        for file in [
            "public/favicon.ico",
            "public/download/release-key-mldsa87.pem",
            "public/manual/sub/page.css",
            "public/releases/0.1.0-nightly.1/SHA256SUMS.mldsa87.sig",
            "public/releases/0.1.0-nightly.1/CHECKS.txt",
            "nginx.conf",
            "README-DEPLOY.txt",
        ] {
            assert!(into.join(file).is_file(), "{file}");
        }
        let readme = std::fs::read_to_string(into.join("README-DEPLOY.txt")).expect("written");
        assert!(
            readme.contains("None: the build is complete.\n"),
            "{readme}"
        );
        assert!(readme.contains("Release:  0.1.0-nightly.1\n"), "{readme}");
    }

    #[test]
    fn the_site_writes_a_count_with_its_thousands_apart_and_a_size_in_decimal_units() {
        assert_eq!(Count(0).written(&ENGLISH), "0");
        assert_eq!(Count(999).written(&ENGLISH), "999");
        assert_eq!(Count(761_898).written(&ENGLISH), "761,898");
        assert_eq!(Count(1_234_567).written(&ENGLISH), "1,234,567");
        assert_eq!(Stored(999).written(&ENGLISH), "999\u{a0}B");
        assert_eq!(Stored(52_400_000).written(&ENGLISH), "52.4\u{a0}MB");
        assert_eq!(Stored(250_000).written(&ENGLISH), "250\u{a0}kB");
    }

    #[test]
    fn a_site_is_written_with_its_release_its_keys_and_what_the_server_is_told() {
        let workspace = workspace();
        let release = released();
        let read = inputs(workspace.path(), Some(release.path())).expect("read");
        let into = workspace.path().join("target/site");
        let manual = copied_into(workspace.path(), &into);
        assert!(!manual.iter().any(|path| path == crate::manual::BUILT));
        assert!(!manual.iter().any(|path| path == "404.html"));
        let published = published(workspace.path());
        let outcome = written(&read, &published, &into, &manual).expect("written");
        assert_eq!((outcome.pages, outcome.manual), (3, 2));
        assert_eq!(outcome.gaps, 0);
        assert!(outcome.compressed > 0);
        assert!(outcome.start.0 > outcome.start.1 && outcome.start.1 > 0);
        assert_eq!(
            outcome.notes,
            [
                "the claim built was written from the decision 0001-a, which is not pinned: run \
                 `cargo xtask site update` once its words are read against it",
                "the claim planned describes atomos as 1.0 is planned: M1.2 (0 %) not done yet",
            ]
        );
        let page =
            |file: &str| std::fs::read_to_string(into.join("public").join(file)).expect("a page");
        let start = page("index.html");
        // The start page, with no title or description of its own, takes the
        // claim, its full stop left off, and the site's description.
        assert!(
            start.starts_with(
                "<!--atomos says what it is||--><title>atomos says what it is</title><meta \
                 name=\"description\" content=\"d\">"
            ),
            "{start}"
        );
        // Each terminal drawn by its partial: its title, its width, and each
        // line its kind, its mark and the rest; one with nothing the program
        // pads as wide as its widest line, a cut one ending in `…`.
        assert!(
            start.contains(
                "<p data-claim=\"built\">4.8 s 1 2</p><pre title=\"atomos validate: a check\" \
                 data-columns=\"19\"><i class=\"command\">$atomos validate x</i><i \
                 class=\"held\">✓[1/1] Read</i><i class=\"plain\">…</i></pre>"
            ),
            "{start}"
        );
        assert!(
            start.contains(
                "data-columns=\"28\"><i class=\"plain\">Break what x claims · 1 step</i><i \
                 class=\"held\">✓[1/1] Break it</i></pre>"
            ),
            "{start}"
        );
        pictured(&start, &into, &outcome);
        // Escaped by the environment, with no block in the template.
        assert!(start.contains("&lt;x&gt; f4b9dbf34b0d34a3"), "{start}");
        assert!(start.ends_with(" 0.1.0-nightly.1"), "{start}");
        assert!(page("about/index.html").starts_with("<!--t|../|-->"));
        assert!(
            page("about/index.html")
                .contains("install INSTALL.txt 18\u{a0}B ../releases/0.1.0-nightly.1/INSTALL.txt;")
        );
        // The Impressum, its paragraphs and their lines as they were given.
        assert!(
            page("about/index.html").ends_with("<p>A publisher|A street 1|</p><p>A line|</p>"),
            "{}",
            page("about/index.html")
        );
        assert!(page("404.html").starts_with("<!--t|/|-->"));
        let map = page("sitemap.xml");
        for address in [
            "https://example.org/<",
            "about/<",
            "manual/index.html",
            "manual/sub/page.html",
        ] {
            assert!(map.contains(address), "{address}: {map}");
        }
        assert!(!map.contains("print.html") && !map.contains("toc.html") && !map.contains("404"));
        let manual_server = page("manual/.htaccess");
        assert!(
            manual_server.contains("script-src 'self' 'unsafe-hashes' 'sha256-"),
            "{manual_server}"
        );
        assert!(
            manual_server.contains("style-src 'self' 'unsafe-hashes' 'sha256-"),
            "{manual_server}"
        );
        told(&into, &start);
        // A release file gone between the reading and the writing.
        std::fs::remove_file(release.path().join("INSTALL.txt")).expect("removed");
        assert!(matches!(
            written(&read, &published, &into, &manual),
            Err(Error::File {
                doing: "reading",
                ..
            })
        ));
    }

    #[test]
    fn a_site_without_a_release_names_the_files_every_release_holds() {
        let workspace = workspace();
        put(
            workspace.path(),
            "site/claims.lock",
            &format!(
                "# pinned\n0001-a {}\n",
                atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"a decision"))
            ),
        );
        let read = inputs(workspace.path(), None).expect("read");
        let into = workspace.path().join("target/site");
        let manual = copied_into(workspace.path(), &into);
        let outcome = written(&read, &settings(), &into, &manual).expect("written");
        assert_eq!(outcome.notes.len(), 1);
        let page =
            |file: &str| std::fs::read_to_string(into.join("public").join(file)).expect("a page");
        assert!(page("index.html").ends_with(" none"));
        assert!(
            page("about/index.html").contains(
                "package atomos_&lt;debian-version&gt;_amd64.deb;materials atomos-&lt;version&gt;.cdx.json;"
            ),
            "{}",
            page("about/index.html")
        );
    }

    /// Verifies: REQ-CI-6096. Technique: state-transition. Oracle:
    /// specification -- CONTRIBUTING §8b, and the roadmap read as its one
    /// reader reads it for the repository's rules (REQ-CI-506).
    ///
    /// The site's roadmap given a table of what was dropped or changed
    /// under an amended heading: a claim on a milestone row that table
    /// names is built and noted to be read again, and a claim on a row the
    /// table alone holds -- its milestone's row moved onto the table's
    /// page -- is refused, the build naming the claim and the row.
    #[test]
    fn a_claim_on_a_row_the_amended_table_of_what_was_dropped_names_is_noted_or_refused() {
        let workspace = workspace();
        let root = workspace.path();
        let into = root.join("target/site");
        let manual = copied_into(root, &into);
        let table = "# Dropped or changed (amended 2026-12-26)\n\
                     | Was | Now | Why |\n| --- | --- | --- |\n\
                     | M1.1, M1.3 to M1.4 a built thing kept | changed | why |\n";
        put(root, "docs/planning/roadmap/dropped-or-changed.md", table);
        let outcome = written(
            &inputs(root, None).expect("read"),
            &settings(),
            &into,
            &manual,
        )
        .expect("written");
        assert!(
            outcome.notes.contains(
                &"the claim built rests on M1.1, which the roadmap names as dropped or changed: \
                  read the claim's words again"
                    .to_owned()
            ),
            "{:?}",
            outcome.notes
        );
        put(
            root,
            "docs/planning/roadmap/M1.md",
            "| M1.1 | built | 1 | s |\n",
        );
        put(
            root,
            "docs/planning/roadmap/dropped-or-changed.md",
            &format!("{table}| M1.2 | planned | 1 | s |\n"),
        );
        let Err(Error::Faults(faults)) = written(
            &inputs(root, None).expect("read"),
            &settings(),
            &into,
            &manual,
        ) else {
            panic!("refused");
        };
        assert_eq!(
            faults,
            ["the claim planned rests on M1.2, which is no row of the roadmap's milestones"]
        );
    }

    /// Verifies: REQ-NAMESPACE-14. Technique: partition. Oracle: specification.
    ///
    /// The repository's own layout, set around each kind of page -- the
    /// start page, a page beneath it, and the page of an address that has
    /// none -- says on every one where a weakness is reported: the project's
    /// one address as a link a mail program opens, the security policy as
    /// the forge shows it, and the address in the structured data's
    /// organisation (schema.org's `email`).
    #[test]
    fn every_page_of_the_repository_s_layout_names_where_a_weakness_is_reported() {
        let workspace = workspace();
        let root = workspace.path();
        put(
            root,
            "site/templates/layout.html",
            include_str!("../../../../site/templates/layout.html"),
        );
        // The two typefaces the layout loads first, by the names it gives
        // them: what the fonts hold is no part of what is asserted.
        put(root, "site/assets/sora-600.woff2", "");
        put(root, "site/assets/jetbrains-mono-400.woff2", "");
        // And the two pages every page of it links to.
        let site = std::fs::read_to_string(root.join("site/site.yaml")).expect("the site");
        put(
            root,
            "site/site.yaml",
            &site.replacen(
                "missing: 404.html\n",
                "\x20 - {template: download.html, address: download/, title: t, description: d}\n\
                 \x20 - {template: impressum.html, address: impressum/, title: t, description: d}\n\
                 missing: 404.html\n",
                1,
            ),
        );
        put(root, "site/templates/download.html", "<h1>d</h1>");
        put(root, "site/templates/impressum.html", "<h1>e</h1>");
        let into = root.join("target/site");
        let manual = copied_into(root, &into);
        written(
            &inputs(root, None).expect("read"),
            &settings(),
            &into,
            &manual,
        )
        .expect("written");
        for file in ["index.html", "about/index.html", "404.html"] {
            let page = std::fs::read_to_string(into.join("public").join(file)).expect("a page");
            assert!(
                page.contains(
                    "by email to <a href=\"mailto:info@ts13.de\">info@ts13.de</a>, as its \
                     <a href=\"https://example.org/r/blob/main/SECURITY.md\">security \
                     policy</a> says."
                ),
                "{file}: {page}"
            );
            assert!(
                page.contains("\"email\": \"info@ts13.de\""),
                "{file}: {page}"
            );
        }
    }

    #[test]
    fn the_page_of_an_address_that_has_none_is_named_from_the_sites_root() {
        let workspace = workspace();
        let root = workspace.path();
        let into = root.join("target/site");
        let manual = copied_into(root, &into);
        let beneath = Settings {
            url: Some("https://example.org/atomos/".to_owned()),
            ..Settings::default()
        };
        written(&inputs(root, None).expect("read"), &beneath, &into, &manual).expect("written");
        let page =
            |file: &str| std::fs::read_to_string(into.join("public").join(file)).expect("a page");
        assert!(page(".htaccess").contains("ErrorDocument 404 /atomos/404.html"));
        assert!(page("404.html").starts_with("<!--t|/atomos/|-->"));
        assert!(page("404.html").contains("href=\"/atomos/assets/site-"));
        assert!(page("robots.txt").contains("Disallow: /atomos/manual/print.html\n"));
    }

    #[test]
    fn a_build_says_what_it_still_lacks_and_a_release_build_refuses_it() {
        let workspace = workspace();
        let root = workspace.path();
        let into = root.join("target/site");
        let manual = copied_into(root, &into);
        let read = inputs(root, None).expect("read");
        // A build with nothing said: the placeholder, no day, no Impressum.
        let outcome = written(&read, &Settings::default(), &into, &manual).expect("written");
        assert_eq!(outcome.gaps, 3);
        assert!(!into.join("public/.well-known/security.txt").exists());
        let readme = std::fs::read_to_string(into.join("README-DEPLOY.txt")).expect("written");
        assert!(
            readme.contains(&format!("Address:  {PLACEHOLDER}\n")),
            "{readme}"
        );
        let canonical = std::fs::read_to_string(into.join("public/index.html")).expect("a page");
        assert!(canonical.contains("<link rel=\"canonical\" href=\"https://atomos.invalid/\">"));
        // A release build, with none of what publishing needs.
        let release = released();
        let read = inputs(root, Some(release.path())).expect("read");
        let Err(Error::Faults(faults)) = written(&read, &Settings::default(), &into, &manual)
        else {
            panic!("refused");
        };
        assert_eq!(
            faults,
            [
                "a release build is built for the placeholder address: give it --url",
                "a release build is dated by no day, and its security.txt would expire nowhere: \
                 give it --date",
                "a release build has no Impressum, which a site published from Germany is to \
                 have: give it --impressum",
            ]
        );
        // An address or a day that is not one.
        for (url, date) in [
            ("http://example.org/", "2026-12-21"),
            ("https://example.org", "2026-02-30"),
            ("https:///", "21.12.2026"),
            ("https://example.org/?a", "2026-12-21"),
            ("https://example.org/ a/", "2026-12-21"),
        ] {
            let wrong = Settings {
                url: Some(url.to_owned()),
                date: Some(date.to_owned()),
                ..Settings::default()
            };
            let Err(Error::Faults(faults)) = written(&read, &wrong, &into, &manual) else {
                panic!("{url} {date}: refused");
            };
            assert_eq!(
                faults[0],
                format!(
                    "the site's address is to be an https:// address of a host that ends in \
                     `/`, not {url:?}"
                )
            );
            assert_eq!(
                faults
                    .iter()
                    .any(|fault| fault.starts_with("the day the build is dated by")),
                date != "2026-12-21",
                "{faults:?}"
            );
        }
    }

    #[test]
    fn a_copy_that_cannot_be_written_fails_the_build_naming_where_it_was_to_go() {
        let public = tempfile::tempdir().expect("a directory of the test's own");
        let text = "body { margin: 0 }\n".repeat(200);
        for name in ["a.css", "b.css", "c.css"] {
            std::fs::write(public.path().join(name), &text).expect("written");
        }
        // A directory where the gzip copy of one is to be written.
        std::fs::create_dir(public.path().join("b.css.gz")).expect("made");
        let Err(super::Error::File { doing, path, .. }) = super::compressed(public.path()) else {
            panic!("a copy that cannot be written is refused");
        };
        assert_eq!(doing, "writing");
        assert_eq!(path, public.path().join("b.css.gz"));
    }

    #[test]
    fn what_site_yaml_lists_and_no_template_shows_is_a_fault() {
        let templates: std::collections::BTreeMap<String, String> = [
            (
                "a.html".to_owned(),
                "{{ figures.build.value }} {{ figures.builds }}".to_owned(),
            ),
            (
                "b.html".to_owned(),
                "{% if figures.shown %}{% endif %}".to_owned(),
            ),
        ]
        .into_iter()
        .collect();
        // A name is a whole name: `figures.build` names neither `b` nor
        // `built`, which it starts like.
        assert_eq!(
            super::unnamed(
                "figures",
                ["build", "builds", "shown", "built", "b"].into_iter(),
                &templates
            ),
            [
                "no page shows the figures entry built: take it out of site.yaml, or show it as \
                 figures.built",
                "no page shows the figures entry b: take it out of site.yaml, or show it as \
                 figures.b",
            ]
        );
    }

    #[test]
    fn a_figure_or_a_picture_still_to_come_is_shown_only_by_a_draft_as_its_gap() {
        let workspace = workspace();
        let root = workspace.path();
        let yaml = std::fs::read_to_string(root.join("site/site.yaml")).expect("written");
        put(
            root,
            "site/site.yaml",
            &yaml
                .replace(
                    "figures:\n",
                    "figures:\n  - {id: size, pending: the lane that measures it}\n",
                )
                .replace(
                    "pictures:\n",
                    "pictures:\n  - {id: shot, pending: the lane that captures it, alt: a shot}\n",
                ),
        );
        put(
            root,
            "site/templates/missing.html",
            "<h1>c</h1>{% if figures.size.pending %}<p>Measured by {{ figures.size.pending }}\
             </p>{% endif %}{% if not figures.build.pending %}{{ figures.build.value }}{% endif %}\
             {% if pictures.shot.pending %}<p>{{ pictures.shot.alt }}: {{ pictures.shot.pending }}\
             </p>{% endif %}{% if not pictures.window.pending %}{{ pictures.window.width }}{% endif %}",
        );
        let into = root.join("target/site");
        let manual = copied_into(root, &into);
        let read = inputs(root, None).expect("read");
        let Err(Error::Faults(faults)) = written(&read, &settings(), &into, &manual) else {
            panic!("refused");
        };
        assert_eq!(
            faults,
            [
                "the figure size is still to come (the lane that measures it), and a site is \
                 published with no gap: build it with --draft to see it",
                "the picture shot is still to come (the lane that captures it), and a site is \
                 published with no gap: build it with --draft to see it",
            ]
        );
        let draft = Settings {
            draft: true,
            ..settings()
        };
        let outcome = written(&read, &draft, &into, &manual).expect("a draft");
        assert_eq!(outcome.gaps, 4);
        let page = std::fs::read_to_string(into.join("public/404.html")).expect("a page");
        assert!(
            page.ends_with(
                "<h1>c</h1><p>Measured by the lane that measures it</p>4.8 s\
                 <p>a shot: the lane that captures it</p>4"
            ),
            "{page}"
        );
        let readme = std::fs::read_to_string(into.join("README-DEPLOY.txt")).expect("written");
        assert!(readme.contains("- The figure size is a gap, still to come: the lane"));
        assert!(readme.contains("- The picture shot is a gap, still to come: the lane"));
    }

    #[test]
    fn an_asset_nothing_loads_or_a_link_to_nothing_fails_the_build_and_two_builds_are_one() {
        let workspace = workspace();
        let root = workspace.path();
        let into = root.join("target/site");
        let manual = copied_into(root, &into);
        let read = inputs(root, None).expect("read");
        let published = published(root);
        written(&read, &published, &into, &manual).expect("written");
        // Built again elsewhere, byte for byte the same.
        let again = root.join("target/again");
        copied_into(root, &again);
        written(&read, &published, &again, &manual).expect("written");
        let tree = |top: &Path| {
            let mut found = Vec::new();
            walked(top, "", &mut found).expect("listed");
            found.sort();
            found
                .into_iter()
                .map(|path| {
                    let bytes = std::fs::read(top.join(&path)).expect("read");
                    (path, bytes)
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(tree(&into), tree(&again));
        // An asset nothing loads, a link to nothing.
        put(root, "site/assets/notes.txt", "loaded by nothing");
        put(
            root,
            "site/templates/missing.html",
            "<h1>c</h1><a href=\"{{ root }}gone/\">gone</a>",
        );
        let Err(Error::Faults(faults)) = written(
            &inputs(root, None).expect("read"),
            &settings(),
            &into,
            &manual,
        ) else {
            panic!("refused");
        };
        assert_eq!(faults.len(), 2, "{faults:?}");
        assert_eq!(
            faults[0],
            "404.html links to /gone/: the build made no gone/index.html"
        );
        assert!(
            faults[1].starts_with("assets/notes-")
                && faults[1]
                    .ends_with(".txt is loaded by nothing the site holds, and is to be left out"),
            "{faults:?}"
        );
    }

    #[test]
    fn a_style_sheet_names_the_assets_it_loads_by_their_files() {
        let assets = [("f.woff2".to_owned(), "assets/f-0123abcd.woff2".to_owned())]
            .into_iter()
            .collect();
        assert_eq!(
            renamed(
                "a { src: url(\"f.woff2\") } b { src: url('f.woff2') } c { src: url(f.woff2) } \
                 d { src: url(\"g.woff2\") }",
                &assets
            ),
            "a { src: url(\"f-0123abcd.woff2\") } b { src: url('f-0123abcd.woff2') } \
             c { src: url(f-0123abcd.woff2) } d { src: url(\"g.woff2\") }"
        );
        assert_eq!(
            paragraphs("a\n b \n\n\n\nc\n\n \n"),
            [
                atomos_jinja::Value::from(vec![
                    atomos_jinja::Value::from("a"),
                    atomos_jinja::Value::from("b")
                ]),
                atomos_jinja::Value::from(vec![atomos_jinja::Value::from("c")]),
            ]
        );
    }

    #[test]
    fn a_page_that_runs_or_styles_anything_inline_or_breaks_htmls_structure_is_refused() {
        let workspace = workspace();
        let root = workspace.path();
        let into = root.join("target/site");
        let manual = copied_into(root, &into);
        // Data for search engines is no script, and is allowed.
        put(
            root,
            "site/templates/missing.html",
            "<h1>c</h1><script type=\"application/ld+json\">{\"a\": 1}</script>\
             <script src=\"{{ root }}{{ assets['site.js'] }}\"></script>",
        );
        written(
            &inputs(root, None).expect("read"),
            &settings(),
            &into,
            &manual,
        )
        .expect("written");
        put(
            root,
            "site/templates/missing.html",
            "<h1>c</h1><script>a()</script><p style=\"color: red\"><style>p {}</style>\
             <button onclick=\"b()\"><a href=\" JavaScript:c()\">\
             <dl><div><dt>a</dt><dd>b</dd><svg></svg></div><p>c</p></dl>",
        );
        let Err(Error::Faults(faults)) = written(
            &inputs(root, None).expect("read"),
            &settings(),
            &into,
            &manual,
        ) else {
            panic!("refused");
        };
        assert_eq!(
            faults,
            [
                "404.html has an inline script, which the site's Content Security Policy \
                 refuses: \"a()\"",
                "404.html has a `style` attribute, which the site's Content Security Policy \
                 refuses: \"color: red\"",
                "404.html has a `<style>` element, which the site's Content Security Policy \
                 refuses: \"p {}\"",
                "404.html has an event handler or a `javascript:` address, which the site's \
                 Content Security Policy refuses: \"b()\"",
                "404.html has an event handler or a `javascript:` address, which the site's \
                 Content Security Policy refuses: \" JavaScript:c()\"",
                "404.html sets <svg> in <p> <button> <a> <dl> <div>, which holds only the \
                 terms and descriptions of a <dl> (HTML's content model)",
                "404.html sets <p> in <p> <button> <a> <dl>, which holds only the terms and \
                 descriptions of a <dl> (HTML's content model)",
            ]
        );
    }

    #[test]
    fn a_site_without_its_style_sheet_or_with_one_that_breaks_its_rules_is_refused() {
        let workspace = workspace();
        let root = workspace.path();
        let into = root.join("target/site");
        let manual = copied_into(root, &into);
        put(
            root,
            "site/assets/site.css",
            "@view-transition { navigation: auto; }",
        );
        let Err(Error::Faults(faults)) = written(
            &inputs(root, None).expect("read"),
            &settings(),
            &into,
            &manual,
        ) else {
            panic!("refused");
        };
        assert!(
            faults[0].starts_with("site.css has 1 `@view-transition` rule(s) outside"),
            "{faults:?}"
        );
        std::fs::remove_file(root.join("site/assets/site.css")).expect("removed");
        put(root, "site/templates/layout.html", "{{ body|safe }}");
        let Err(Error::Faults(faults)) = written(
            &inputs(root, None).expect("read"),
            &settings(),
            &into,
            &manual,
        ) else {
            panic!("refused");
        };
        assert!(
            faults
                .contains(&"site/assets/site.css is not there, which every page loads".to_owned()),
            "{faults:?}"
        );
    }

    #[test]
    fn a_start_page_heavier_than_its_budget_is_refused() {
        let workspace = workspace();
        let root = workspace.path();
        let into = root.join("target/site");
        let manual = copied_into(root, &into);
        put(root, "site/assets/site.js", &"a".repeat(super::BUDGET));
        let Err(Error::Faults(faults)) = written(
            &inputs(root, None).expect("read"),
            &settings(),
            &into,
            &manual,
        ) else {
            panic!("refused");
        };
        assert_eq!(faults.len(), 1, "{faults:?}");
        assert!(
            faults[0].starts_with("the start page and what it loads are 25")
                && faults[0]
                    .ends_with("\u{a0}kB, and a first visit is to cost at most 250\u{a0}kB"),
            "{faults:?}"
        );
    }

    #[test]
    fn what_a_site_is_read_from_is_refused_where_it_is_not_sound() {
        let workspace = workspace();
        let root = workspace.path();
        put(root, "site/claims.lock", "0001-a nothing\n");
        assert!(
            matches!(inputs(root, None), Err(Error::Malformed { why, .. }) if why.starts_with("line 1"))
        );
        std::fs::remove_file(root.join("site/claims.lock")).expect("removed");
        std::fs::create_dir(root.join("site/claims.lock")).expect("made");
        assert!(matches!(
            inputs(root, None),
            Err(Error::File {
                doing: "reading",
                ..
            })
        ));
        std::fs::remove_dir(root.join("site/claims.lock")).expect("removed");
        put(root, "site/terminals.md", "$ atomos test\n");
        let Err(Error::Malformed { why, .. }) = inputs(root, None) else {
            panic!("refused");
        };
        assert_eq!(
            why,
            "it holds no transcript from \"$ atomos validate x\" to a line that starts with \
             \"│ threats\" within its block"
        );
        put(
            root,
            "site/terminals.md",
            "```\n$ atomos validate x\n│ threats\n```\n",
        );
        let Err(Error::Malformed { why, .. }) = inputs(root, None) else {
            panic!("refused");
        };
        assert_eq!(
            why,
            "it holds no transcript from \"Break what x claims · 1 step\" to the block's end \
             within its block"
        );
        documented(root);
        put(root, "docs/window.png", "no picture");
        let Err(Error::Malformed { path, why }) = inputs(root, None) else {
            panic!("refused");
        };
        assert_eq!(
            (path, why.as_str()),
            (
                root.join("docs/window.png"),
                "it is no PNG: it does not begin with PNG's signature"
            )
        );
    }

    /// Verifies: REQ-RELEASE-119. Technique: partition. Oracle: specification.
    #[test]
    fn a_page_of_releases_without_its_checks_is_refused_naming_it() {
        let workspace = workspace();
        let root = workspace.path();
        let page = std::fs::read_to_string(root.join(release::RELEASES)).expect("its page");
        put(
            root,
            release::RELEASES,
            &page.replace("## Checking a release", "## Checking"),
        );
        assert!(matches!(
            inputs(root, None),
            Err(Error::Malformed { path, why })
                if path == root.join(release::RELEASES)
                    && why == "it has no section \"Checking a release\""
        ));
    }

    /// Verifies: REQ-RELEASE-118. Technique: scenario. Oracle: specification.
    ///
    /// The repository's download page, built from the repository's page of
    /// releases, shows each command of its checks in the page's frame and
    /// each thing a step says, and no step of its own before the install.
    #[test]
    fn the_download_page_shows_the_checks_the_page_of_releases_writes() {
        let workspace = workspace();
        let root = workspace.path();
        let site = std::fs::read_to_string(root.join("site/site.yaml")).expect("the site");
        put(
            root,
            "site/site.yaml",
            &site.replacen(
                "missing: 404.html\n",
                "\x20 - {template: download.html, address: download/, title: t, description: d}\n\
                 missing: 404.html\n",
                1,
            ),
        );
        // The claims the page makes are the site's to hold to its rows
        // (`claims`), not this test's: taken off.
        let unclaimed: String = include_str!("../../../../site/templates/download.html")
            .split(" data-claim=\"")
            .enumerate()
            .map(|(at, part)| match at {
                0 => part,
                _ => part.split_once('"').map_or(part, |(_, rest)| rest),
            })
            .collect();
        put(root, "site/templates/download.html", &unclaimed);
        let into = root.join("target/site");
        let manual = copied_into(root, &into);
        let read = inputs(root, None).expect("read");
        written(&read, &settings(), &into, &manual).expect("written");
        let page = std::fs::read_to_string(into.join("public/download/index.html"))
            .expect("the download page");
        for step in &read.checking.steps {
            for part in step {
                let shown = match part {
                    // Escaped by the site's own engine, as the page is.
                    super::checking::Part::Run(commands) => super::pages::rendered(
                        "run.html",
                        "<pre class=\"shell\" tabindex=\"0\"><code>{{ run }}</code></pre>",
                        super::pages::object([(
                            "run",
                            atomos_jinja::Value::from(commands.clone()),
                        )]),
                    )
                    .expect("the commands rendered"),
                    super::checking::Part::Said(html) => html.trim_end().to_owned(),
                };
                assert!(page.contains(&shown), "{shown}\n{page}");
            }
        }
        assert!(page.contains(read.checking.before.trim_end()), "{page}");
        let steps = page
            .split_once("<ol class=\"steps\">")
            .and_then(|(_, after)| after.split_once("</ol>"))
            .map(|(steps, _)| steps)
            .expect("the page's steps");
        // Its checks, and the install after them.
        assert_eq!(steps.matches("<li>").count(), read.checking.steps.len() + 1);
    }

    #[test]
    fn pictures_heavier_than_a_whole_reading_may_cost_are_refused() {
        let workspace = workspace();
        let root = workspace.path();
        let into = root.join("target/site");
        let manual = copied_into(root, &into);
        let mut noise = Vec::new();
        let mut stream = Seeded::new(1);
        for _ in 0..(500 * 500) {
            let [red, green, blue, ..] = stream.draw().to_be_bytes();
            noise.extend([red, green, blue, u8::MAX]);
        }
        std::fs::write(
            root.join("docs/window.png"),
            picture::encoded(&Pixels {
                width: 500,
                height: 500,
                rgba: noise,
            })
            .expect("a PNG"),
        )
        .expect("written");
        put(
            root,
            "site/site.yaml",
            &std::fs::read_to_string(root.join("site/site.yaml"))
                .expect("read")
                .replace("widths: [2],", "widths: [500],")
                .replace("widths: [2, 4],", "widths: [1],"),
        );
        let Err(Error::Faults(faults)) = written(
            &inputs(root, None).expect("read"),
            &settings(),
            &into,
            &manual,
        ) else {
            panic!("refused");
        };
        assert_eq!(faults.len(), 1, "{faults:?}");
        assert!(
            faults[0].starts_with(
                "the pictures the start page loads as a reader scrolls to them \
                 are "
            ) && faults[0].ends_with("and reading it whole is to cost at most 600\u{a0}kB besides"),
            "{faults:?}"
        );
    }

    #[test]
    fn a_page_without_its_template_a_missing_layout_or_an_unlisted_claim_is_refused() {
        let workspace = workspace();
        let root = workspace.path();
        let into = root.join("target/site");
        let manual = copied_into(root, &into);
        put(
            root,
            "site/templates/about.html",
            "<p data-claim=\"stray\">",
        );
        let Err(Error::Faults(faults)) = written(
            &inputs(root, None).expect("read"),
            &settings(),
            &into,
            &manual,
        ) else {
            panic!("refused");
        };
        assert!(faults.contains(
            &"a page makes the claim stray, which site.yaml does not list with its rows".to_owned()
        ));
        std::fs::remove_file(root.join("site/templates/about.html")).expect("removed");
        let Err(Error::Malformed { path, .. }) = written(
            &inputs(root, None).expect("read"),
            &settings(),
            &into,
            &manual,
        ) else {
            panic!("refused");
        };
        assert_eq!(path, Path::new("site/templates/about.html"));
        std::fs::remove_file(root.join("site/templates/layout.html")).expect("removed");
        let Err(Error::Malformed { path, .. }) = written(
            &inputs(root, None).expect("read"),
            &settings(),
            &into,
            &manual,
        ) else {
            panic!("refused");
        };
        assert_eq!(path, Path::new("site/templates/layout.html"));
        std::fs::remove_file(root.join("site/templates/terminal.html")).expect("removed");
        let Err(Error::Malformed { path, why }) = written(
            &inputs(root, None).expect("read"),
            &settings(),
            &into,
            &manual,
        ) else {
            panic!("refused");
        };
        assert_eq!(path, Path::new("site/templates/terminal.html"));
        assert_eq!(why, "the partial every terminal is drawn with is not there");
    }

    #[test]
    fn the_manual_is_taken_only_as_a_build_left_it_and_never_from_within_the_site() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let source = directory.path().join("html");
        put(&source, "index.html", "<p>a page</p>");
        let Err(Error::Malformed { why, .. }) = built(&source, &directory.path().join("site"))
        else {
            panic!("refused");
        };
        assert_eq!(
            why,
            "it is no manual `cargo xtask build manual` built: it holds no .atomos-manual-build"
        );
        manual(&source);
        built(&source, &directory.path().join("site")).expect("a manual, outside the site");
        let Err(Error::Destination { why, .. }) = built(&source, directory.path()) else {
            panic!("refused");
        };
        assert_eq!(
            why,
            "it holds the manual the site is built with, which a build would empty"
        );
        // A manual copied where a file stands in the way of its directory.
        let blocked = directory.path().join("blocked");
        std::fs::write(&blocked, "a file").expect("written");
        assert!(matches!(
            copied(&source, &blocked),
            Err(Error::File {
                doing: "writing",
                ..
            })
        ));
        // A file of the manual that cannot be read: a link to nothing.
        std::os::unix::fs::symlink(directory.path().join("gone"), source.join("lost.html"))
            .expect("linked");
        assert!(matches!(
            copied(&source, &directory.path().join("site")),
            Err(Error::File {
                doing: "reading",
                ..
            })
        ));
    }

    #[test]
    fn the_transcript_is_hidden_only_where_the_browser_watches_it_play() {
        // A browser without IntersectionObserver never plays it, so the
        // class that hides its lines until they play is set only once the
        // script knows it is watched.
        let script = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../site/assets/site.js"
        ))
        .expect("the repository's");
        let hidden = script
            .find("terminal.classList.add(\"is-playing\")")
            .expect("the transcript is played");
        assert!(
            script[..hidden].trim_end().ends_with("if (playing) {"),
            "hidden before it is known to be watched"
        );
        assert!(script.contains("const playing = watched([terminal]"));
        let watched = &script[script.find("const watched = ").expect("watched")..];
        assert!(watched.contains("return false;") && watched.contains("return true;"));
    }

    #[test]
    fn a_site_s_address_is_an_https_uri_of_a_host_whose_path_is_its_root() {
        // Technique: partition -- a host by name and by an IPv6 address, the
        // site at the host's root and beneath it; and each part the site's
        // address may not have or not lack. Oracle: RFC 3986's grammar
        // (appendix A) and its host (section 3.2.2), and the rule of the
        // site's address.
        for (url, root) in [
            ("https://example.org/", "/"),
            ("https://[2001:db8::1]:8443/atomos/", "/atomos/"),
        ] {
            assert_eq!(
                address(url).map(|read| read.path().to_owned()).as_deref(),
                Some(root),
                "{url}"
            );
        }
        for url in [
            "https://[2001:db8::1/",
            "https://exa%6dple.org/",
            "https://example.org/#top",
            "https:/example.org/",
            "example.org/",
        ] {
            assert_eq!(address(url), None, "{url}");
        }
    }

    #[test]
    fn an_asset_is_named_by_its_digest() {
        assert_eq!(digested("site.css", b"abc"), "site-ba7816bf.css");
        assert_eq!(digested("LICENCE", b"abc"), "LICENCE-ba7816bf");
    }

    #[test]
    fn the_site_is_built_only_where_it_empties_nothing_of_anyone_elses() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let source = workspace.path().join("site");
        let target = workspace.path().join("target");
        std::fs::create_dir_all(&source).expect("made");
        std::fs::create_dir_all(&target).expect("made");
        for (into, why) in [
            (
                source.join("out"),
                "it is in the site's sources, which a build would empty it of",
            ),
            (
                workspace.path().to_owned(),
                "it holds the site's sources, which a build would empty",
            ),
        ] {
            let Err(Error::Destination { why: said, .. }) = destination(&source, &into, &target)
            else {
                panic!("{into:?}: refused");
            };
            assert_eq!(said, why);
        }
        // Someone else's directory, with files in it.
        let elsewhere = workspace.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).expect("made");
        std::fs::write(elsewhere.join("notes"), "mine").expect("written");
        assert!(matches!(
            destination(&source, &elsewhere, &target),
            Err(Error::Destination { .. })
        ));
        assert!(elsewhere.join("notes").is_file());
        // The site's own, emptied and marked; an empty one; one within
        // the target directory.
        std::fs::write(elsewhere.join(MARK), "").expect("written");
        let built = destination(&source, &elsewhere, &target).expect("its own");
        assert!(!built.join("notes").exists() && built.join(MARK).is_file());
        let within = target.join("site");
        std::fs::create_dir_all(&within).expect("made");
        std::fs::write(within.join("old"), "").expect("written");
        destination(&source, &within, &target).expect("within the target directory");
        assert!(!within.join("old").exists());
        assert_eq!(
            resolved(Path::new("/nowhere/x")).expect("absolute"),
            Path::new("/nowhere/x")
        );
    }

    #[test]
    fn a_directorys_files_are_its_files_and_not_what_is_beneath_them() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        put(directory.path(), "site.css", "body {}");
        put(directory.path(), "deeper/site.js", "");
        let found = files(directory.path()).expect("listed");
        assert_eq!(found.keys().collect::<Vec<_>>(), ["site.css"]);
        assert_eq!(found["site.css"], b"body {}");
    }

    #[test]
    fn a_file_that_cannot_be_written_is_named() {
        // A path with no directory above it, and no name: nothing to make
        // first, and nothing to write.
        assert!(matches!(
            write(Path::new(""), b""),
            Err(Error::File {
                doing: "writing",
                ..
            })
        ));
    }

    #[test]
    fn a_directory_that_is_not_there_is_named() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let gone = directory.path().join("gone");
        assert!(matches!(
            files(&gone),
            Err(Error::File {
                doing: "listing",
                ..
            })
        ));
        assert!(matches!(
            walked(&gone, "", &mut Vec::new()),
            Err(Error::File {
                doing: "listing",
                ..
            })
        ));
    }
}
