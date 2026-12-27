// SPDX-License-Identifier: Apache-2.0

//! The manual's pages as mdBook reads them, and what its examples do: the
//! one reader of a block of `manual/src/` -- what is a console block, what
//! is run, where, and what it shows -- for the test that runs and reads
//! every example in stage 2 (`tests/manual.rs`) and the one that follows a
//! page's steps in stage 3 (`tests/acceptance/manual.rs`), so that the two
//! can never read one page two ways (decision 0072).
//!
//! A page is parsed by pulldown-cmark with the extensions mdBook 0.5 turns
//! on for the manual's `book.toml` -- `atomos-manual-build`'s tests hold mdBook's
//! parser to [`options`] -- so that a block indented in a list, fenced with
//! tildes or written under a blank line is what mdBook renders it as.
//!
//! A project an example runs in is made as its reader makes one: `atomos
//! init` in a directory of the project's name, a passphrase typed twice,
//! then the files of the listing the page names written over what init
//! wrote, the project's file keeping the administrator and the recovery key
//! init wrote into it -- the reader's own, which no listing shows.

use std::path::{Path, PathBuf};

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use pulldown_cmark::{CodeBlockKind, Event, Options, Parser, Tag, TagEnd};

use super::transcript::{Shown, shown};

/// The manual's sources, by the path the affected selection reads to run these
/// tests again when one of them changes.
pub(crate) const MANUAL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../manual");

/// What a comment above a block says to run it in a listing of its own:
/// `<!-- listing: refused/first-image-mistake -->`.
pub(crate) const LISTING: &str = "listing:";

/// What a comment above a block that is not run here begins with: where it
/// is run instead (decision 0059).
pub(crate) const STAGE_3: &str = "stage 3:";

/// The passphrase a reader of the manual types when `atomos init` asks.
pub(crate) const PASSPHRASE: &str = "a passphrase a reader of the manual types";

/// The languages a block of the manual is fenced as: what is run, what is
/// read as `atomos validate` reads it, and what is shown as it is.
pub(crate) const LANGUAGES: [&str; 3] = ["console", "yaml", "text"];

/// The extensions mdBook 0.5's `new_cmark_parser` turns on, with the
/// manual's `smart-punctuation`, `definition-lists` and `admonitions`.
#[must_use]
pub(crate) fn options() -> Options {
    Options::ENABLE_TABLES
        | Options::ENABLE_FOOTNOTES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_HEADING_ATTRIBUTES
        | Options::ENABLE_SMART_PUNCTUATION
        | Options::ENABLE_DEFINITION_LIST
        | Options::ENABLE_GFM
}

/// One code block of a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Block {
    /// The page, from `manual/src/`, and the line the block starts at.
    pub(crate) at: String,
    /// The page's file.
    pub(crate) page: PathBuf,
    /// The words of its fence's info string -- `console`, `ignore` -- or
    /// none for an unfenced block or a fence that names nothing.
    pub(crate) info: Vec<String>,
    /// Whether it is fenced; an indented block is not.
    pub(crate) fenced: bool,
    /// What it holds, as mdBook reads it: a list item's indentation gone.
    pub(crate) text: String,
    /// What the comment just above it says, where there is one.
    pub(crate) said_above: Option<String>,
    /// The listing it runs in: the comment's, or the page's front matter's.
    pub(crate) listing: Option<String>,
}

impl Block {
    /// The language its fence names: `console`.
    pub(crate) fn language(&self) -> Option<&str> {
        self.info.first().map(String::as_str)
    }

    /// Whether it is a transcript, a console block.
    pub(crate) fn is_transcript(&self) -> bool {
        self.language() == Some("console")
    }

    /// Whether it is a transcript run here, in stage 2: one not marked
    /// `ignore`.
    pub(crate) fn run_here(&self) -> bool {
        self.is_transcript() && !self.info.iter().any(|word| word == "ignore")
    }

    /// The commands it shows, each with its status and its output.
    pub(crate) fn shown(&self) -> Vec<Shown> {
        shown(&self.text)
    }
}

/// Every page of the manual's sources, in order.
#[must_use]
pub(crate) fn pages() -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut waiting = vec![Path::new(MANUAL).join("src")];
    while let Some(directory) = waiting.pop() {
        for entry in std::fs::read_dir(&directory).expect("the manual's sources are there") {
            let path = entry.expect("listed").path();
            if path.is_dir() {
                waiting.push(path);
            } else if path.extension().is_some_and(|ending| ending == "md") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Every code block of the page `page`.
#[must_use]
pub(crate) fn blocks(page: &Path) -> Vec<Block> {
    let text = std::fs::read_to_string(page).expect("readable");
    blocks_of(page, &text)
}

/// Every code block of `text`, the page `page`.
#[must_use]
pub(crate) fn blocks_of(page: &Path, text: &str) -> Vec<Block> {
    let name = page
        .strip_prefix(Path::new(MANUAL).join("src"))
        .unwrap_or(page)
        .display()
        .to_string();
    let (listing, body) = front_matter(text);
    let skipped = text[..text.len() - body.len()].matches('\n').count();
    let mut found: Vec<Block> = Vec::new();
    let mut comment: Option<String> = None;
    let mut html: Option<String> = None;
    let mut inside = false;
    for (event, range) in Parser::new_ext(body, options()).into_offset_iter() {
        match event {
            Event::Start(Tag::HtmlBlock) => html = Some(String::new()),
            Event::Html(text) => {
                if let Some(html) = html.as_mut() {
                    html.push_str(&text);
                }
            }
            Event::End(TagEnd::HtmlBlock) => {
                comment = html.take().and_then(|html| {
                    html.trim()
                        .strip_prefix("<!--")
                        .and_then(|inner| inner.strip_suffix("-->"))
                        .map(|inner| inner.trim().to_owned())
                });
            }
            Event::Start(Tag::CodeBlock(kind)) => {
                let (info, fenced) = match kind {
                    CodeBlockKind::Fenced(info) => (
                        info.split([',', ' '])
                            .filter(|word| !word.is_empty())
                            .map(str::to_owned)
                            .collect(),
                        true,
                    ),
                    CodeBlockKind::Indented => (Vec::new(), false),
                };
                inside = true;
                let said_above = comment.take();
                let own = said_above
                    .as_deref()
                    .and_then(|said| said.strip_prefix(LISTING))
                    .map(|listing| listing.trim().to_owned());
                found.push(Block {
                    at: format!(
                        "{name}:{}",
                        skipped + body[..range.start].matches('\n').count() + 1
                    ),
                    page: page.to_owned(),
                    info,
                    fenced,
                    text: String::new(),
                    said_above,
                    listing: own.or_else(|| listing.clone()),
                });
            }
            Event::Text(text) if inside => {
                if let Some(block) = found.last_mut() {
                    block.text.push_str(&text);
                }
            }
            Event::End(TagEnd::CodeBlock) => inside = false,
            Event::Start(_) => comment = None,
            _ => {}
        }
    }
    found
}

/// A page's front matter, between its opening and closing `---`, and the
/// page after it; none, and the page whole, where it has none or one never
/// closed.
fn split(text: &str) -> (Option<&str>, &str) {
    text.strip_prefix("---\n")
        .and_then(|rest| {
            rest.find("\n---\n")
                .map(|end| (Some(&rest[..end]), &rest[end + "\n---\n".len()..]))
        })
        .unwrap_or((None, text))
}

/// A page's `listing:` from its front matter, and the page after it.
#[must_use]
pub(crate) fn front_matter(text: &str) -> (Option<String>, &str) {
    let (front, page) = split(text);
    let listing = front
        .and_then(|front| front.lines().find_map(|line| line.strip_prefix(LISTING)))
        .map(|listing| listing.trim().to_owned());
    (listing, page)
}

/// Whether `text`, a page of the manual, is planned: its front matter says
/// `status: planned`, as the manual's page reader reads it -- a page that
/// holds its place for what is not built yet.
#[must_use]
pub(crate) fn planned(text: &str) -> bool {
    split(text)
        .0
        .is_some_and(|front| front.lines().any(|line| line.trim() == "status: planned"))
}

/// What is wrong with a listing's name: one that is not a path of plain
/// names under `manual/listings/`, or no project there.
#[must_use]
pub(crate) fn listing_fault(listing: &str) -> Option<String> {
    let plain = !listing.is_empty()
        && listing.split('/').all(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        });
    if !plain {
        return Some(format!(
            "its listing {listing:?} is no path of names under manual/listings/ -- lower-case \
             letters, digits and hyphens, divided by `/`"
        ));
    }
    let project = Path::new(MANUAL)
        .join("listings")
        .join(listing)
        .join("atomos.project.yaml");
    (!project.is_file()).then(|| {
        format!(
            "its listing manual/listings/{listing} is no project: it has no atomos.project.yaml"
        )
    })
}

/// The project's file of a listing, `name:` and all.
fn project_file(listing: &str) -> String {
    std::fs::read_to_string(
        Path::new(MANUAL)
            .join("listings")
            .join(listing)
            .join("atomos.project.yaml"),
    )
    .expect("a listing is a project")
}

/// Where `atomos init` wrote the reader's own blocks into the project's
/// file `written` -- the administrators and the recovery key, each at its
/// place in the schema's order (S-FORM-1) -- from the line of
/// `administrators:` to the first line after the recovery key's block that
/// is the file's own again, a comment or a key.
///
/// # Panics
///
/// A file with no administrator.
#[must_use]
pub(crate) fn own_blocks(written: &str) -> std::ops::Range<usize> {
    let start = written
        .find("\nadministrators:")
        .map(|at| at + 1)
        .expect("atomos init writes the reader's administrator, and the recovery key");
    let mut line = start;
    loop {
        line += written[line..]
            .find('\n')
            .map_or(written.len() - line, |at| at + 1);
        let rest = &written[line..];
        if rest.is_empty()
            || !(rest.starts_with(' ') || rest.starts_with('\n') || rest.starts_with("recovery:"))
        {
            return start..line;
        }
    }
}

/// The files of `listing` written over the project in `project`, as the
/// reader of the page has them at the block that names it: each copied,
/// and the project's file the listing's with what `atomos init` wrote into
/// it -- the reader's administrator and recovery key -- at their place in
/// the schema's order, before the first top-level key that comes after
/// them, and the comments directly above it -- or, where none does, before
/// the comments after the last entry.
///
/// # Panics
///
/// A listing that holds a link, or shows an administrator or a recovery
/// key of its own: what a page shows is every reader's.
pub(crate) fn overlaid(listing: &str, project: &Path) {
    use atomos_config::schema::registry::{self, File};

    let file = project.join("atomos.project.yaml");
    let written = std::fs::read_to_string(&file).expect("the reader's project");
    let own = &written[own_blocks(&written)];
    let shown = project_file(listing);
    assert!(
        !shown
            .lines()
            .any(|line| line.starts_with("administrators:") || line.starts_with("recovery:")),
        "manual/listings/{listing}: a listing shows no administrator and no recovery key, \
         which are each reader's own"
    );
    copied(&Path::new(MANUAL).join("listings").join(listing), project);
    let order = registry::registry().keys(File::Project, &[]);
    let rank = |key: &str| order.iter().position(|named| named == key);
    let recovery = rank("recovery").expect("the schema has a recovery key");
    let mut at = 0;
    let mut above = None;
    // The comments after the last entry, which init's blocks go before.
    let mut tail = None;
    let mut place = None;
    for line in shown.split_inclusive('\n') {
        if line.starts_with('#') {
            above.get_or_insert(at);
            tail.get_or_insert(at);
        } else if let Some((key, _)) = line.split_once(':')
            && !line.starts_with(' ')
            && rank(key).is_some_and(|rank| rank > recovery)
        {
            place = Some(above.unwrap_or(at));
            break;
        } else {
            above = None;
            if line != "\n" {
                tail = None;
            }
        }
        at += line.len();
    }
    let project_s = match place.or(tail) {
        Some(place) => format!("{}{own}{}", &shown[..place], &shown[place..]),
        // At the file's end, its last line break kept.
        None => format!("{shown}\n{}\n", own.trim_end_matches('\n')),
    };
    std::fs::write(&file, project_s).expect("the project's file");
}

/// What `atomos init` wrote into the reader's project file `written` after
/// the project's own lines: the reader's administrator, and the recovery
/// key, to the file's end -- what every project a page shows has beside
/// its listing.
///
/// # Panics
///
/// A project file with no administrator: init writes one.
#[must_use]
pub(crate) fn readers_own(written: &str) -> &str {
    written
        .find("\nadministrators:")
        .map(|at| &written[at + 1..])
        .expect("atomos init writes the reader's administrator last, and the recovery key")
}

/// A directory copied whole over `to`, as a listing is.
///
/// # Panics
///
/// A link in it: a listing is files a reader writes, and a link would
/// reach beyond it.
pub(crate) fn copied(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("made");
    for entry in std::fs::read_dir(from).expect("a listing") {
        let entry = entry.expect("listed");
        let path = entry.path();
        let kind = entry.file_type().expect("its type");
        assert!(
            !kind.is_symlink(),
            "{} is a link, and a listing holds files alone",
            path.display()
        );
        if kind.is_dir() {
            copied(&path, &to.join(entry.file_name()));
        } else {
            std::fs::copy(&path, to.join(entry.file_name())).expect("copied");
        }
    }
}

/// A project made as a reader of the page makes it, in a directory of
/// the listing's project's name under `at`, `home` the reader's home: what
/// `atomos init` makes there, the listing written over it.
#[must_use]
pub(crate) fn prepared(listing: &str, at: &Path, home: &Path) -> PathBuf {
    let name = project_file(listing)
        .lines()
        .find_map(|line| line.strip_prefix("name: "))
        .map(|name| name.trim().to_owned())
        .expect("a listing's project has a name");
    let project = at.join(name);
    std::fs::create_dir_all(&project).expect("the project's directory");
    let arguments = [
        "init",
        "--mail",
        "you@example.org",
        "--people",
        "1",
        "--organisation",
        "Example Workshop",
        "--title",
        "My first atomos image",
    ];
    let ran = reader(super::released::alone(), &project, home)
        .args(arguments)
        .stdin(format!("{PASSPHRASE}\n{PASSPHRASE}\n"))
        .answering(
            super::recovery::typing_back(&project, &arguments)
                .expect("init makes the project's recovery key"),
        )
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        ran.status.success(),
        "atomos init, as a reader runs it:\n{}",
        String::from_utf8_lossy(&ran.stdout)
    );
    overlaid(listing, &project);
    project
}

/// `program`, an `atomos` -- the tests' own ([`super::released::alone`]),
/// or one a test installed as a release installs it -- run as a reader of
/// the manual runs it: in `directory`, with `home` the home -- its state,
/// cache and configuration there too -- under a login of the reader's,
/// with no key and no limit of the person running the tests, and what it
/// says to standard output and standard error together, as a terminal
/// shows them.
#[must_use]
pub(crate) fn reader(program: impl AsRef<std::ffi::OsStr>, directory: &Path, home: &Path) -> Run {
    Run::new(program)
        .current_dir(directory)
        .env("HOME", home)
        .env("USER", "reader")
        .env_remove("ATOMOS_ADMIN_KEY")
        .env_remove("ATOMOS_CACHE_SIZE")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_STATE_HOME")
        .stderr_to_stdout()
}
