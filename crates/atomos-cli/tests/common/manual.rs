// SPDX-License-Identifier: Apache-2.0

//! The manual's pages as mdBook reads them, and what its examples do: the
//! one reader of a block of `manual/src/` -- what is a console block, what
//! is run, where, and what it shows -- for the test that runs and reads
//! every example in stage 2 (`tests/manual.rs`) and the one that follows a
//! page's steps in stage 3 (`tests/acceptance/manual.rs`), so that the two
//! can never read one page two ways (decision 0072).
//!
//! A page is parsed by pulldown-cmark with the extensions mdBook 0.5 turns
//! on for the manual's `book.toml` -- `atomos-xtask`'s tests hold mdBook's
//! parser to [`options`] -- so that a block indented in a list, fenced with
//! tildes or written under a blank line is what mdBook renders it as.
//!
//! A project an example runs in is made as its reader makes one: `atomos
//! init` in a directory of the project's name, a passphrase typed twice,
//! then the files of the listing the page names written over what init
//! wrote, the project's file keeping the administrator and the recovery key
//! init wrote into it -- the reader's own, which no listing shows.

use std::path::{Path, PathBuf};

use atomos_testkit::timeout::Timeout;
use pulldown_cmark::{CodeBlockKind, Event, Options, Parser, Tag, TagEnd};
use snapbox::IntoData as _;

/// The manual's sources, by the path ci/affected.py reads to run these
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

/// One command of a transcript and what the page says it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Shown {
    /// The words typed after `$ `.
    pub(crate) command: Vec<String>,
    /// The status it exits with.
    pub(crate) status: Status,
    /// What it prints, as the page shows it.
    pub(crate) output: String,
}

/// The status a page says a command exits with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    /// No `? ` line: it succeeds.
    Succeeds,
    /// `? failed`: any status but success.
    Fails,
    /// `? <n>`: that status.
    Exits(i32),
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

/// A page's `listing:` from its front matter, and the page after it.
#[must_use]
pub(crate) fn front_matter(text: &str) -> (Option<String>, &str) {
    let Some(rest) = text.strip_prefix("---\n") else {
        return (None, text);
    };
    let Some(end) = rest.find("\n---\n") else {
        return (None, text);
    };
    let listing = rest[..end]
        .lines()
        .find_map(|line| line.strip_prefix(LISTING))
        .map(|listing| listing.trim().to_owned());
    (listing, &rest[end + "\n---\n".len()..])
}

/// The commands of a block, each with its status and output.
#[must_use]
pub(crate) fn shown(block: &str) -> Vec<Shown> {
    let mut found: Vec<Shown> = Vec::new();
    for line in block.lines() {
        if let Some(command) = line.strip_prefix("$ ") {
            found.push(Shown {
                command: command.split_whitespace().map(str::to_owned).collect(),
                status: Status::Succeeds,
                output: String::new(),
            });
            continue;
        }
        let Some(last) = found.last_mut() else {
            continue;
        };
        if last.output.is_empty()
            && let Some(status) = line.strip_prefix("? ")
        {
            last.status = status.trim().parse().map_or(Status::Fails, Status::Exits);
            continue;
        }
        last.output.push_str(line);
        last.output.push('\n');
    }
    found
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

/// The files of `listing` written over the project in `project`, as the
/// reader of the page has them at the block that names it: each copied,
/// and the project's file the listing's with what `atomos init` wrote into
/// it after its own lines -- the reader's administrator and recovery key.
///
/// # Panics
///
/// A listing that holds a link, or shows an administrator or a recovery
/// key of its own: what a page shows is every reader's.
pub(crate) fn overlaid(listing: &str, project: &Path) {
    let file = project.join("atomos.project.yaml");
    let written = std::fs::read_to_string(&file).expect("the reader's project");
    let own = written
        .find("\nadministrators:")
        .map(|at| &written[at + 1..])
        .expect("atomos init writes the reader's administrator last, and the recovery key");
    let shown = project_file(listing);
    assert!(
        !shown
            .lines()
            .any(|line| line.starts_with("administrators:") || line.starts_with("recovery:")),
        "manual/listings/{listing}: a listing shows no administrator and no recovery key, \
         which are each reader's own"
    );
    copied(&Path::new(MANUAL).join("listings").join(listing), project);
    std::fs::write(&file, format!("{shown}\n{own}")).expect("the project's file");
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
    let ran = reader(env!("CARGO_BIN_EXE_atomos"), &project, home)
        .arg("init")
        .stdin(format!("{PASSPHRASE}\n{PASSPHRASE}\n"))
        .timeout(Timeout::Start.duration())
        .output()
        .expect("atomos runs");
    assert!(
        ran.status.success(),
        "atomos init, as a reader runs it:\n{}",
        String::from_utf8_lossy(&ran.stdout)
    );
    overlaid(listing, &project);
    project
}

/// `program`, run as a reader of the manual runs it: in `directory`, with
/// `home` the home, under a login of the reader's, with no key and no limit
/// of the person running the tests, and what it says to standard output and
/// standard error together, as a terminal shows them.
#[must_use]
pub(crate) fn reader(
    program: impl AsRef<std::ffi::OsStr>,
    directory: &Path,
    home: &Path,
) -> snapbox::cmd::Command {
    snapbox::cmd::Command::new(program)
        .current_dir(directory)
        .env("HOME", home)
        .env("USER", "reader")
        .env_remove("ATOMOS_ADMIN_KEY")
        .env_remove("ATOMOS_CACHE_SIZE")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_CONFIG_HOME")
        .stderr_to_stdout()
}

/// The last lines `stream` held, indented under its name, for a message
/// that says why a command's exit was not the page's: the last
/// [`SAID_LINES`] of them where there are more, and nothing where it printed
/// nothing.
pub(crate) fn said_on(stream: &str, bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let skipped = lines.len().saturating_sub(SAID_LINES);
    let mut said = if skipped == 0 {
        format!("\n  on {stream}:")
    } else {
        format!(
            "\n  on {stream}, its last {SAID_LINES} lines of {}:",
            lines.len()
        )
    };
    for line in &lines[skipped..] {
        said.push_str("\n    ");
        said.push_str(line);
    }
    said
}

/// How many of a stream's last lines [`said_on`] shows.
pub(crate) const SAID_LINES: usize = 40;

/// What is wrong with what a command did, held to what the page shows: its
/// status and its output, `[..]` and `...` as snapbox reads them. Where its
/// status is not the page's, what it said comes below, as [`said_on`] shows it.
#[must_use]
pub(crate) fn held(at: &str, shown: &Shown, ran: &std::process::Output) -> Vec<String> {
    let mut wrong = Vec::new();
    let code = ran.status.code();
    let status_holds = match shown.status {
        Status::Succeeds => ran.status.success(),
        Status::Fails => !ran.status.success(),
        Status::Exits(wanted) => code == Some(wanted),
    };
    if !status_holds {
        // What it said, below the line: an exit alone does not say why, and
        // stage 3's workspace keeps no record of a command a page runs.
        // reader() sends standard error to its output, so the second is
        // there only for a caller that keeps them apart.
        wrong.push(format!(
            "{at}: `{}` exits with {code:?}, and the page says {}{}{}",
            shown.command.join(" "),
            match shown.status {
                Status::Succeeds => "it succeeds".to_owned(),
                Status::Fails => "it fails".to_owned(),
                Status::Exits(wanted) => format!("{wanted}"),
            },
            said_on("its output", &ran.stdout),
            said_on("standard error", &ran.stderr),
        ));
    }
    let said = String::from_utf8_lossy(&ran.stdout).into_owned();
    if let Err(difference) = snapbox::Assert::new().try_eq(
        Some(&at),
        said.into_data(),
        shown.output.clone().into_data(),
    ) {
        wrong.push(format!(
            "{at}: `{}` says something else than the page shows:\n{}",
            shown.command.join(" "),
            atomos_journal::said(&difference)
        ));
    }
    wrong
}
