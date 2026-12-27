// SPDX-License-Identifier: Apache-2.0

//! The steps of the documentation beside the code, `docs/`, followed as
//! their reader follows them, in stage 3: every block a page marks
//! `<!-- stage 3: ... -->` -- a build, what a person types first -- in the
//! page's order, each command as the page writes it, on a reader's computer
//! made as `tests/acceptance/manual.rs` makes it ([`Computer`]). Stage 2
//! runs what reads files alone (`tests/documented.rs`) and names these as
//! not run there.
//!
//! The reader starts at the repository's root, as every transcript of
//! `docs/` is written from: a copy of its `examples/` is what they find
//! there. `cp -r` and `cd` are done as a shell does them, and a `diff`
//! block -- an edit the reader makes to their files -- as `patch` does it,
//! with no fuzz: each line it keeps or takes away is the file's, at the line
//! its hunk names, or the page is wrong. Each `atomos`
//! command gets on its standard input what the page shows it asking: the
//! passphrase of the administrator key -- twice where `admin init` makes
//! it -- and, after it, the secret `vault set` asks for; a new recovery
//! key's words are typed back as a reader types them from the paper. Every
//! command's status and output are held to what the page shows, by the
//! reader of a transcript the manual's steps are held by. What each said is
//! printed under its command, for the run's record and the page's next
//! transcript -- but what a command that makes a recovery key said: its
//! words are of the run's project alone, and no log keeps them.

use std::path::{Path, PathBuf};

use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;

use super::manual::Computer;
use crate::common::manual::{Block, PASSPHRASE, STAGE_3, blocks_of, copied};
use crate::common::transcript::held;

/// The documentation beside the code, by the path ci/affected.py reads to
/// run this test again when one of its pages changes.
const DOCS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs");

/// The example projects a page's reader finds where they start.
const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");

/// What a reader of the documentation puts into the vault where a page has
/// them type a secret: no secret of anybody's, and never shown.
const SECRET: &str = "a secret a reader of the documentation types";

/// Every page of `docs/` with a block marked for stage 3, each followed in
/// the test's workspace emptied for it.
pub(crate) fn every_page_of_the_docs_followed() {
    let pages = docs_pages_with_steps();
    assert!(!pages.is_empty(), "no page of docs/ has a step for stage 3");
    for (page, blocks) in pages {
        let at = workspace();
        let wrong = steps_followed(&blocks, &at);
        assert!(
            wrong.is_empty(),
            "{}:\n{}",
            page.display(),
            wrong.join("\n")
        );
    }
}

/// Every page of `docs/` with a block marked for stage 3, and those blocks
/// in the page's order.
fn docs_pages_with_steps() -> Vec<(PathBuf, Vec<Block>)> {
    let mut found = Vec::new();
    let mut waiting = vec![PathBuf::from(DOCS)];
    while let Some(directory) = waiting.pop() {
        for entry in std::fs::read_dir(&directory).expect("a directory of pages") {
            let path = entry.expect("listed").path();
            if path.is_dir() {
                waiting.push(path);
            } else if path.extension().is_some_and(|ending| ending == "md") {
                let text = std::fs::read_to_string(&path).expect("a page is readable");
                let marked: Vec<Block> = blocks_of(&path, &text)
                    .into_iter()
                    .filter(marked_for_stage_3)
                    .collect();
                if !marked.is_empty() {
                    found.push((path, marked));
                }
            }
        }
    }
    found.sort_by(|(one, _), (other, _)| one.cmp(other));
    found
}

/// Whether the comment above `block` says stage 3 runs it.
fn marked_for_stage_3(block: &Block) -> bool {
    block
        .said_above
        .as_deref()
        .is_some_and(|said| said.starts_with(STAGE_3))
}

/// What the reader types to `atomos <arguments>`: the passphrase of their
/// administrator key where the command opens it -- twice to `admin init`,
/// which makes it -- and the secret after it to `vault set`.
fn typed_for(arguments: &[String]) -> String {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["admin", "init", ..] => format!("{PASSPHRASE}\n{PASSPHRASE}\n"),
        ["vault", "set", ..] => format!("{PASSPHRASE}\n{SECRET}\n"),
        ["admin" | "build" | "vault", ..] | ["key", "create" | "rotate", "recovery", ..] => {
            format!("{PASSPHRASE}\n")
        }
        _ => String::new(),
    }
}

#[test]
fn the_reader_types_their_passphrase_where_a_command_opens_their_key_and_a_secret_where_one_is_set()
{
    let words = |line: &str| -> Vec<String> { line.split(' ').map(str::to_owned).collect() };
    let twice = format!("{PASSPHRASE}\n{PASSPHRASE}\n");
    let once = format!("{PASSPHRASE}\n");
    let secret = format!("{PASSPHRASE}\n{SECRET}\n");
    for (line, typed) in [
        ("admin init ada --mail ada@example.org", twice.as_str()),
        ("key create recovery", once.as_str()),
        ("vault set pppoe-isp", secret.as_str()),
        ("build gw01 --output gw.efi", once.as_str()),
        ("validate", ""),
    ] {
        assert_eq!(typed_for(&words(line)), typed, "{line}");
    }
}

/// The blocks of one page, followed in `at` as their reader follows them:
/// what went other than the page says, a line each.
fn steps_followed(blocks: &[Block], at: &Path) -> Vec<String> {
    let computer = Computer::made(at);
    copied(Path::new(EXAMPLES), &computer.start.join("examples"));
    let mut reader = computer.start.clone();
    let mut wrong = Vec::new();
    for block in blocks {
        if block.language() == Some("diff") {
            if let Err(why) = edits_made(&block.text, &reader) {
                wrong.push(format!("{}: {why}", block.at));
                return wrong;
            }
            continue;
        }
        for shown in block.shown() {
            let Some((program, arguments)) = shown.command.split_first() else {
                continue;
            };
            let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
            match (program.as_str(), words.as_slice()) {
                ("cp", ["-r", from, to]) => copied(&reader.join(from), &reader.join(to)),
                ("cd", [into]) => {
                    let into = reader.join(into);
                    assert!(
                        into.is_dir(),
                        "{}: no directory {}",
                        block.at,
                        into.display()
                    );
                    reader = into;
                }
                ("atomos", _) => {
                    let mut run = computer
                        .atomos(&reader)
                        .args(arguments)
                        .stdin(typed_for(arguments))
                        .timeout(Timeout::Acceptance);
                    let recovery = crate::common::recovery::typing_back(&reader, &words);
                    let shown_whole = recovery.is_none();
                    if let Some(answering) = recovery {
                        run = run.answering(answering);
                    }
                    let ran = run
                        .output()
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    if shown_whole {
                        said_under(&shown.command, &ran.stdout);
                    }
                    let held = held(&block.at, &shown, &ran);
                    // What the page does next builds on this: followed no
                    // further, as the manual's steps are not.
                    if !held.is_empty() {
                        wrong.extend(held);
                        wrong.push(format!(
                            "{}: the page is followed no further than `{}`, which what comes \
                             after it builds on",
                            block.at,
                            shown.command.join(" ")
                        ));
                        return wrong;
                    }
                    continue;
                }
                _ => {
                    wrong.push(format!(
                        "{}: `{}` is no command stage 3 follows",
                        block.at,
                        shown.command.join(" ")
                    ));
                    continue;
                }
            }
            if !shown.output.is_empty() {
                wrong.push(format!(
                    "{}: `{}` prints nothing, and the page shows it printing",
                    block.at,
                    shown.command.join(" ")
                ));
            }
        }
    }
    wrong
}

/// What `command` said, printed under it for the run's record.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn said_under(command: &[String], said: &[u8]) {
    println!("$ {}\n{}", command.join(" "), String::from_utf8_lossy(said));
}

/// One hunk of a unified diff: where it starts in the file as it was, and
/// its lines, each with its mark -- ` ` kept, `-` taken away, `+` written.
struct Hunk {
    /// The first line it covers in the file as it was, from 1.
    from: usize,
    /// The lines it covers there.
    taken: usize,
    /// The lines it leaves there.
    left: usize,
    /// Its lines, each mark and text.
    lines: Vec<(char, String)>,
}

/// The edits of a unified diff, `text`, made to the files it names under
/// `reader`: each file's hunks in order, every line a hunk keeps or takes
/// away the file's own at its place.
fn edits_made(text: &str, reader: &Path) -> Result<(), String> {
    for (file, hunks) in diffed(text)? {
        let path = reader.join(&file);
        let was = std::fs::read_to_string(&path)
            .map_err(|error| format!("{}: {}", path.display(), atomos_error::said(&error)))?;
        let is = patched(&was, &hunks).map_err(|why| format!("{file}: {why}"))?;
        std::fs::write(&path, is)
            .map_err(|error| format!("{}: {}", path.display(), atomos_error::said(&error)))?;
    }
    Ok(())
}

/// The files a unified diff edits, each with its hunks.
fn diffed(text: &str) -> Result<Vec<(String, Vec<Hunk>)>, String> {
    let mut files: Vec<(String, Vec<Hunk>)> = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if let Some(old) = line.strip_prefix("--- ") {
            let new = lines
                .next()
                .and_then(|line| line.strip_prefix("+++ "))
                .ok_or_else(|| format!("`--- {old}` is not followed by its `+++` line"))?;
            if new != old {
                return Err(format!(
                    "`--- {old}` and `+++ {new}`: an edit names one file, the reader's"
                ));
            }
            files.push((old.to_owned(), Vec::new()));
        } else if let Some(header) = line.strip_prefix("@@ ") {
            let (from, taken, left) = header_of(header)?;
            let hunks = &mut files
                .last_mut()
                .ok_or_else(|| format!("`@@ {header}` names no file before it"))?
                .1;
            hunks.push(Hunk {
                from,
                taken,
                left,
                lines: Vec::new(),
            });
        } else {
            let hunk = files
                .last_mut()
                .and_then(|(_, hunks)| hunks.last_mut())
                .ok_or_else(|| format!("{line:?} is in no hunk"))?;
            let mut chars = line.chars();
            let mark = chars.next().unwrap_or(' ');
            if !matches!(mark, ' ' | '-' | '+') {
                return Err(format!(
                    "{line:?} is no line of a hunk: ` `, `-` or `+` first"
                ));
            }
            hunk.lines.push((mark, chars.as_str().to_owned()));
        }
    }
    if files.is_empty() {
        return Err("the diff names no file".to_owned());
    }
    Ok(files)
}

/// A hunk's header after its `@@ `, `-<from>,<taken> +<at>,<left> @@`:
/// where it starts, how many lines it covers, and how many it leaves.
fn header_of(header: &str) -> Result<(usize, usize, usize), String> {
    let wrong = || format!("`@@ {header}` is no hunk's header");
    let ranges = header.strip_suffix(" @@").ok_or_else(wrong)?;
    let (old, new) = ranges.split_once(' ').ok_or_else(wrong)?;
    let range = |range: Option<&str>| -> Result<(usize, usize), String> {
        let (start, count) = range
            .and_then(|range| range.split_once(','))
            .ok_or_else(wrong)?;
        Ok((
            start.parse().map_err(|_| wrong())?,
            count.parse().map_err(|_| wrong())?,
        ))
    };
    let (from, taken) = range(old.strip_prefix('-'))?;
    let (_, left) = range(new.strip_prefix('+'))?;
    Ok((from, taken, left))
}

/// `was` with `hunks` made to it, in order: refused where a line a hunk
/// keeps or takes away is not the file's at its place, or a hunk's lines
/// are not as many as its header says.
fn patched(was: &str, hunks: &[Hunk]) -> Result<String, String> {
    let lines: Vec<&str> = was.lines().collect();
    let mut is: Vec<String> = Vec::new();
    let mut next = 0;
    for hunk in hunks {
        // A hunk that takes nothing writes after its line, `-<line>,0`;
        // any other starts at its line.
        let start = if hunk.taken == 0 {
            hunk.from
        } else {
            hunk.from.saturating_sub(1)
        };
        if start < next {
            return Err(format!(
                "the hunk at line {} overlaps the one before it",
                hunk.from
            ));
        }
        is.extend(
            lines
                .get(next..start)
                .unwrap_or_default()
                .iter()
                .map(|line| (*line).to_owned()),
        );
        let mut at = start;
        let (mut taken, mut left) = (0, 0);
        for (mark, text) in &hunk.lines {
            if *mark != '+' {
                let theirs = lines.get(at).copied();
                if theirs != Some(text.as_str()) {
                    return Err(format!(
                        "line {} is {theirs:?}, and the page's edit has it {text:?}",
                        at + 1
                    ));
                }
                at += 1;
                taken += 1;
            }
            if *mark != '-' {
                is.push(text.clone());
                left += 1;
            }
        }
        if (taken, left) != (hunk.taken, hunk.left) {
            return Err(format!(
                "the hunk at line {} covers {taken} lines and leaves {left}, and its header \
                 says {} and {}",
                hunk.from, hunk.taken, hunk.left
            ));
        }
        next = at;
    }
    is.extend(
        lines
            .get(next..)
            .unwrap_or_default()
            .iter()
            .map(|line| (*line).to_owned()),
    );
    let mut text = is.join("\n");
    text.push('\n');
    Ok(text)
}

#[test]
fn a_page_s_edit_is_made_where_every_line_it_keeps_and_takes_away_is_the_file_s() {
    let was = "one\ntwo\nthree\nfour\n";
    let diff = |hunk: &str| format!("--- f\n+++ f\n{hunk}");
    let edit = |hunk: &str| {
        let (_, hunks) = diffed(&diff(hunk)).expect("a diff").remove(0);
        patched(was, &hunks)
    };
    assert_eq!(
        edit("@@ -2,2 +2,2 @@\n two\n-three\n+drei\n").as_deref(),
        Ok("one\ntwo\ndrei\nfour\n")
    );
    assert_eq!(
        edit("@@ -4,1 +4,2 @@\n four\n+five\n").as_deref(),
        Ok("one\ntwo\nthree\nfour\nfive\n")
    );
    assert_eq!(
        edit("@@ -4,0 +5,1 @@\n+five\n").as_deref(),
        Ok("one\ntwo\nthree\nfour\nfive\n")
    );
    assert_eq!(
        edit("@@ -1,2 +1,1 @@\n one\n-two\n@@ -4,1 +3,2 @@\n four\n+five\n").as_deref(),
        Ok("one\nthree\nfour\nfive\n")
    );
    // A line the file does not have where the page says, or a header that
    // counts other lines, is the page's mistake, and nothing is written.
    assert!(edit("@@ -2,1 +2,1 @@\n-three\n+drei\n").is_err());
    assert!(edit("@@ -2,2 +2,2 @@\n two\n-three\n").is_err());
    assert!(diffed("--- f\n+++ g\n").is_err());
    assert!(diffed("@@ -1,1 +1,1 @@\n").is_err());
    assert!(diffed("--- f\n+++ f\n@@ -1,1 +1,1 @@\n*one\n").is_err());
    assert!(diffed("--- f\n+++ f\n@@ -1 +1 @@\n one\n").is_err());
}
