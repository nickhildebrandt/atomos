// SPDX-License-Identifier: Apache-2.0

//! Git's unified difference read, `git diff --unified=0 --no-renames`:
//! each file it names with its path on either side and its hunks, which
//! the selection of tests by the functions they ran places in the old
//! side's functions and the new side's (roadmap M0.614).

use std::path::Path;

use crate::repository::{Error, Malformed, asked};

/// One file of a difference, as `git diff --unified=0 --no-renames`
/// answers it: its path on each side -- none on the side that does not
/// hold it (`/dev/null`) -- and its hunks, in order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sides {
    /// Its path on the old side.
    pub old: Option<String>,
    /// Its path on the new side.
    pub new: Option<String>,
    /// Its hunks.
    pub hunks: Vec<Hunk>,
}

/// A hunk `@@ -a,b +c,d @@`: the `b` lines from the old side's line `a`
/// it takes away, and the `d` lines from the new side's line `c` it puts
/// in their place. Where a side holds none, its start is the line after
/// which the other side's lines go: nought before the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hunk {
    /// The old side's first line, or the line it inserts after.
    pub old_start: usize,
    /// How many lines of the old side it takes away.
    pub old_count: usize,
    /// The new side's first line, or the line it takes away after.
    pub new_start: usize,
    /// How many lines of the new side it puts in.
    pub new_count: usize,
}

/// The files of `difference`, `git diff --unified=0 --no-renames`'s
/// answer, each with its two sides and its hunks: a hunk `@@ -a,b +c,d @@`
/// -- a count one where it is not said -- of the file whose `diff --git`
/// line and `--- ` and `+++ ` headers precede it. A file Git says no line
/// of -- one binary, one empty added or taken away, or a mode changed --
/// has its sides from its `diff --git` line, where both sides name one
/// path as they do without renames, and its `new file mode` or `deleted
/// file mode` line.
///
/// # Errors
///
/// A hunk before any file, or a header out of its form.
pub fn sides(difference: &[u8]) -> Result<Vec<Sides>, Malformed> {
    let mut files: Vec<Sides> = Vec::new();
    // A file's header runs from its `diff --git` line to its first hunk:
    // within a hunk, a line added that begins `++ ` reads `+++ `.
    let mut header = false;
    let malformed = |line: &str| Malformed::Difference(line.to_owned());
    for line in difference.split(|byte| *byte == b'\n') {
        let line = String::from_utf8_lossy(line);
        if let Some(paths) = line.strip_prefix("diff --git ") {
            header = true;
            // A rename's two paths are its headers' alone.
            let path = named_twice(paths);
            files.push(Sides {
                old: path.clone(),
                new: path,
                hunks: Vec::new(),
            });
        } else if header && line.starts_with("new file mode ") {
            let file = files.last_mut().ok_or_else(|| malformed(&line))?;
            file.old = None;
        } else if header && line.starts_with("deleted file mode ") {
            let file = files.last_mut().ok_or_else(|| malformed(&line))?;
            file.new = None;
        } else if let Some((side, path)) = header
            .then(|| {
                line.strip_prefix("--- ")
                    .map(|path| (false, path))
                    .or_else(|| line.strip_prefix("+++ ").map(|path| (true, path)))
            })
            .flatten()
        {
            let file = files.last_mut().ok_or_else(|| malformed(&line))?;
            let named = side_path(path, if side { "b/" } else { "a/" }, &line)?;
            if side {
                file.new = named;
            } else {
                file.old = named;
            }
        } else if let Some(hunk) = line.strip_prefix("@@ ") {
            header = false;
            let file = files.last_mut().ok_or_else(|| malformed(&line))?;
            let range = |sign: char| {
                let said = hunk
                    .split(' ')
                    .find_map(|part| part.strip_prefix(sign))
                    .ok_or_else(|| malformed(&line))?;
                let number = |text: &str| text.parse::<usize>().map_err(|_| malformed(&line));
                match said.split_once(',') {
                    Some((start, count)) => Ok((number(start)?, number(count)?)),
                    None => Ok((number(said)?, 1)),
                }
            };
            let (old_start, old_count) = range('-')?;
            let (new_start, new_count) = range('+')?;
            file.hunks.push(Hunk {
                old_start,
                old_count,
                new_start,
                new_count,
            });
        }
    }
    Ok(files)
}

/// The one path a `diff --git` line's `paths` name on both sides, `a/P
/// b/P`, each quoted as [`side_path`] reads it where Git quotes it; none
/// where the two differ, as a rename's do.
fn named_twice(paths: &str) -> Option<String> {
    if let Some(quoted) = paths.strip_prefix('"') {
        // The old side's name ends at its closing quote: the first quote
        // no backslash escapes.
        let mut escaped = false;
        let end = quoted.char_indices().find_map(|(at, character)| {
            let closing = character == '"' && !escaped;
            escaped = character == '\\' && !escaped;
            closing.then_some(at)
        })?;
        let old = crate::repository::unquoted(quoted.get(..=end)?)?;
        let rest = quoted.get(end + 1..)?.strip_prefix(' ')?;
        let new = side_path(rest, "b/", paths).ok()??;
        return (old.strip_prefix("a/")? == new).then_some(new);
    }
    // Unquoted, the two names are one: `a/` and the path, a space, `b/`
    // and the path again.
    let half = paths.len().checked_sub(5)? / 2;
    let path = paths.get(2..2 + half)?;
    (paths == format!("a/{path} b/{path}")).then(|| path.to_owned())
}

/// The path a side's header names after its `prefix` -- unquoted as Git
/// quotes a name with a quote, a backslash or a control character, its
/// tab gone where Git ends a name with a space in it by one -- or none
/// for `/dev/null`; [`Malformed::Difference`] of `line` where it is out of
/// that form.
fn side_path(said: &str, prefix: &str, line: &str) -> Result<Option<String>, Malformed> {
    let malformed = || Malformed::Difference(line.to_owned());
    let said = said.strip_suffix('\t').unwrap_or(said);
    let path = match said.strip_prefix('"') {
        Some(quoted) => crate::repository::unquoted(quoted).ok_or_else(malformed)?,
        None => said.to_owned(),
    };
    if path == "/dev/null" {
        return Ok(None);
    }
    path.strip_prefix(prefix)
        .map(|path| Some(path.to_owned()))
        .ok_or_else(malformed)
}

/// The files the commit `to` changes against the commit `from` in the
/// repository at `root`, each with its two sides and its hunks
/// ([`sides`]): a file moved is a change of both its paths, taken away
/// from one and added at the other.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn sided(root: &Path, from: &str, to: &str) -> Result<Vec<Sides>, Error> {
    let arguments = [
        "-c",
        "core.quotePath=false",
        "diff",
        "--no-color",
        "--no-ext-diff",
        // The sides' prefixes named, whatever a configuration says of them
        // (`diff.noprefix`, `diff.mnemonicPrefix`).
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--unified=0",
        "--no-renames",
        from,
        to,
        "--",
    ];
    sides_said(&asked(root, &arguments, None)?)
}

/// [`sides`] of Git's answer `said`, its malformation said as Git's.
///
/// # Errors
///
/// [`Error::Malformed`] where the answer is out of its form.
pub fn sides_said(said: &[u8]) -> Result<Vec<Sides>, Error> {
    sides(said).map_err(|source| Error::Malformed {
        asked: "git diff --unified=0".to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    //! The reader held to git-diff(1)'s unified format.

    /// Verifies: M0.614 (a change's lines on both sides, which
    /// the selection of tests by function places in the old side's
    /// functions and the new side's). Technique: partition over a file's
    /// kinds of change -- altered, added, taken away -- and a hunk's
    /// forms, its counts said or not and nought. Oracle: specification --
    /// git-diff(1)'s unified format, `@@ -a,b +c,d @@`.
    #[test]
    fn a_difference_s_files_are_read_with_both_sides_and_every_hunk() {
        let difference = b"diff --git a/crates/a/src/x.rs b/crates/a/src/x.rs\n\
            index 1..2 100644\n\
            --- a/crates/a/src/x.rs\n\
            +++ b/crates/a/src/x.rs\n\
            @@ -3,0 +4,2 @@ fn a() {\n\
            +++ a line that begins as a header\n\
            +b\n\
            @@ -9 +11 @@\n\
            -c\n\
            +d\n\
            diff --git a/crates/a/src/new.rs b/crates/a/src/new.rs\n\
            new file mode 100644\n\
            --- /dev/null\n\
            +++ b/crates/a/src/new.rs\n\
            @@ -0,0 +1,2 @@\n\
            +e\n\
            +f\n\
            diff --git a/crates/a/src/gone.rs b/crates/a/src/gone.rs\n\
            --- a/crates/a/src/gone.rs\n\
            +++ /dev/null\n\
            @@ -1 +0,0 @@\n\
            -g\n";
        let hunk = |old_start, old_count, new_start, new_count| super::Hunk {
            old_start,
            old_count,
            new_start,
            new_count,
        };
        let path = |path: &str| Some(path.to_owned());
        assert_eq!(
            super::sides(difference).expect("read"),
            [
                super::Sides {
                    old: path("crates/a/src/x.rs"),
                    new: path("crates/a/src/x.rs"),
                    hunks: vec![hunk(3, 0, 4, 2), hunk(9, 1, 11, 1)],
                },
                super::Sides {
                    old: None,
                    new: path("crates/a/src/new.rs"),
                    hunks: vec![hunk(0, 0, 1, 2)],
                },
                super::Sides {
                    old: path("crates/a/src/gone.rs"),
                    new: None,
                    hunks: vec![hunk(1, 1, 0, 0)],
                },
            ]
        );
        // An old side's header out of its form is refused as the new
        // side's is; and a hunk that puts lines into no file.
        assert!(super::sides(b"diff --git a/x b/x\n--- x\n").is_err());
        assert!(matches!(
            super::sides_said(b"@@ -1 +1 @@\n"),
            Err(crate::repository::Error::Malformed { .. })
        ));
        // A file Git says no line of is read from its `diff --git` line, its
        // name quoted or not; a rename's sides are its headers' alone.
        let headerless = b"diff --git a/fuzz/corpus/x/seed b/fuzz/corpus/x/seed\n\
            index 1..2 100644\n\
            Binary files a/fuzz/corpus/x/seed and b/fuzz/corpus/x/seed differ\n\
            diff --git a/crates/a/src/empty.rs b/crates/a/src/empty.rs\n\
            new file mode 100644\n\
            index 0..e 100644\n\
            diff --git a/crates/a/src/old.rs b/crates/a/src/old.rs\n\
            deleted file mode 100644\n\
            diff --git a/run b/run\n\
            old mode 100644\n\
            new mode 100755\n\
            diff --git \"a/a \\\"b\\\"\" \"b/a \\\"b\\\"\"\n\
            old mode 100644\n\
            new mode 100755\n\
            diff --git a/one b/two\n\
            similarity index 100%\n\
            rename from one\n\
            rename to two\n";
        let unchanged = |path: &str| super::Sides {
            old: Some(path.to_owned()),
            new: Some(path.to_owned()),
            hunks: Vec::new(),
        };
        assert_eq!(
            super::sides(headerless).expect("read"),
            [
                unchanged("fuzz/corpus/x/seed"),
                super::Sides {
                    old: None,
                    ..unchanged("crates/a/src/empty.rs")
                },
                super::Sides {
                    new: None,
                    ..unchanged("crates/a/src/old.rs")
                },
                unchanged("run"),
                unchanged("a \"b\""),
                super::Sides::default(),
            ]
        );
        assert!(
            crate::repository::hunks(b"diff --git a/x b/x\n+++ /dev/null\n@@ -0,0 +1 @@\n")
                .is_err()
        );
    }
}
