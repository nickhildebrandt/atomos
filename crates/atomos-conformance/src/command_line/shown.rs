// SPDX-License-Identifier: Apache-2.0

//! The command lines of a program a page or a help text shows, read as a
//! shell reads them, for a test to hold them to the grammar the program
//! reads with (CLI-071 of docs/cli/standard.md): the one reader of the
//! commands a page shows, whatever the program -- `atomos`'s in
//! atomos-cli's tests, `cargo xtask`'s in atomos-ci's.
//!
//! A line's words are a POSIX shell's (XCU 2.2, 2.3, 2.7): white space
//! between words, a quoted string one word, `\` taking the next character
//! as it is, `#` at a word's start beginning a comment; `;`, `&` and `|` end
//! one command and begin the next; a redirection (`>`, `2>&1`, `<`, `>>`)
//! and its target no word of the command's; a line ending in `\` goes on on
//! the next. Before the program, a prompt `$`, assignments (`NAME=value`),
//! `sudo` and `env` with their options are set aside. Nothing is expanded:
//! a page's command is read as it is typed.
//!
//! ```
//! use atomos_conformance::command_line::shown::{Shown, shown_on_page};
//!
//! let page = "Run `cargo xtask check` first.\n\n```sh\n$ cargo xtask fold merge a.tsv\n```\n";
//! let words = |line: &str| -> Vec<String> { line.split(' ').map(str::to_owned).collect() };
//! assert_eq!(
//!     shown_on_page("README.md", page, &["cargo", "xtask"]),
//!     [
//!         Shown { at: "README.md:4".to_owned(), words: words("cargo xtask fold merge a.tsv"), whole: true },
//!         Shown { at: "README.md:1".to_owned(), words: words("cargo xtask check"), whole: false },
//!     ]
//! );
//! ```

use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};

/// One command of a program a page shows, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// Where: the page and the line, or the command whose help it is.
    pub at: String,
    /// Its words, the program's first, as the program is named.
    pub words: Vec<String>,
    /// Whether it is typed whole, or a sentence's name of a command, which
    /// may leave out what the command requires.
    pub whole: bool,
}

/// What a lexer of one line is in the middle of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Within {
    /// Between or inside words.
    Plain,
    /// Inside `'...'`.
    Single,
    /// Inside `"..."`.
    Double,
}

/// The commands of a line being read, and the word it is in the middle of.
#[derive(Debug, Default)]
struct Read {
    /// The commands ended.
    commands: Vec<Vec<String>>,
    /// The words of the command being read.
    words: Vec<String>,
    /// The word being read, where one has begun.
    word: Option<String>,
    /// Whether the next word is a redirection's target.
    redirected: bool,
}

impl Read {
    /// The word being read ended: the command's, or a redirection's target
    /// set aside.
    fn word_ended(&mut self) {
        if let Some(word) = self.word.take() {
            if self.redirected {
                self.redirected = false;
            } else {
                self.words.push(word);
            }
        }
    }

    /// The command being read ended, where it has words; a redirection
    /// without its target ends with it.
    fn command_ended(&mut self) {
        self.word_ended();
        self.redirected = false;
        if !self.words.is_empty() {
            self.commands.push(std::mem::take(&mut self.words));
        }
    }
}

/// The commands of `line`, each as its words: quotes and escapes taken
/// away, a comment and the redirections left out, each command of `a; b &&
/// c | d` apart.
#[must_use]
pub fn commands_of(line: &str) -> Vec<Vec<String>> {
    let mut read = Read::default();
    let mut within = Within::Plain;
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        match (within, character) {
            (Within::Single, '\'') | (Within::Double, '"') => within = Within::Plain,
            (Within::Double, '\\')
                if characters
                    .peek()
                    .is_some_and(|next| matches!(next, '"' | '\\' | '$' | '`')) =>
            {
                read.word.get_or_insert_default().extend(characters.next());
            }
            (Within::Plain, '\'') => {
                within = Within::Single;
                read.word.get_or_insert_default();
            }
            (Within::Plain, '"') => {
                within = Within::Double;
                read.word.get_or_insert_default();
            }
            (Within::Plain, '\\') => read.word.get_or_insert_default().extend(characters.next()),
            (Within::Plain, '#') if read.word.is_none() => break,
            (Within::Plain, ';' | '&' | '|') => read.command_ended(),
            (Within::Plain, '<' | '>') => {
                // A number right before the operator is the descriptor it
                // redirects, no word; the operator's own characters follow.
                if read.word.as_deref().is_some_and(|word| {
                    !word.is_empty() && word.chars().all(|digit| digit.is_ascii_digit())
                }) {
                    read.word = None;
                }
                read.word_ended();
                while characters.next_if(|next| "<>&|".contains(*next)).is_some() {}
                read.redirected = true;
            }
            (Within::Plain, blank) if blank.is_whitespace() => read.word_ended(),
            // Inside quotes, or a word's own character.
            _ => read.word.get_or_insert_default().push(character),
        }
    }
    read.command_ended();
    read.commands
}

/// The lines of `text` a shell runs, each with the line it begins on,
/// counted from the first: a line ending in `\` joined to the next. Where
/// `prompted`, only the lines a prompt `$ ` begins, its continuations
/// joined, the prompt taken away -- a transcript's commands, not what they
/// print.
#[must_use]
pub fn lines_run(text: &str, prompted: bool) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut current: Option<(usize, String)> = None;
    for (offset, line) in text.lines().enumerate() {
        let line = match current.take() {
            Some((begins, mut joined)) => {
                joined.push_str(line.trim());
                Some((begins, joined))
            }
            None if prompted => line
                .trim_start()
                .strip_prefix("$ ")
                .map(|command| (offset, command.trim().to_owned())),
            None => Some((offset, line.trim().to_owned())),
        };
        let Some((begins, mut joined)) = line else {
            continue;
        };
        if let Some(continued) = joined.strip_suffix('\\') {
            joined = format!("{} ", continued.trim_end());
            current = Some((begins, joined));
        } else {
            found.push((begins, joined));
        }
    }
    found.extend(current);
    found
}

/// The options of `sudo` and `env` that take a value as the next word:
/// `sudo -u root`, `env -u NAME`, `env -C DIRECTORY`.
const VALUED: &[&str] = &[
    "-C", "-D", "-g", "-h", "-p", "-R", "-r", "-T", "-t", "-U", "-u",
];

/// Whether `word` assigns a variable for the command: `NAME=value`.
fn assigns(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
            && name
                .chars()
                .all(|letter| letter.is_ascii_alphanumeric() || letter == '_')
    })
}

/// Whether `words` begin with `program`'s words: each the same word, or,
/// for a program of one word, a path ending in `/<word>` too.
fn begins_with(words: &[String], program: &[&str]) -> bool {
    match program {
        [one] => words
            .first()
            .is_some_and(|first| first == one || first.ends_with(&format!("/{one}"))),
        _ => {
            words.len() >= program.len()
                && words
                    .iter()
                    .zip(program)
                    .all(|(word, expected)| word == expected)
        }
    }
}

/// The words of a command from its program on, where it is `program`'s --
/// a program of one word (`["atomos"]`), which a path ending in `/atomos`
/// names too, or of several (`["cargo", "xtask"]`): a prompt `$`,
/// assignments, and `sudo` or `env` with their options set aside before it,
/// the program said as `program` says it.
#[must_use]
pub fn program_words(words: &[String], program: &[&str]) -> Option<Vec<String>> {
    if program.is_empty() {
        return None;
    }
    let mut rest = words;
    loop {
        rest = match rest {
            [option, _, after @ ..] if VALUED.contains(&option.as_str()) => after,
            [first, after @ ..]
                if matches!(first.as_str(), "$" | "sudo" | "env")
                    || first.starts_with('-')
                    || assigns(first) =>
            {
                after
            }
            _ => break,
        };
    }
    let arguments = rest.get(program.len()..)?;
    begins_with(rest, program).then(|| {
        program
            .iter()
            .map(|word| (*word).to_owned())
            .chain(arguments.iter().cloned())
            .collect()
    })
}

/// Every command of `program` that `text` shows, each at `at` and the line
/// it begins on (`at:<line>`, from `first`), typed whole: where `prompted`,
/// a transcript's.
#[must_use]
pub fn shown_in(
    text: &str,
    at: &str,
    first: usize,
    prompted: bool,
    program: &[&str],
) -> Vec<Shown> {
    lines_run(text, prompted)
        .into_iter()
        .flat_map(|(offset, line)| {
            commands_of(&line)
                .into_iter()
                .filter_map(|words| program_words(&words, program))
                .map(move |words| Shown {
                    at: format!("{at}:{}", first + offset),
                    words,
                    whole: true,
                })
        })
        .collect()
}

/// The extensions of `CommonMark` mdBook renders a page with, which change
/// where a block or a code span is -- a table's cell, a footnote, a list of
/// definitions -- and a page's front matter, which no block of it is.
fn options() -> Options {
    Options::ENABLE_TABLES
        | Options::ENABLE_FOOTNOTES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_HEADING_ATTRIBUTES
        | Options::ENABLE_SMART_PUNCTUATION
        | Options::ENABLE_DEFINITION_LIST
        | Options::ENABLE_GFM
        | Options::ENABLE_YAML_STYLE_METADATA_BLOCKS
}

/// The line, from one, of `text` that `at`, a byte of it, is on.
fn line_at(text: &str, at: usize) -> usize {
    text.as_bytes()
        .iter()
        .take(at)
        .filter(|byte| **byte == b'\n')
        .count()
        + 1
}

/// A code block being read: the line its first text is on, and its text.
#[derive(Debug, Default)]
struct Block {
    /// The page's line its text begins on, once it has text.
    begins: Option<usize>,
    /// What it holds, as `CommonMark` reads it: a list item's or a quote's
    /// indentation gone.
    text: String,
}

/// Every command of `program` that `text`, the Markdown page `page`, shows,
/// read as `CommonMark` reads the page: each command of its blocks typed
/// whole ([`shown_in_blocks`]), in the page's order, then each its prose
/// names ([`named_in_prose`]).
#[must_use]
pub fn shown_on_page(page: &str, text: &str, program: &[&str]) -> Vec<Shown> {
    let mut found = shown_in_blocks(page, text, program);
    found.extend(named_in_prose(page, text, program));
    found
}

/// Every command of `program` of a block of `text`, the Markdown page
/// `page`: a line of a fenced or indented code block, read as a shell reads
/// it, whose program is `program` (or, for a program of one word, a path
/// ending in `/<word>`) -- typed whole, at the page's line it is on:
/// `--help` and `--version` answer, and nothing else may be refused.
#[must_use]
pub fn shown_in_blocks(page: &str, text: &str, program: &[&str]) -> Vec<Shown> {
    let mut typed = Vec::new();
    let mut block: Option<Block> = None;
    for (event, range) in Parser::new_ext(text, options()).into_offset_iter() {
        match event {
            Event::Start(Tag::CodeBlock(_)) => block = Some(Block::default()),
            Event::Text(said) => {
                if let Some(block) = block.as_mut() {
                    block
                        .begins
                        .get_or_insert_with(|| line_at(text, range.start));
                    block.text.push_str(&said);
                }
            }
            Event::End(TagEnd::CodeBlock) => {
                if let Some(Block {
                    begins: Some(begins),
                    text: held,
                }) = block.take()
                {
                    typed.extend(shown_in(&held, page, begins, false, program));
                }
            }
            _ => {}
        }
    }
    typed
}

/// Whether a word of a sentence's code stands for a value the reader
/// writes rather than being one: a placeholder, a list to fill in, an
/// ellipsis; or is a value, quoted, which may go on past its blanks
/// (`--because "the owner's computer was stolen"`).
fn stands_for(word: &str) -> bool {
    word.contains(['<', '>', '[', ']', '{', '}'])
        || word.contains("...")
        || word.starts_with(['"', '\''])
}

/// Every command of `program` the prose of `text`, the Markdown page
/// `page`, names: an inline code span whose words begin with `program`'s
/// and go on, if they go on, with a command's word -- one that begins with
/// a small letter or a hyphen; `atomos Setup` and `atomos Desktop` are
/// names of the product -- each a name of a command up to its first word
/// that stands for a value (`atomos status <item>`), an option whose value
/// it is kept without it (`--machine <name>`, `--machine=<name>`): the
/// grammar takes its words and every option it shows, and it may leave out
/// what the command requires, as a sentence naming `atomos publish` does,
/// and the value of the option it ends with.
#[must_use]
pub fn named_in_prose(page: &str, text: &str, program: &[&str]) -> Vec<Shown> {
    let mut found = Vec::new();
    let mut inside = false;
    for (event, range) in Parser::new_ext(text, options()).into_offset_iter() {
        match event {
            Event::Start(Tag::CodeBlock(_)) => inside = true,
            Event::End(TagEnd::CodeBlock) => inside = false,
            Event::Code(span) if !inside && !program.is_empty() => {
                let mut words: Vec<String> = Vec::new();
                for word in span.split_whitespace() {
                    if !stands_for(word) {
                        words.push(word.to_owned());
                        continue;
                    }
                    // `--machine=<name>`: the option, its value left out.
                    if let Some((option, _)) = word.split_once('=')
                        && option.starts_with('-')
                        && !stands_for(option)
                    {
                        words.push(option.to_owned());
                    }
                    break;
                }
                let command = begins_with(&words, program)
                    && words.get(program.len()).is_none_or(|word| {
                        word.starts_with(|first: char| first.is_ascii_lowercase() || first == '-')
                    });
                if command {
                    found.push(Shown {
                        at: format!("{page}:{}", line_at(text, range.start)),
                        words,
                        whole: false,
                    });
                }
            }
            _ => {}
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::{Shown, commands_of, lines_run, program_words, shown_in, shown_on_page};

    /// The commands `commands`, each its words, owned.
    fn own(commands: &[&[&str]]) -> Vec<Vec<String>> {
        commands
            .iter()
            .map(|command| command.iter().map(|word| (*word).to_owned()).collect())
            .collect()
    }

    /// The words of `line`, split at its blanks.
    fn words(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    /// Verifies: CLI-071. Technique: partition over the shell's quoting
    /// (XCU 2.2): plain words, single and double quotes, escapes inside and
    /// outside them, a comment, the separators, the redirections, and a
    /// quote left open. Oracle: the words POSIX's shell would hand the
    /// program.
    #[test]
    fn a_command_line_is_read_as_a_shell_reads_it() {
        for (line, said) in [
            ("atomos build  gw", own(&[&["atomos", "build", "gw"]])),
            (
                "atomos approve --because \"ada's laptop was wiped\"",
                own(&[&["atomos", "approve", "--because", "ada's laptop was wiped"]]),
            ),
            (
                "atomos x 'a \\ \"b\"' c",
                own(&[&["atomos", "x", "a \\ \"b\"", "c"]]),
            ),
            (
                "atomos x \"a \\\" \\$ \\q\"",
                own(&[&["atomos", "x", "a \" $ \\q"]]),
            ),
            ("atomos x a\\ b \"\"", own(&[&["atomos", "x", "a b", ""]])),
            ("atomos x # a comment", own(&[&["atomos", "x"]])),
            ("atomos x a#b", own(&[&["atomos", "x", "a#b"]])),
            (
                "cd x && atomos build | tee log; ls",
                own(&[&["cd", "x"], &["atomos", "build"], &["tee", "log"], &["ls"]]),
            ),
            ("atomos x 'open", own(&[&["atomos", "x", "open"]])),
            ("atomos build >log 2>&1", own(&[&["atomos", "build"]])),
            ("atomos build 2> err < in", own(&[&["atomos", "build"]])),
            ("atomos scan x>>out", own(&[&["atomos", "scan", "x"]])),
            ("atomos build &> log", own(&[&["atomos", "build"]])),
            ("atomos x '>' \\>", own(&[&["atomos", "x", ">", ">"]])),
            ("atomos x \"\">out", own(&[&["atomos", "x", ""]])),
            (
                "atomos x >; atomos y",
                own(&[&["atomos", "x"], &["atomos", "y"]]),
            ),
            ("", own(&[])),
        ] {
            assert_eq!(commands_of(line), said, "{line}");
        }
    }

    /// Verifies: CLI-071, M3.221. Technique: partition over what stands
    /// before a program (XCU 2.9.1) -- a prompt, assignments, `sudo` and
    /// `env` with options that take a value and options that take none --
    /// and over the program -- one word, its path, several words, a word
    /// that only begins like the program's, another program. Oracle: the
    /// program a shell runs and the words it hands it.
    #[test]
    fn a_command_s_program_is_found_past_its_prompt_assignments_and_wrappers() {
        let found = |line: &str, program: &[&str]| {
            commands_of(line)
                .into_iter()
                .next()
                .and_then(|words| program_words(&words, program))
        };
        let atomos = ["atomos"];
        for (line, said) in [
            ("atomos build", Some(words("atomos build"))),
            ("/usr/bin/atomos build", Some(words("atomos build"))),
            ("$ atomos build", Some(words("atomos build"))),
            (
                "ATOMOS_CACHE_SIZE=1GiB _A1=x atomos build",
                Some(words("atomos build")),
            ),
            (
                "sudo -E atomos install -n",
                Some(words("atomos install -n")),
            ),
            ("sudo -u root atomos doctor", Some(words("atomos doctor"))),
            (
                "env -C /tmp A=1 atomos validate",
                Some(words("atomos validate")),
            ),
            ("atomos", Some(words("atomos"))),
            ("sudo ls atomos", None),
            ("A=1 ls", None),
            ("=x atomos", None),
            ("1A=x atomos", None),
            ("A-B=x atomos", None),
            ("atomosx build", None),
            ("sudo", None),
        ] {
            assert_eq!(found(line, &atomos), said, "{line}");
        }
        let xtask = ["cargo", "xtask"];
        for (line, said) in [
            ("cargo xtask check", Some(words("cargo xtask check"))),
            ("$ cargo xtask", Some(words("cargo xtask"))),
            (
                "CARGO_TARGET_DIR=t cargo xtask fold merge a.tsv",
                Some(words("cargo xtask fold merge a.tsv")),
            ),
            ("cargo test -p atomos-ci", None),
            ("cargo xtask-other check", None),
            ("cargo", None),
            ("/usr/bin/cargo xtask check", None),
            ("xtask cargo", None),
        ] {
            assert_eq!(found(line, &xtask), said, "{line}");
        }
        assert_eq!(found("atomos build", &[]), None, "no program, no command");
    }

    /// Verifies: CLI-071. Technique: partition -- a prompted line, its
    /// continuation, an output line, an indented prompt; and a block
    /// without prompts, its last line continued past its end. Oracle: what
    /// a reader types, the prompt not among it, each at the line it begins
    /// on.
    #[test]
    fn a_transcript_s_commands_are_its_prompted_lines_and_a_script_s_every_line() {
        let block = "$ atomos build \\\n    --fresh\natomos 0.1.0\n  $ atomos validate\n";
        assert_eq!(
            lines_run(block, true),
            [
                (0, "atomos build --fresh".to_owned()),
                (3, "atomos validate".to_owned()),
            ]
        );
        assert_eq!(
            lines_run("atomos build\nls \\", false),
            [(0, "atomos build".to_owned()), (1, "ls ".to_owned())]
        );
        let shown = shown_in(block, "docs/x.md", 7, true, &["atomos"]);
        let at: Vec<&str> = shown.iter().map(|one| one.at.as_str()).collect();
        assert_eq!(at, ["docs/x.md:7", "docs/x.md:10"]);
        assert!(shown.iter().all(|one| one.whole));
        assert_eq!(
            shown_in(
                "$ sudo atomos frobnicate\n",
                "docs/y.md",
                1,
                true,
                &["atomos"]
            ),
            [Shown {
                at: "docs/y.md:1".to_owned(),
                words: words("atomos frobnicate"),
                whole: true,
            }]
        );
    }

    /// Verifies: CLI-071. Technique: partition over where a page shows a
    /// command -- a fenced block's line with a wrapper, a comment and a
    /// continuation, a path to the program, a prompted line, a code span in
    /// the prose, and a span and a line of another program. Oracle: the
    /// commands a reader of the page types or is named, each at the page's
    /// line it begins on, the blocks' first.
    #[test]
    fn a_command_is_read_from_blocks_and_prose_alike() {
        let text = "# A\n\nRun `atomos publish` or `atomos --nonsense`, not `ls`.\n\n\
                    ```sh\nmkdir x && cd x\nsudo atomos init --administrator ada # a comment\n\
                    target/release/atomos \\\n    --version\n$ atomos build | tee log\n```\n";
        assert_eq!(
            shown_on_page("README.md", text, &["atomos"]),
            [
                Shown {
                    at: "README.md:7".to_owned(),
                    words: words("atomos init --administrator ada"),
                    whole: true,
                },
                Shown {
                    at: "README.md:8".to_owned(),
                    words: words("atomos --version"),
                    whole: true,
                },
                Shown {
                    at: "README.md:10".to_owned(),
                    words: words("atomos build"),
                    whole: true,
                },
                Shown {
                    at: "README.md:3".to_owned(),
                    words: words("atomos publish"),
                    whole: false,
                },
                Shown {
                    at: "README.md:3".to_owned(),
                    words: words("atomos --nonsense"),
                    whole: false,
                },
            ]
        );
    }

    /// Verifies: CLI-071, M3.221. Technique: partition over a program of
    /// two words and where a page shows it -- an indented block, a fenced
    /// block in a list item, a span, a page's front matter -- and over the
    /// lines of other programs beside it: `cargo test`, `cargo
    /// xtask-other`, and an empty block. Oracle: the `cargo xtask` commands
    /// a reader of the page types or is named, each at the page's line, and
    /// no other.
    #[test]
    fn a_program_of_two_words_is_found_in_blocks_and_prose_and_no_other() {
        let text = "---\nlisting: x\n---\n\n# Tasks\n\n\
                    Run `cargo xtask check`, not `cargo test` or `cargo xtask-other`.\n\n    \
                    cargo xtask fold merge a.tsv\n    cargo test -p x\n\n\
                    - a step:\n\n  ```console\n  $ cargo xtask-other x\n  $ cargo xtask bless\n  \
                    ```\n";
        assert_eq!(
            shown_on_page("docs/tasks.md", text, &["cargo", "xtask"]),
            [
                Shown {
                    at: "docs/tasks.md:9".to_owned(),
                    words: words("cargo xtask fold merge a.tsv"),
                    whole: true,
                },
                Shown {
                    at: "docs/tasks.md:16".to_owned(),
                    words: words("cargo xtask bless"),
                    whole: true,
                },
                Shown {
                    at: "docs/tasks.md:7".to_owned(),
                    words: words("cargo xtask check"),
                    whole: false,
                },
            ]
        );
        assert_eq!(
            shown_on_page("x.md", "`atomos build`\n", &[]),
            Vec::<Shown>::new()
        );
        // A block of no line shows no command.
        assert_eq!(
            shown_on_page("x.md", "```sh\n```\n", &["atomos"]),
            Vec::<Shown>::new()
        );
    }
}
