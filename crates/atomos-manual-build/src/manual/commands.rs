// SPDX-License-Identifier: Apache-2.0

//! The command reference: a page for `atomos` and for every command and
//! command of a command, rendered from the grammar the program parses with
//! (`atomos_cli::command_line::command`, its commands for people as
//! `atomos_cli::command_line::documented` lists them) -- its synopsis, what
//! it does, its arguments and options with their values and defaults, its
//! commands, its examples (`atomos_cli::examples`), and where to read on.
//! The commands that are not for people, hidden from `--help`, have none.
//!
//! The help is the program's: what a page says, `atomos <command> --help`
//! says, in the same words. And [`missing`] holds the pages to the grammar:
//! every command a page, every option on its page. atomos has no manual
//! pages: the manual and `--help` are its help (D-20261227-1912-7).
//!
//! A written page links a command's page by naming the command as code,
//! `atomos build`: the build makes it a link ([`linked`]), as a page's own
//! sources cannot name a page only the build makes.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use atomos_cli::command_line::{documented, page_name};
use clap::{Arg, Command};
use mdbook_markdown::pulldown_cmark::{Event, Tag, TagEnd};
use mdbook_markdown::{MarkdownOptions, new_cmark_parser};

/// A page generated, its title and its Markdown, and where the sidebar
/// nests it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Generated {
    /// What the sidebar calls it: `atomos vault set`.
    pub(super) title: String,
    /// The page.
    pub(super) content: String,
    /// The path of the generated page it is nested under, as the grammar
    /// nests its command: `atomos vault set` under `atomos vault`. None
    /// for a page directly under the chapter it is generated for.
    pub(super) under: Option<String>,
}

/// The path of a command's page in the book.
fn path(words: &[String]) -> String {
    format!("reference/commands/{}.md", page_name(words))
}

/// Every command's page, by its path in the book: `atomos` and each of its
/// commands directly under the chapter, side by side as a reader looks
/// them up, and each command of a command nested under that command.
pub(super) fn pages(grammar: &Command) -> BTreeMap<String, Generated> {
    documented(grammar)
        .iter()
        .map(|(words, command)| {
            (
                path(words),
                Generated {
                    title: words.join(" "),
                    content: page(words, command),
                    under: (words.len() > 2).then(|| path(&words[..words.len() - 1])),
                },
            )
        })
        .collect()
}

/// Every command that has a page, by its words, `["atomos", "vault",
/// "set"]`: the page's path in the book.
pub(super) fn named(grammar: &Command) -> BTreeMap<Vec<String>, String> {
    documented(grammar)
        .into_iter()
        .map(|(words, _)| {
            let at = path(&words);
            (words, at)
        })
        .collect()
}

/// `content`, the written page at `at` in the book, with every command it
/// writes as code -- `atomos build`, `atomos validate gw --expectations`
/// -- made a link to the page of the longest command of `commands` its
/// words begin with; and a fault for each that names no command: its
/// longest command has commands of its own, and the next word is none of
/// them, an option (`-`) or a placeholder (`<`) -- a word mistyped, or a
/// command renamed since the page was written. Code in a link, an image
/// or a heading is left as it is, and so are `atomos` alone, the program's
/// name, and `atomos` before a word in capitals, a name of its parts --
/// `atomos Setup`, `atomos Desktop` -- as no command is written so.
pub(super) fn linked(
    at: &Path,
    content: &str,
    commands: &BTreeMap<Vec<String>, String>,
) -> (String, Vec<String>) {
    let up = "../".repeat(
        at.parent()
            .map_or(0, |directory| directory.components().count()),
    );
    let mut within = 0_usize;
    let mut spans = Vec::new();
    let mut faults = Vec::new();
    for (event, range) in new_cmark_parser(content, &MarkdownOptions::default()).into_offset_iter()
    {
        match event {
            Event::Start(Tag::Link { .. } | Tag::Image { .. } | Tag::Heading { .. }) => within += 1,
            Event::End(TagEnd::Link | TagEnd::Image | TagEnd::Heading(_)) => {
                within = within.saturating_sub(1);
            }
            Event::Code(code) if within == 0 => {
                let words: Vec<String> = code.split_whitespace().map(str::to_owned).collect();
                let Some((length, page)) = (1..=words.len())
                    .rev()
                    .find_map(|length| commands.get(&words[..length]).map(|page| (length, page)))
                else {
                    continue;
                };
                if words.len() == 1 {
                    continue;
                }
                let next = &words[length..];
                if length == 1 && next[0].starts_with(char::is_uppercase) {
                    continue;
                }
                let unknown = next.first().is_some_and(|word| {
                    !word.starts_with(['-', '<'])
                        && commands.keys().any(|named| {
                            named.len() > length && named.starts_with(&words[..length])
                        })
                });
                if unknown {
                    faults.push(format!(
                        "{}: `{code}` names no command: `{}` has no command `{}`; a page \
                         names the commands `atomos --help` lists",
                        at.display(),
                        words[..length].join(" "),
                        next[0]
                    ));
                } else {
                    spans.push((range, format!("{up}{page}")));
                }
            }
            _ => {}
        }
    }
    let mut made = content.to_owned();
    for (range, page) in spans.into_iter().rev() {
        let written = &content[range.clone()];
        made.replace_range(range, &format!("[{written}]({page})"));
    }
    (made, faults)
}

/// The arguments and options a page lists: all but the hidden ones and
/// clap's own `--help` and `--version`.
pub(super) fn listed(command: &Command) -> impl Iterator<Item = &Arg> {
    command.get_arguments().filter(|argument| {
        !argument.is_hide_set() && !matches!(argument.get_id().as_str(), "help" | "version")
    })
}

/// One command's page.
fn page(words: &[String], command: &Command) -> String {
    // The title is the command, written as code as everywhere a command is.
    let mut page = format!("# `{}`\n\n", words.join(" "));
    if let Some(about) = command.get_about() {
        let _ = writeln!(page, "{}\n", escaped(&about.to_string()));
    }
    let usage = command.clone().render_usage().to_string();
    let usage = usage.strip_prefix("Usage: ").unwrap_or(&usage);
    let _ = writeln!(page, "## Synopsis\n\n```text\n{usage}\n```\n");
    if let Some(long) = command.get_long_about() {
        let _ = writeln!(page, "## Description\n\n{}\n", escaped(&long.to_string()));
    }

    let (positionals, options): (Vec<&Arg>, Vec<&Arg>) =
        listed(command).partition(|argument| argument.is_positional());
    for (heading, arguments) in [("Arguments", positionals), ("Options", options)] {
        if arguments.is_empty() {
            continue;
        }
        let _ = writeln!(page, "## {heading}\n");
        for argument in arguments {
            let _ = writeln!(page, "{}", entry(argument));
        }
    }

    let subcommands: Vec<&Command> = command
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set())
        .collect();
    if !subcommands.is_empty() {
        let _ = writeln!(page, "## Commands\n");
        for sub in subcommands {
            let mut deeper = words.to_vec();
            deeper.push(sub.get_name().to_owned());
            let about = sub
                .get_about()
                .map_or_default(|about| escaped(&about.to_string()));
            let _ = writeln!(
                page,
                "[`{}`]({}.md)\n: {about}\n",
                deeper.join(" "),
                page_name(&deeper)
            );
        }
    }

    let examples = atomos_cli::examples::of(words);
    if !examples.is_empty() {
        let _ = writeln!(page, "## Examples\n");
        for example in examples {
            let _ = writeln!(
                page,
                "{}\n\n```text\n$ {}\n```\n",
                escaped(example.does),
                example.line
            );
        }
    }

    if words.len() > 1 {
        let parent = &words[..words.len() - 1];
        let _ = writeln!(page, "## See also\n");
        let _ = writeln!(page, "- [`{}`]({}.md)", parent.join(" "), page_name(parent));
    }
    page
}

/// An argument's entry: how it is written, then what it is, its values and
/// its default.
fn entry(argument: &Arg) -> String {
    let mut written = Vec::new();
    if let Some(short) = argument.get_short() {
        written.push(format!("`-{short}`"));
    }
    if let Some(long) = argument.get_long() {
        written.push(format!("`--{long}`"));
    }
    let value = argument.get_value_names().map_or_else(
        || format!("<{}>", argument.get_id().as_str().to_uppercase()),
        |names| {
            names
                .iter()
                .map(|name| format!("<{name}>"))
                .collect::<Vec<_>>()
                .join(" ")
        },
    );
    let takes_value = argument.get_action().takes_values();
    // A value taken in the option's own word alone (`--yes[=NAME]`) is
    // written as the help writes it, never as one required.
    let in_its_word = argument.is_require_equals_set()
        && argument
            .get_num_args()
            .is_some_and(|taken| taken.min_values() == 0);
    let shown = if argument.is_positional() {
        format!("`{value}`")
    } else if takes_value && in_its_word {
        format!("{} `[={value}]`", written.join(", "))
    } else if takes_value {
        format!("{} `{value}`", written.join(", "))
    } else {
        written.join(", ")
    };
    let help = argument
        .get_long_help()
        .or_else(|| argument.get_help())
        .map_or_default(|help| escaped(&help.to_string()));
    let mut entry = format!("{shown}\n: {}", indented(&help));
    let values: Vec<String> = argument
        .get_possible_values()
        .iter()
        .filter(|value| !value.is_hide_set())
        .map(|value| match value.get_help() {
            Some(help) => format!("`{}` ({})", value.get_name(), escaped(&help.to_string())),
            None => format!("`{}`", value.get_name()),
        })
        .collect();
    if !values.is_empty() && takes_value {
        let _ = write!(entry, "\n\n  One of: {}.", values.join(", "));
    }
    let defaults: Vec<String> = argument
        .get_default_values()
        .iter()
        .map(|value| format!("`{}`", value.to_string_lossy()))
        .collect();
    if !defaults.is_empty() && takes_value {
        let _ = write!(entry, "\n\n  Default: {}.", defaults.join(", "));
    }
    if argument.is_global_set() {
        let _ = write!(entry, "\n\n  Taken by every command.");
    }
    entry.push('\n');
    entry
}

/// A definition's text, every paragraph after the first indented so that it
/// stays the definition's.
fn indented(text: &str) -> String {
    text.replace("\n\n", "\n\n  ")
}

/// The program's help made safe for Markdown: outside its code spans, the
/// characters Markdown would read as markup -- a placeholder `<entry>` as a
/// tag, an asterisk as emphasis, brackets as a link -- written as text.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_code = false;
    for character in text.chars() {
        if character == '`' {
            in_code = !in_code;
            out.push(character);
            continue;
        }
        if in_code {
            out.push(character);
            continue;
        }
        match character {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '*' | '[' | ']' | '\\' | '_' => {
                out.push('\\');
                out.push(character);
            }
            other => out.push(other),
        }
    }
    out
}

/// What the generated reference leaves out of the grammar: a command with
/// no page, an option or an argument missing from its page -- a line each.
pub(super) fn missing(grammar: &Command, pages: &BTreeMap<String, Generated>) -> Vec<String> {
    let mut found = Vec::new();
    for (words, command) in documented(grammar) {
        let name = page_name(&words);
        let Some(page) = pages.get(&format!("reference/commands/{name}.md")) else {
            found.push(format!(
                "`{}` has no page in the command reference",
                words.join(" ")
            ));
            continue;
        };
        for argument in listed(&command) {
            let written = match (argument.get_long(), argument.is_positional()) {
                (Some(long), _) => format!("`--{long}`"),
                (None, true) => {
                    // Unnamed, the reference writes its id as clap's help
                    // does, in capitals.
                    let named = argument
                        .get_value_names()
                        .and_then(|names| names.first().map(ToString::to_string));
                    format!(
                        "<{}>",
                        named.unwrap_or_else(|| argument.get_id().as_str().to_uppercase())
                    )
                }
                (None, false) => {
                    let short = argument.get_short().map_or_default(String::from);
                    format!("`-{short}`")
                }
            };
            if !page.content.contains(&written) {
                found.push(format!(
                    "`{}`'s page does not list {}, written {written}",
                    words.join(" "),
                    argument.get_id().as_str()
                ));
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use clap::{Arg, ArgAction, Command};

    use super::{escaped, linked, missing, named, pages};

    /// A grammar of its own, small enough to read, with what the real one
    /// has: a global flag, an option with values and a default, a
    /// positional, a hidden command and a command of a command.
    fn grammar() -> Command {
        Command::new("atomos")
            .about("Turn a short YAML file into one bootable image")
            .arg(
                Arg::new("verbose")
                    .short('v')
                    .long("verbose")
                    .global(true)
                    .action(ArgAction::SetTrue)
                    .help("Show everything"),
            )
            .subcommand(
                Command::new("vault").about("Keep the secrets").subcommand(
                    Command::new("set")
                        .about("Put a secret in: `vault:<entry>`")
                        .long_about("Put a secret in.\n\nRead from a <file> or typed.")
                        .arg(Arg::new("entry").value_name("ENTRY").help("The entry"))
                        .arg(
                            Arg::new("length")
                                .long("length")
                                .default_value("32")
                                .help("How many characters"),
                        )
                        .arg(
                            Arg::new("shell")
                                .long("shell")
                                .value_parser(["bash", "zsh"])
                                .help("A shell"),
                        ),
                ),
            )
            .subcommand(Command::new("__sandbox").hide(true).about("Not for people"))
    }

    /// Verifies: REQ-DOCS-17. Technique: partition (a value always taken,
    /// one taken in the option's word alone). Oracle: specification (the
    /// page writes a value as the help does, `--yes[=NAME]`; clarity round
    /// 8, X7 (3)).
    #[test]
    fn a_value_taken_in_the_option_s_word_alone_is_written_as_optional() {
        let confirming = Command::new("confirming")
            .arg(
                Arg::new("yes")
                    .short('y')
                    .long("yes")
                    .num_args(0..=1)
                    .require_equals(true)
                    .value_name("NAME")
                    .help("Confirm"),
            )
            .arg(
                Arg::new("length")
                    .long("length")
                    .value_name("COUNT")
                    .help("How many"),
            );
        let written = pages(&confirming);
        let page = &written["reference/commands/confirming.md"].content;
        assert!(
            page.contains("`-y`, `--yes` `[=<NAME>]`\n: Confirm"),
            "{page}"
        );
        assert!(page.contains("`--length` `<COUNT>`\n: How many"), "{page}");
        assert_eq!(missing(&confirming, &written), Vec::<String>::new());
    }

    #[test]
    fn a_command_without_help_and_arguments_named_only_by_a_letter_or_a_position_are_found() {
        // No `about`, a positional with no value name, a flag with a letter
        // alone: each as the reference writes it.
        let bare = Command::new("bare")
            .arg(Arg::new("thing"))
            .arg(Arg::new("quiet").short('q').action(ArgAction::SetTrue));
        let mut written = pages(&bare);
        let page = &written["reference/commands/bare.md"].content;
        assert!(page.starts_with("# `bare`\n\n## Synopsis\n"), "{page}");
        assert_eq!(missing(&bare, &written), Vec::<String>::new());
        let page = written
            .get_mut("reference/commands/bare.md")
            .expect("a page");
        page.content = page.content.replace("<THING>", "").replace("`-q`", "");
        assert_eq!(
            missing(&bare, &written),
            [
                "`bare`'s page does not list thing, written <THING>",
                "`bare`'s page does not list quiet, written `-q`",
            ]
        );
    }

    #[test]
    fn every_command_people_run_has_a_page_and_the_hidden_one_none() {
        let pages = pages(&grammar());
        let paths: Vec<&str> = pages.keys().map(String::as_str).collect();
        assert_eq!(
            paths,
            [
                "reference/commands/atomos-vault-set.md",
                "reference/commands/atomos-vault.md",
                "reference/commands/atomos.md"
            ]
        );
        assert_eq!(
            pages["reference/commands/atomos-vault-set.md"].title,
            "atomos vault set"
        );
        // Nested as the grammar nests it: a command of a command under its
        // command, the program and its commands under the chapter.
        assert_eq!(
            pages
                .values()
                .map(|page| page.under.as_deref())
                .collect::<Vec<_>>(),
            [Some("reference/commands/atomos-vault.md"), None, None]
        );
    }

    #[test]
    fn a_page_says_the_synopsis_the_help_the_values_the_examples_and_where_to_read_on() {
        let page = &pages(&grammar())["reference/commands/atomos-vault-set.md"].content;
        assert_eq!(
            page.as_str(),
            "# `atomos vault set`\n\nPut a secret in: `vault:<entry>`\n\n## Synopsis\n\n```text\n\
             atomos vault set [OPTIONS] [ENTRY]\n```\n\n## Description\n\nPut a secret in.\n\n\
             Read from a &lt;file&gt; or typed.\n\n## Arguments\n\n`<ENTRY>`\n: The entry\n\n\
             ## Options\n\n`--length` `<LENGTH>`\n: How many characters\n\n  Default: `32`.\n\n\
             `--shell` `<SHELL>`\n: A shell\n\n  One of: `bash`, `zsh`.\n\n`-v`, `--verbose`\n: \
             Show everything\n\n  Taken by every command.\n\n## Examples\n\nPut a secret in the \
             vault, read from standard input after the passphrase.\n\n```text\n$ atomos vault \
             set pppoe-isp --file -\n```\n\nPut a random secret of 48 letters and digits in the \
             vault.\n\n```text\n$ atomos vault set database-password --generate --length \
             48\n```\n\n## See also\n\n- [`atomos \
             vault`](atomos-vault.md)\n"
        );
        let top = &pages(&grammar())["reference/commands/atomos.md"].content;
        assert!(
            top.contains("## Commands\n\n[`atomos vault`](atomos-vault.md)\n: Keep the secrets\n")
        );
        assert!(!top.contains("__sandbox"));
    }

    /// Verifies: REQ-DOCS-17. Technique: partition (the top page, under
    /// no command, and a page under one). Oracle: decision 0071, amended
    /// 2026-12-28 -- a page reads on at the command it is under, and atomos
    /// has no manual page to name.
    #[test]
    fn a_page_reads_on_at_the_command_it_is_under_and_the_top_page_has_none_to_read_on_at() {
        let pages = pages(&grammar());
        let headings = |path: &str| -> Vec<String> {
            pages[path]
                .content
                .lines()
                .filter(|line| line.starts_with("## "))
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(
            headings("reference/commands/atomos.md"),
            ["## Synopsis", "## Options", "## Commands", "## Examples"]
        );
        assert!(
            pages["reference/commands/atomos-vault.md"]
                .content
                .ends_with("## See also\n\n- [`atomos`](atomos.md)\n")
        );
    }

    #[test]
    fn markup_outside_code_is_written_as_text_and_code_is_left_alone() {
        assert_eq!(
            escaped("a <name> *b* [c] d_e \\ `<kept> *as* [is]`"),
            "a &lt;name&gt; \\*b\\* \\[c\\] d\\_e \\\\ `<kept> *as* [is]`"
        );
    }

    #[test]
    fn the_reference_of_the_real_grammar_misses_no_command_and_no_option() {
        let grammar = atomos_cli::command_line::command();
        let found = missing(&grammar, &pages(&grammar));
        assert!(found.is_empty(), "{found:#?}");
    }

    #[test]
    fn a_command_without_its_pages_or_an_option_left_off_is_named() {
        let grammar = grammar();
        assert_eq!(
            missing(&grammar, &BTreeMap::new()),
            [
                "`atomos` has no page in the command reference",
                "`atomos vault` has no page in the command reference",
                "`atomos vault set` has no page in the command reference",
            ]
        );

        let mut pages = pages(&grammar);
        assert_eq!(missing(&grammar, &pages), Vec::<String>::new());
        let set = pages
            .get_mut("reference/commands/atomos-vault-set.md")
            .expect("a page");
        set.content = set.content.replace("`--length`", "").replace("<ENTRY>", "");
        assert_eq!(
            missing(&grammar, &pages),
            [
                "`atomos vault set`'s page does not list entry, written <ENTRY>",
                "`atomos vault set`'s page does not list length, written `--length`",
            ]
        );
    }

    #[test]
    fn a_command_written_as_code_links_its_page_by_its_longest_command() {
        let commands = named(&grammar());
        assert_eq!(
            commands.get(&["atomos".to_owned(), "vault".to_owned(), "set".to_owned()][..]),
            Some(&"reference/commands/atomos-vault-set.md".to_owned())
        );
        let page = "# `atomos vault`\n\n\
                    Run `atomos vault set db --length 32`, then `atomos vault`; \
                    `atomos --verbose` too.\n\n\
                    Not `atomos` alone, nor `cargo vault`, nor \
                    [`atomos vault`](elsewhere.md), nor ![`atomos vault`](p.png).\n\n\
                    ```console\n$ atomos vault\n```\n";
        assert_eq!(
            linked(std::path::Path::new("guides/a/page.md"), page, &commands).0,
            "# `atomos vault`\n\n\
             Run [`atomos vault set db --length 32`](../../reference/commands/atomos-vault-set.md), \
             then [`atomos vault`](../../reference/commands/atomos-vault.md); \
             [`atomos --verbose`](../../reference/commands/atomos.md) too.\n\n\
             Not `atomos` alone, nor `cargo vault`, nor \
             [`atomos vault`](elsewhere.md), nor ![`atomos vault`](p.png).\n\n\
             ```console\n$ atomos vault\n```\n"
        );
        // A page at the book's root links from there.
        assert_eq!(
            linked(
                std::path::Path::new("index.md"),
                "`atomos vault`",
                &commands
            ),
            (
                "[`atomos vault`](reference/commands/atomos-vault.md)".to_owned(),
                Vec::new()
            )
        );
    }

    #[test]
    fn a_command_no_grammar_has_is_a_fault_and_no_link() {
        // A word mistyped under `atomos` and under a command of commands
        // -- or one renamed since -- is said, where an option, a
        // placeholder and an operand of a command without commands are not.
        let commands = named(&grammar());
        let page = "`atomos vaults set x`, `atomos vault sett x`, `atomos vault <command>`, \
                    `atomos -v vault`, `atomos vault set db extra`, `atomos Setup: <machine>`";
        let (made, faults) = linked(std::path::Path::new("a.md"), page, &commands);
        assert_eq!(
            faults,
            [
                "a.md: `atomos vaults set x` names no command: `atomos` has no command \
                 `vaults`; a page names the commands `atomos --help` lists",
                "a.md: `atomos vault sett x` names no command: `atomos vault` has no command \
                 `sett`; a page names the commands `atomos --help` lists",
            ]
        );
        assert!(
            made.starts_with("`atomos vaults set x`, `atomos vault sett x`, ["),
            "{made}"
        );
        // A name of atomos's parts, in capitals, is neither linked nor said.
        assert!(made.ends_with(", `atomos Setup: <machine>`"), "{made}");
        assert_eq!(made.matches("](").count(), 3, "{made}");
    }
}
