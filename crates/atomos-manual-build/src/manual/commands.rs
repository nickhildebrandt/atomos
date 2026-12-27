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
//! says, in the same words. And [`missing`] holds both outputs to the
//! grammar: every command a page and a manual page, every option on both --
//! the manual pages as `atomos __manual` writes them, by
//! `atomos_cli::man`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_cli::command_line::{documented, page_name};
use clap::{Arg, Command};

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

    let _ = writeln!(page, "## See also\n");
    if words.len() > 1 {
        let parent = &words[..words.len() - 1];
        let _ = writeln!(page, "- [`{}`]({}.md)", parent.join(" "), page_name(parent));
    }
    let _ = writeln!(page, "- the manual page, `man {}`", page_name(words));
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
    let shown = if argument.is_positional() {
        format!("`{value}`")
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
/// no page or no manual page, an option or an argument missing from either
/// -- a line each.
pub(super) fn missing(
    grammar: &Command,
    pages: &BTreeMap<String, Generated>,
    manuals: &BTreeMap<String, Vec<u8>>,
) -> Vec<String> {
    let mut found = Vec::new();
    for (words, command) in documented(grammar) {
        let name = page_name(&words);
        let page = pages
            .get(&format!("reference/commands/{name}.md"))
            .map(|page| page.content.as_str());
        let manual = manuals
            .get(&format!("{name}.1"))
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
        if page.is_none() {
            found.push(format!(
                "`{}` has no page in the command reference",
                words.join(" ")
            ));
        }
        if manual.is_none() {
            found.push(format!(
                "`{}` has no manual page, {name}(1)",
                words.join(" ")
            ));
        }
        for argument in listed(&command) {
            let (in_page, in_manual) = match (argument.get_long(), argument.is_positional()) {
                (Some(long), _) => (
                    format!("`--{long}`"),
                    format!("\\-\\-{}", long.replace('-', "\\-")),
                ),
                (None, true) => {
                    // Unnamed, the reference writes its id as clap's help
                    // does, in capitals, and clap_mangen as it is.
                    let named = argument
                        .get_value_names()
                        .and_then(|names| names.first().map(ToString::to_string));
                    let id = argument.get_id().as_str();
                    (
                        format!("<{}>", named.clone().unwrap_or_else(|| id.to_uppercase())),
                        named.unwrap_or_else(|| id.to_owned()),
                    )
                }
                (None, false) => {
                    let short = argument.get_short().map_or_default(String::from);
                    (format!("`-{short}`"), format!("\\-{short}"))
                }
            };
            let id = argument.get_id().as_str();
            if page.is_some_and(|page| !page.contains(&in_page)) {
                found.push(format!(
                    "`{}`'s page does not list {id}, written {in_page}",
                    words.join(" ")
                ));
            }
            if manual
                .as_deref()
                .is_some_and(|manual| !manual.contains(&in_manual))
            {
                found.push(format!("{name}(1) does not list {id}, written {in_manual}"));
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_cli::man;
    use clap::{Arg, ArgAction, Command};

    use super::{escaped, missing, pages};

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

    #[test]
    fn a_command_without_help_and_arguments_named_only_by_a_letter_or_a_position_are_found() {
        // No `about`, a positional with no value name, a flag with a letter
        // alone: each as the reference and the manual page write it.
        let bare = Command::new("bare")
            .arg(Arg::new("thing"))
            .arg(Arg::new("quiet").short('q').action(ArgAction::SetTrue));
        let written = pages(&bare);
        let page = &written["reference/commands/bare.md"].content;
        assert!(page.starts_with("# `bare`\n\n## Synopsis\n"), "{page}");
        let manuals = man::pages(&bare, "0.1.0", "2026-12-13");
        assert_eq!(missing(&bare, &written, &manuals), Vec::<String>::new());
        let mut without = manuals.clone();
        without.insert("bare.1".into(), b".TH BARE 1\n".to_vec());
        assert_eq!(
            missing(&bare, &written, &without),
            [
                "bare(1) does not list thing, written thing",
                "bare(1) does not list quiet, written \\-q",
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
             vault`](atomos-vault.md)\n- the manual page, `man atomos-vault-set`\n"
        );
        let top = &pages(&grammar())["reference/commands/atomos.md"].content;
        assert!(
            top.contains("## Commands\n\n[`atomos vault`](atomos-vault.md)\n: Keep the secrets\n")
        );
        assert!(!top.contains("__sandbox"));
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
        let found = missing(
            &grammar,
            &pages(&grammar),
            &man::pages(&grammar, "0.1.0", "2026-12-13"),
        );
        assert!(found.is_empty(), "{found:#?}");
    }

    #[test]
    fn a_command_without_its_pages_or_an_option_left_off_is_named() {
        let grammar = grammar();
        let found = missing(&grammar, &BTreeMap::new(), &BTreeMap::new());
        assert!(
            found.contains(&"`atomos vault set` has no page in the command reference".to_owned())
        );
        assert!(
            found
                .contains(&"`atomos vault set` has no manual page, atomos-vault-set(1)".to_owned())
        );

        let mut pages = pages(&grammar);
        let mut manuals = man::pages(&grammar, "0.1.0", "2026-12-13");
        assert_eq!(missing(&grammar, &pages, &manuals), Vec::<String>::new());
        let set = pages
            .get_mut("reference/commands/atomos-vault-set.md")
            .expect("a page");
        set.content = set.content.replace("`--length`", "").replace("<ENTRY>", "");
        let manual = manuals
            .get_mut("atomos-vault-set.1")
            .expect("a manual page");
        *manual = String::from_utf8_lossy(manual)
            .replace("\\-\\-length", "")
            .into_bytes();
        let found = missing(&grammar, &pages, &manuals);
        assert_eq!(
            found,
            [
                "`atomos vault set`'s page does not list entry, written <ENTRY>",
                "`atomos vault set`'s page does not list length, written `--length`",
                "atomos-vault-set(1) does not list length, written \\-\\-length",
            ]
        );
    }
}
