// SPDX-License-Identifier: Apache-2.0

//! The manual pages: `atomos(1)`, and `atomos-<command>(1)` for every
//! command and command of a command people run, as git names its pages --
//! rendered by `clap_mangen` from the grammar the program parses with
//! (decision 0071), every operand shown, with the sections it does not
//! know added: the exit status on `atomos(1)`, and on every page the pages
//! to read on.
//!
//! The one generator of them: `atomos __manual <directory>` writes them,
//! dated by the day of the commit the program was built from, so that the
//! pages of one build are the same bytes on any machine, on any day (§13);
//! `cargo xtask manual check` holds them to the grammar.

use std::collections::BTreeMap;

use clap::Command;
use roff::{Roff, bold, roman};

use crate::command_line::{documented, page_name};

/// What the pages say they are part of, in their footer.
const MANUAL: &str = "atomos Manual";

/// How `atomos` exits, as every command does: the general meaning of each
/// status. A command that has one of its own says so in its description
/// (`atomos lock update`, 3 where nothing changed).
const EXIT_STATUS: [(&str, &str); 3] = [
    ("0", "It did what it was asked."),
    (
        "1",
        "It did not: what stopped it is said on standard error, with the file, line and column \
         of the configuration where one is responsible.",
    ),
    (
        "2",
        "The command line was not understood: a command, an option or a value it does not take.",
    ),
];

/// Every manual page of `grammar`, by its file name, its footer naming
/// `atomos <version>` and dated `date` (`2026-12-13`).
#[must_use]
pub fn pages(grammar: &Command, version: &str, date: &str) -> BTreeMap<String, Vec<u8>> {
    documented(grammar)
        .iter()
        .map(|(words, command)| {
            let name = page_name(words);
            let man = clap_mangen::Man::new(command.clone())
                .title(name.to_uppercase())
                .section("1")
                .date(date)
                .source(format!("atomos {version}"))
                .manual(MANUAL);
            let mut page = Vec::new();
            // Writing into a Vec<u8> cannot fail: the one error a writer
            // gives is the Vec's, which grows.
            let _ = render(&man, command, &mut page);
            page.extend_from_slice(closing(words, command).render().as_bytes());
            (format!("{name}.1"), tidied(&page))
        })
        .collect()
}

/// The sections after `clap_mangen`'s: the exit status on the top page, on
/// a command's page its examples (`crate::examples`), as man-pages(7)
/// orders them, and on every page the pages to read on.
fn closing(words: &[String], command: &Command) -> Roff {
    let mut extra = Roff::new();
    if words.len() == 1 {
        extra.control("SH", ["EXIT STATUS"]);
        for (status, meaning) in EXIT_STATUS {
            extra.control("TP", []);
            extra.text([bold(status)]);
            extra.text([roman(meaning)]);
        }
    }
    let examples = crate::examples::of(words);
    if !examples.is_empty() {
        extra.control("SH", ["EXAMPLES"]);
        for (index, example) in examples.iter().enumerate() {
            // A paragraph between two examples; the section's heading
            // begins the first, as mandoc's lint asks.
            if index > 0 {
                extra.control("PP", []);
            }
            extra.text([roman(example.does)]);
            extra.control("RS", ["4"]);
            extra.control("nf", []);
            extra.text([bold(format!("$ {}", example.line))]);
            extra.control("fi", []);
            extra.control("RE", []);
        }
    }
    extra.control("SH", ["SEE ALSO"]);
    let mut related: Vec<String> = Vec::new();
    if words.len() > 1 {
        related.push(page_name(&words[..words.len() - 1]));
    }
    related.extend(
        command
            .get_subcommands()
            .filter(|sub| !sub.is_hide_set())
            .map(|sub| {
                let mut deeper = words.to_vec();
                deeper.push(sub.get_name().to_owned());
                page_name(&deeper)
            }),
    );
    let mut inlines = Vec::new();
    for (index, page) in related.iter().enumerate() {
        if index > 0 {
            inlines.push(roman(", "));
        }
        inlines.push(bold(page.as_str()));
        inlines.push(roman("(1)"));
    }
    if !inlines.is_empty() {
        inlines.push(roman("; "));
    }
    inlines.push(roman(
        "the atomos Manual, whose command reference has this page too.",
    ));
    extra.text(inlines);
    extra
}

/// A page whose sections were rendered one by one, each with the preamble
/// `roff` sets apostrophes up with, tidied: the preamble kept once, first.
fn tidied(page: &[u8]) -> Vec<u8> {
    let preamble = Roff::new().render();
    let text = String::from_utf8_lossy(page);
    let rest = text.strip_prefix(preamble.as_str()).unwrap_or(&text);
    // And clap_mangen's space before an argument's possible values, a
    // line break, an empty line and a line break, which mandoc's lint
    // reads as a paragraph macro skipped twice: one `.sp`, the same space.
    format!(
        "{preamble}{}",
        rest.replace(preamble.as_str(), "")
            .replace("\n.br\n\n.br\n", "\n.sp\n")
    )
    .into_bytes()
}

/// The sections `clap_mangen` writes, in its order, but its EXTRA,
/// VERSION and AUTHORS: the program's version is the footer's, and atomos
/// names no author but its project.
fn render(
    man: &clap_mangen::Man,
    command: &Command,
    page: &mut Vec<u8>,
) -> Result<(), std::io::Error> {
    man.render_title(page)?;
    man.render_name_section(page)?;
    man.render_synopsis_section(page)?;
    man.render_description_section(page)?;
    if command
        .get_arguments()
        .any(|argument| !argument.is_hide_set())
    {
        man.render_options_section(page)?;
    }
    if command.get_subcommands().any(|sub| !sub.is_hide_set()) {
        man.render_subcommands_section(page)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::pages;
    use crate::command_line::command;

    #[test]
    fn a_command_with_no_options_and_no_commands_has_neither_section_and_reads_on_in_the_manual() {
        let pages = pages(
            &clap::Command::new("plain").disable_help_flag(true),
            "0.1.0",
            "2026-12-13",
        );
        let page = String::from_utf8_lossy(&pages["plain.1"]).into_owned();
        assert!(!page.contains(".SH OPTIONS"), "{page}");
        assert!(!page.contains(".SH SUBCOMMANDS"), "{page}");
        assert!(
            page.contains("\n.SH \"SEE ALSO\"\nthe atomos Manual"),
            "nothing before the manual, and no separator: {page}"
        );
    }

    #[test]
    fn every_page_is_dated_named_and_says_where_to_read_on() {
        let pages = pages(&command(), "0.1.0", "2026-12-13");
        let top = String::from_utf8_lossy(&pages["atomos.1"]).into_owned();
        assert!(
            top.starts_with(
                ".ie \\n(.g .ds Aq \\(aq\n.el .ds Aq '\n.TH ATOMOS 1 2026-12-13 \"atomos 0.1.0\" \
                 \"atomos Manual\"\n"
            ),
            "{top}"
        );
        assert!(top.contains(".SH \"EXIT STATUS\""), "{top}");
        assert!(top.contains("\\fBatomos\\-vault\\fR(1)"), "{top}");
        let set = String::from_utf8_lossy(&pages["atomos-vault-set.1"]).into_owned();
        assert!(set.contains(".TH ATOMOS-VAULT-SET 1 2026-12-13"), "{set}");
        assert_eq!(set.matches(".ds Aq").count(), 2, "the preamble once: {set}");
        assert!(!set.contains("EXIT STATUS"), "atomos(1) says it, once");
        assert!(
            set.contains("CONFIG") && set.contains("ENTRY"),
            "the operands --help leaves out are shown: {set}"
        );
        let completions = String::from_utf8_lossy(&pages["atomos-completions.1"]).into_owned();
        assert!(
            completions.contains("The shell\n.sp\n") && !completions.contains(".br\n\n.br"),
            "one space before the possible values: {completions}"
        );
        assert!(
            set.contains("\\fBatomos\\-vault\\fR(1); the atomos Manual"),
            "{set}"
        );
        assert!(
            !pages.keys().any(|name| name.contains("__")),
            "{:?}",
            pages.keys()
        );
    }

    #[test]
    #[ignore = "an oracle: needs mandoc and groff, and the mechanism stage runs it"]
    fn mandoc_and_groff_read_every_page_without_a_warning() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        for (name, page) in pages(&command(), "0.1.0", "2026-12-13") {
            let path = directory.path().join(&name);
            std::fs::write(&path, page).expect("written");
            let linted = atomos_testkit::run::command("mandoc")
                .args(["-T", "lint", "-W", "warning"])
                .arg(&path)
                .output()
                .expect("mandoc runs");
            assert!(
                linted.status.success() && linted.stdout.is_empty(),
                "{name}: {}",
                String::from_utf8_lossy(&linted.stdout)
            );
            // The pages are UTF-8, as man-db reads every page of Debian's.
            let typeset = atomos_testkit::run::command("groff")
                .args(["-K", "utf8", "-man", "-ww", "-z"])
                .arg(&path)
                .output()
                .expect("groff runs");
            assert!(
                typeset.status.success() && typeset.stderr.is_empty(),
                "{name}: {}",
                String::from_utf8_lossy(&typeset.stderr)
            );
        }
    }
}
