// SPDX-License-Identifier: Apache-2.0

//! The options a `configure` script takes, read from its own text before
//! it runs -- for a script that refuses no unknown option.
//!
//! GNU Autoconf's scripts refuse an option they do not know under
//! `--enable-option-checking=fatal`, which every autotools plan passes.
//! Thomas Dickey's autoconf, which makes ncurses's, has no such option: an
//! unknown `--enable-x` or `--with-x` is taken as quietly as a known one,
//! and the build is what the release decides without it (ncurses 6.6,
//! `configure:244-264,444-464`). So the plan reads, before the script
//! runs, whether it takes each option asked -- never by trying -- from
//! what such a script says of each:
//!
//! | Option | What the script says of it |
//! |---|---|
//! | `--enable-x`, `--disable-x` | the comment `autoconf` writes above its handling: `# Check whether --enable-x was given.`, or Dickey's `# Check whether --enable-x or --disable-x was given.` |
//! | `--with-x`, `--without-x` | the same, `# Check whether --with-x ...` |
//! | `--x=v` | a pattern of the option parser's `case`: `-x=* \| --x=* \| ...)` |
//!
//! An option that none of them names is refused ([`Untaken`]), naming it.

use super::system::Toggle;

atomos_error::error! {
    /// Each option a script does not take, by its parser's name.
    #[error(
        "the configure script takes no {}: it says nothing of it, and would build without it as \
         quietly as with it", .0.join(", ")
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Untaken(pub Vec<String>);
}

/// The option `toggle` is, as the script's parser names it: `--enable-x`
/// for an enable or a disable, `--with-x` for a with or a without, `--x`
/// for a set; none for a variable of configure's cache (`N=V`), which every
/// script's parser takes as the variable it is, and for a clear, which no
/// `configure` spells.
#[must_use]
pub fn option(toggle: &Toggle) -> Option<String> {
    match toggle {
        Toggle::Enable(name, _) | Toggle::Disable(name) => Some(format!("--enable-{name}")),
        Toggle::With(name, _) | Toggle::Without(name) => Some(format!("--with-{name}")),
        Toggle::Set(name, _) => Some(format!("--{name}")),
        Toggle::Variable(..) | Toggle::Clear(_) => None,
    }
}

/// Whether `script`, a `configure` script's text, takes every one of
/// `options` ([`option`]'s names).
///
/// # Errors
///
/// [`Untaken`], with every option the script says nothing of.
pub fn taken(script: &str, options: &[String]) -> Result<(), Untaken> {
    let lines = logical(script);
    let untaken: Vec<String> = options
        .iter()
        .filter(|option| !lines.iter().any(|line| says(line, option)))
        .cloned()
        .collect();
    if untaken.is_empty() {
        Ok(())
    } else {
        Err(Untaken(untaken))
    }
}

/// The script's lines as the shell reads them: a line that ends in `\`
/// continued by the next, as the parser's longer patterns are
/// (`-datadir=* | --datadir=* | ... \` and `| --da=*)` below it); a last
/// line continued by nothing says nothing.
fn logical(script: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut continued = String::new();
    for line in script.lines() {
        if let Some(head) = line.strip_suffix('\\') {
            continued.push_str(head);
        } else {
            continued.push_str(line);
            lines.push(std::mem::take(&mut continued));
        }
    }
    lines
}

/// Whether `line` says the script takes `option`.
fn says(line: &str, option: &str) -> bool {
    if option.starts_with("--enable-") || option.starts_with("--with-") {
        line.trim_start()
            .strip_prefix("# Check whether ")
            .and_then(|rest| rest.strip_prefix(option))
            .is_some_and(|rest| rest.starts_with(' '))
    } else {
        let valued = format!("{option}=*");
        line.trim_end()
            .strip_suffix(')')
            .is_some_and(|patterns| patterns.split('|').any(|pattern| pattern.trim() == valued))
    }
}

#[cfg(test)]
mod tests {
    use super::{Untaken, option, taken};
    use crate::system::Toggle;
    use crate::value::Word;

    fn word(text: &str) -> Word {
        Word::try_from(text.to_owned()).expect("a word")
    }

    /// A switch is the option its script's parser names -- an enable and a
    /// disable one option, a with and a without one, a set its own, a
    /// variable of configure's cache none (brief
    /// recipekinds, item 1: "the plan passing only what each script accepts").
    /// Its inputs: equivalence partitioning of the toggles; what decides:
    /// autoconf's option parser.
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_switch_is_the_option_its_parser_names() {
        for (toggle, named) in [
            (Toggle::Enable(word("widec"), None), "--enable-widec"),
            (Toggle::Enable(word("a"), Some(word("b"))), "--enable-a"),
            (Toggle::Disable(word("stripping")), "--enable-stripping"),
            (Toggle::With(word("shared"), None), "--with-shared"),
            (Toggle::With(word("p"), Some(word("/usr"))), "--with-p"),
            (Toggle::Without(word("ada")), "--with-ada"),
            (Toggle::Set(word("build"), word("x86_64")), "--build"),
        ] {
            assert_eq!(option(&toggle).as_deref(), Some(named));
        }
        assert_eq!(
            option(&Toggle::Variable(word("cf_cv_x"), word("yes"))),
            None
        );
    }

    /// A script is held to taking each option asked by what it says of it --
    /// the comment GNU's and Dickey's autoconf write above an `--enable-`'s or
    /// a `--with-`'s handling, a pattern of its parser's `case` for an option
    /// with a value -- and every option it says nothing of is refused, named;
    /// an option whose name only begins another's is not taken for it, and
    /// a pattern continued on the next line by `\` is read whole (brief
    /// recipekinds, item 1: "read from the script, never by trying"; decision
    /// 0300). Its inputs: equivalence partitioning of the three forms, each in
    /// both autoconfs' spellings, a pattern on one line and continued, and a
    /// last line continued by nothing; and the boundary of a name that is a
    /// prefix;
    /// what decides: the lines of ncurses 6.6's and libcap-ng 1.0's
    /// `configure`.
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: partition, boundary. Oracle:
    /// specification.
    #[test]
    fn a_script_takes_the_options_it_says_it_takes() {
        let script = "# Check whether --with-cxx-binding or --without-cxx-binding was given.\n\
                      # Check whether --enable-widec or --disable-widec was given.\n  \
                      # Check whether --enable-cap-audit was given.\n\
                      \x20 -runstatedir=* | --runstatedir=* | --runstatedi=* )\n\
                      \x20 -build=* | --build=* | --buil=*)\n\
                      \x20 -datadir=* | --datadir=* | --datadi=* \\\n\
                      \x20 | --da=*)\n\
                      \x20 -cache-file=* | --cache-file=* \\";
        let asked = |options: &[&str]| {
            taken(
                script,
                &options
                    .iter()
                    .map(|option| (*option).to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            asked(&[
                "--with-cxx-binding",
                "--enable-widec",
                "--enable-cap-audit",
                "--runstatedir",
                "--build",
                "--datadir",
                "--da"
            ]),
            Ok(())
        );
        assert_eq!(asked(&[]), Ok(()));
        assert_eq!(
            asked(&[
                "--with-cxx",
                "--enable-wide",
                "--enable-widec",
                "--host",
                "--buil",
                "--cache-file"
            ]),
            Err(Untaken(vec![
                "--with-cxx".to_owned(),
                "--enable-wide".to_owned(),
                "--host".to_owned(),
                "--cache-file".to_owned(),
            ]))
        );
        let refused = asked(&["--enable-no-such-thing", "--with-x"]).expect_err("untaken");
        assert_eq!(
            refused.to_string(),
            "the configure script takes no --enable-no-such-thing, --with-x: it says nothing of \
             it, and would build without it as quietly as with it"
        );
    }
}
