// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask` that link the product -- the manual, the
//! desktop's tree, the website, the oracles' packages, the Wayland
//! protocols' code, the PDF engine's corpus and its fuzz target's seeds, and
//! the generated files only the product's generators write -- declared here,
//! in the one tree of `cargo xtask` ([`super::grammar::PROGRAM`]), and run
//! by `atomos-manual-build`, which links the product the driver does not
//! (decisions 0070, 0200).
//!
//! The driver reads the command line by the tree, then hands the same words
//! to `atomos-manual-build` ([`handed`]), which reads them by the same tree
//! again: one declaration, so that the help, the surface and both readings
//! are written from it, and neither program can take a word the other
//! refuses.

use std::ffi::OsString;
use std::process::ExitCode;

use atomos_arguments::{Argument, Arity, Command, Example, Flag, Kind, Operand};
use atomos_output::Output;

use super::grammar::{INTO, OUTPUT, TASK_EXITS};
use crate::process::Program;

/// `manual build`: the manual's pages, with their search.
pub static MANUAL_BUILD: Command = Command {
    description: "Builds the manual's pages as HTML, with their search, which works from a copy \
                  on the disk as from the website: into manual/html beneath the target directory \
                  cargo built atomos-manual-build into, where --into names no other directory. \
                  A directory of other files outside the target directory is refused, never \
                  emptied.",
    flags: &[&INTO],
    examples: &[Example {
        line: "cargo xtask manual build",
        says: "the pages, in target/manual/html",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "build",
        "Build the manual's pages, with their search, as the website has them",
    )
};

/// `--pages`: a manual's pages built elsewhere, followed.
pub static PAGES: Flag = Flag::long(
    "pages",
    "follow every link and anchor of the pages built in DIRECTORY, and check nothing else",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `manual verify`: the manual held as stage 2 holds it, or the pages of
/// a manual built elsewhere followed.
pub static MANUAL_VERIFY: Command = Command {
    description: "Checks the manual as stage 2 does: every page's front matter and shape, every \
                  transcript's mark, the command reference complete, every link and anchor of \
                  the built pages, and two builds the same to the byte, built in manual/check \
                  beneath the target directory. With --pages it follows instead every link and \
                  anchor of pages built elsewhere -- the Debian package's manual unpacked, or the \
                  website -- every file a page loads or links to there, every fragment to an id, \
                  and nothing loaded from another site.",
    flags: &[&PAGES],
    examples: &[Example {
        line: "cargo xtask manual verify --pages target/site/public",
        says: "every link and anchor of the website built",
    }],
    exits: TASK_EXITS,
    ..Command::named("verify", "Check the manual as stage 2 does")
};

/// The noun `manual`.
pub static MANUAL: Command = Command {
    commands: &[&MANUAL_BUILD, &MANUAL_VERIFY],
    ..Command::named("manual", "The atomos Manual, in manual/")
};

/// `desktop build`: the desktop's programs gathered as the image holds
/// them.
pub static DESKTOP_BUILD: Command = Command {
    description: "Gathers the desktop's internal programs -- the compositor, the wake broker, the \
                  alarm service and the Secret Service -- and the kit's apps from the target \
                  directory, the compositor from release-compositor and every other from \
                  release, with the apps' desktop entries, message catalogues, icons and \
                  settings schemas, into a tree rooted as the image is: release/desktop beneath \
                  the target directory, beside the programs, where atomos looks for it, where \
                  --into names no other directory.",
    flags: &[&INTO],
    exits: TASK_EXITS,
    ..Command::named(
        "build",
        "Gather the desktop's programs into a tree rooted as the image is",
    )
};

/// The noun `desktop`.
pub static DESKTOP: Command = Command {
    commands: &[&DESKTOP_BUILD],
    ..Command::named(
        "desktop",
        "The atomos Desktop as a release lays it beside atomos",
    )
};

/// `--manual`: the manual a website is built with.
pub static MANUAL_FLAG: Flag = Flag::long(
    "manual",
    "take the manual cargo xtask manual build built from DIRECTORY",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--release`: the release a website's download page offers.
pub static RELEASE_FLAG: Flag = Flag::long(
    "release",
    "offer the release in DIRECTORY -- its files, SHA256SUMS and both signatures -- for download, \
     a build to publish",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--url`: where a website is published.
pub static URL: Flag = Flag::long(
    "url",
    "write every address beneath URL, where the site is published: https:// and ending in /",
)
.takes(Argument::new("URL", Kind::Text).read_as::<String>())
.default("https://atomos.invalid/");

/// `--date`: the day a website's build is dated by.
pub static DATE: Flag = Flag::long(
    "date",
    "date the build by DATE, YYYY-MM-DD, the revision's day; security.txt expires 364 days after \
     it, and none is written without it",
)
.takes(Argument::new("DATE", Kind::Text).read_as::<String>());

/// `--impressum`: the publisher's details a website names.
pub static IMPRESSUM: Flag = Flag::long(
    "impressum",
    "take the Impressum from FILE, the publisher's details kept outside the repository, its \
     paragraphs apart by an empty line",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--draft`: a website built to look at, its gaps shown.
pub static DRAFT: Flag = Flag::long(
    "draft",
    "show a figure not measured yet as its gap rather than refuse it: a build to look at, never \
     one to publish",
);

/// `site build`: the website, ready to upload.
pub static SITE_BUILD: Command = Command {
    description: "Builds the website into one directory ready to upload -- its public/, which a \
                  static web server publishes as it is, the manual cargo xtask manual build \
                  built copied beneath it -- with each common server's headers and \
                  README-DEPLOY.txt beside it: into site beneath the target directory where \
                  --into names no other directory, the manual taken from manual/html beneath it \
                  where --manual names no other. A build with --release is one to publish: it \
                  refuses the placeholder address, a build dated by no day and one without an \
                  Impressum.",
    flags: &[
        &INTO,
        &MANUAL_FLAG,
        &RELEASE_FLAG,
        &URL,
        &DATE,
        &IMPRESSUM,
        &DRAFT,
    ],
    examples: &[Example {
        line: "cargo xtask site build --draft",
        says: "the website to look at, in target/site",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "build",
        "Build the website into one directory, ready to upload",
    )
};

/// `site update`: the decisions the site's claims rest on, pinned.
pub static SITE_UPDATE: Command = Command {
    description: "Records every decision the site's claims were written from, each with its \
                  SHA-256, in site/claims.lock, once the claims are read against them.",
    exits: TASK_EXITS,
    ..Command::named(
        "update",
        "Record the decisions the site's claims were written from",
    )
};

/// The noun `site`.
pub static SITE: Command = Command {
    commands: &[&SITE_BUILD, &SITE_UPDATE],
    ..Command::named(
        "site",
        "The atomos website, in site/, built with the manual",
    )
};

/// `oracle update`: the oracles' packages pinned.
pub static ORACLE_UPDATE: Command = Command {
    description: "Pins the packages ci/oracles/packages names, and what they need, from Debian's \
                  archive as it is now: written to ci/oracles/packages.lock.",
    exits: TASK_EXITS,
    ..Command::named("update", "Pin the packages the oracle tests ask")
};

/// `--lock`: the lock list of the oracles' packages.
pub static LOCK: Flag = Flag::long("lock", "lay out the packages the lock list FILE pins")
    .takes(Argument::new("FILE", Kind::Path));

/// `oracle build`: the oracles' packages laid out.
pub static ORACLE_BUILD: Command = Command {
    description: "Lays out the packages the lock list pins, each held to its SHA-256, and says \
                  where on standard output: the list ci/oracles/packages.lock where --lock names \
                  no other, laid out beneath oracles in the target directory where --into names \
                  no other directory.",
    flags: &[&LOCK, &INTO],
    exits: TASK_EXITS,
    ..Command::named(
        "build",
        "Lay out the packages the lock list pins, each held to its SHA-256",
    )
};

/// The noun `oracle`.
pub static ORACLE: Command = Command {
    commands: &[&ORACLE_UPDATE, &ORACLE_BUILD],
    ..Command::named("oracle", "The Debian programs the oracle tests ask, pinned")
};

/// `protocol update`: the Wayland protocols pinned to their newest
/// releases, and their code generated again.
pub static PROTOCOL_UPDATE: Command = Command {
    description: "Pins each upstream release's newest version -- its tarball fetched from \
                  freedesktop.org and its signature held to the keys pinned -- takes each \
                  protocol's XML from it, and generates the code again, under \
                  crates/atomos-wayland-protocols/src/generated.",
    exits: TASK_EXITS,
    ..Command::named(
        "update",
        "Pin each Wayland protocol's newest release, and generate the code again",
    )
};

/// The noun `protocol`.
pub static PROTOCOL: Command = Command {
    commands: &[&PROTOCOL_UPDATE],
    ..Command::named("protocol", "The Wayland protocols' code, checked in")
};

/// `corpus regenerate`: the corpus table written again.
pub static CORPUS_REGENERATE: Command = Command {
    description: "Writes the corpus table again from the sources table -- every source listed \
                  at its pinned version, every file fetched for its SHA-256 -- to \
                  crates/atomos-pdf-lab/data/corpus.tsv, where --output names no other file \
                  (decision 0254 section 8).",
    flags: &[&OUTPUT],
    exits: TASK_EXITS,
    ..Command::named(
        "regenerate",
        "Write the corpus table again from the sources table",
    )
};

/// `corpus build`: the corpus's files fetched into a store.
pub static CORPUS_BUILD: Command = Command {
    description: "Fetches every file the corpus table pins into a store, each kept only where it \
                  is that file: pdf-corpus beneath the target directory, where --into names no \
                  other directory.",
    flags: &[&INTO],
    exits: TASK_EXITS,
    ..Command::named(
        "build",
        "Fetch every file the corpus table pins into a store",
    )
};

/// The noun `corpus`.
pub static CORPUS: Command = Command {
    commands: &[&CORPUS_REGENERATE, &CORPUS_BUILD],
    ..Command::named("corpus", "The PDF engine's corpus, pinned file by file")
};

/// `--store`: the store the corpus's files are fetched into.
pub static STORE: Flag = Flag::long("store", "fetch the files into the store in DIRECTORY first")
    .takes(Argument::new("DIRECTORY", Kind::Path));

/// `seed build`: the fuzz target's seeds written from the corpus.
pub static SEED_BUILD: Command = Command {
    description: "Writes the files of the corpus table that make seeds into the corpus of the \
                  fuzz target that reads a whole file, read_pdf_cross_reference, fetched first \
                  into the store: pdf-corpus beneath the target directory, where --store names \
                  no other directory.",
    flags: &[&STORE],
    exits: TASK_EXITS,
    ..Command::named(
        "build",
        "Write the corpus's files that make seeds into the fuzz target's corpus",
    )
};

/// The noun `seed`.
pub static SEED: Command = Command {
    commands: &[&SEED_BUILD],
    ..Command::named("seed", "The seeds of the PDF parser's fuzz target")
};

/// `--driver`: a generator the driver runs itself.
pub static DRIVER: Flag = Flag::long(
    "driver",
    "a generator cargo xtask file runs itself, whose rows of ci/generated.tsv are its own",
)
.takes(Argument::new("NAME", Kind::Text).read_as::<String>())
.repeated();

/// The generators named, of `__generate`'s verbs.
const GENERATORS: Operand = Operand::new(
    Argument::new("GENERATOR", Kind::Name("generator")).read_as::<String>(),
    Arity::Any,
    "a generator to run, as a row of ci/generated.tsv names it; every one where none is named",
);

/// `__generate regenerate`: the product's generated files written again.
pub static GENERATE_REGENERATE: Command = Command {
    description: "Writes again every file of ci/generated.tsv the generators named write -- \
                  every generator's where none is named -- where it differs from what its \
                  generator writes, as cargo xtask file regenerate hands it over.",
    flags: &[&DRIVER],
    operands: &[GENERATORS],
    exits: TASK_EXITS,
    ..Command::named(
        "regenerate",
        "Write the files the generators named write again",
    )
};

/// `__generate verify`: the product's generated files compared.
pub static GENERATE_VERIFY: Command = Command {
    description: "Compares every file of ci/generated.tsv the generators named write -- every \
                  generator's where none is named -- with what its generator writes, writing \
                  nothing, each file that differs named, as cargo xtask file verify hands it \
                  over.",
    flags: &[&DRIVER],
    operands: &[GENERATORS],
    exits: TASK_EXITS,
    ..Command::named("verify", "Compare the files the generators named write")
};

/// `__generate`: the generated files only `atomos-manual-build` can
/// write, as `cargo xtask file` hands them over.
pub static GENERATE: Command = Command {
    shown: false,
    commands: &[&GENERATE_REGENERATE, &GENERATE_VERIFY],
    ..Command::named(
        "__generate",
        "Generate the files only atomos-manual-build can, for file regenerate",
    )
};

/// `cargo xtask <words>`, a command declared here, handed to
/// `atomos-manual-build` in the product's own debug profile, beside the
/// crates it links: the same words, which it reads by the same tree. What
/// it exits with, or 1 where it could not be started.
pub fn handed(words: &[OsString]) -> ExitCode {
    let ran = Program::cargo()
        .args(["run", "--quiet", "--package", "atomos-manual-build", "--"])
        .args(words)
        .run_in_place();
    match ran {
        Ok(exit) => ExitCode::from(u8::try_from(exit.status()).unwrap_or(1)),
        Err(error) => super::failed(&Output::new(false), &atomos_error::said(&error)),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use atomos_arguments::{Asked, Environment, Refusal};

    use super::{CORPUS, DESKTOP, GENERATE, MANUAL, ORACLE, PROTOCOL, SEED, SITE};
    use crate::task::grammar::PROGRAM;

    /// The tree's reading of `words`, the program's name not among them.
    fn read(words: &[&str]) -> Result<Asked, atomos_arguments::Error> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        atomos_arguments::read(&PROGRAM, &words, &Environment::default())
    }

    /// The command `words` name, by its words after the program's name.
    fn named(words: &[&str]) -> Vec<&'static str> {
        match read(words) {
            Ok(Asked::Run(invocation)) => invocation
                .path
                .iter()
                .skip(1)
                .map(|command| command.name)
                .collect(),
            other => panic!("{words:?}: {other:?}"),
        }
    }

    /// Verifies: CLI-001, CLI-006. Technique: partition, each command the
    /// product runs, by its words. Oracle: specification (the commands of
    /// the lane's brief, a noun and its verb, `__generate` hidden).
    #[test]
    fn every_command_the_product_runs_is_a_noun_and_its_verb() {
        for words in [
            &["manual", "build"][..],
            &["manual", "verify"],
            &["desktop", "build"],
            &["site", "build"],
            &["site", "update"],
            &["oracle", "update"],
            &["oracle", "build"],
            &["protocol", "update"],
            &["corpus", "regenerate"],
            &["corpus", "build"],
            &["seed", "build"],
            &["__generate", "regenerate"],
            &["__generate", "verify"],
        ] {
            assert_eq!(named(words), words);
        }
        for noun in [&MANUAL, &DESKTOP, &SITE, &ORACLE, &PROTOCOL, &CORPUS, &SEED] {
            assert!(noun.shown, "{}", noun.name);
        }
        assert!(!GENERATE.shown);
    }

    /// Verifies: CLI-001, CLI-020. Technique: partition, a refusal of each
    /// kind the reader gives these commands. Oracle: specification (the
    /// reader's refusals, the usage status 3).
    #[test]
    fn a_wrong_command_line_of_the_product_s_commands_is_refused_with_the_usage_status() {
        let refused = |words: &[&str]| match read(words) {
            Err(error) => {
                assert_eq!(error.status, 3, "{words:?}");
                error.refusal
            }
            Ok(asked) => panic!("{words:?}: {asked:?}"),
        };
        // A noun alone, a former verb, a word no verb takes, a flag of
        // another verb, a path flag without its directory or with an
        // empty one.
        assert!(matches!(refused(&["manual"]), Refusal::MissingCommand));
        assert!(matches!(
            refused(&["manual", "check"]),
            Refusal::UnknownCommand { .. }
        ));
        assert!(matches!(
            refused(&["manual", "verify", "html"]),
            Refusal::ExtraOperand(word) if word == "html"
        ));
        assert!(matches!(
            refused(&["desktop", "build", "--pages", "x"]),
            Refusal::Scan(_)
        ));
        assert!(matches!(
            refused(&["oracle", "build", "--lock"]),
            Refusal::Scan(_)
        ));
        assert!(matches!(
            refused(&["seed", "build", "--store", ""]),
            Refusal::InvalidArgument { of, .. } if of == "--store"
        ));
        assert!(matches!(
            refused(&["oracles", "pin"]),
            Refusal::UnknownCommand { .. }
        ));
    }

    /// Verifies: decision 0082 (as the coordinator ruled on 2026-12-27:
    /// before 1.0 no former spelling is read or warned of). Technique:
    /// partition, every former noun and verb of these commands. Oracle:
    /// specification (a word the tree does not know, refused as unknown).
    #[test]
    fn every_former_spelling_of_the_product_s_commands_is_refused_as_unknown() {
        for (reached, word) in [
            (&["manual"][..], "check"),
            (&["manual"], "links"),
            (&["site"], "pin"),
            (&[], "oracles"),
            (&[], "wayland"),
            (&[], "pdf-lab"),
        ] {
            let words: Vec<std::ffi::OsString> = reached
                .iter()
                .chain([&word])
                .map(|spelled| std::ffi::OsString::from(*spelled))
                .collect();
            let error = atomos_arguments::read(
                &crate::task::grammar::PROGRAM,
                &words,
                &atomos_arguments::Environment::default(),
            )
            .expect_err("a former spelling is refused");
            assert!(
                matches!(
                    &error.refusal,
                    atomos_arguments::Refusal::UnknownCommand { word: refused, .. }
                        if refused.as_os_str() == std::ffi::OsStr::new(word)
                ),
                "{reached:?} {word}: {:?}",
                error.refusal
            );
        }
    }

    /// Verifies: CLI-070. Technique: boundary values, each summary's length
    /// against 72 columns. Oracle: specification (docs/cli/standard.md: a
    /// summary is one line of at most 72 columns, with no full stop).
    #[test]
    fn every_summary_of_the_product_s_commands_is_one_line_within_72_columns() {
        let mut commands = vec![
            &MANUAL, &DESKTOP, &SITE, &ORACLE, &PROTOCOL, &CORPUS, &SEED, &GENERATE,
        ];
        while let Some(command) = commands.pop() {
            assert!(command.summary.chars().count() <= 72, "{}", command.summary);
            assert!(!command.summary.ends_with('.'), "{}", command.summary);
            assert!(!command.summary.contains('\n'), "{}", command.summary);
            commands.extend(command.commands);
        }
    }
}
