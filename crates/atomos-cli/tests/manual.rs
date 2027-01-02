// SPDX-License-Identifier: Apache-2.0

//! Every example the manual shows is run or read (CONTRIBUTING §8a,
//! decision 0072): each block of `manual/src/`, read by the one reader of
//! the manual's blocks, `common::manual`.
//!
//! - **Its language.** A block is fenced as `console`, `yaml` or `text`:
//!   what is run, what is read, and what is shown as it is. Any other --
//!   `yml`, a fence that names nothing, a block indented and not fenced --
//!   would be checked by nothing, and is refused.
//! - **A configuration** (`yaml`) is one `{{#include}}` of a whole file in
//!   `manual/listings/`, read as `atomos validate` reads it in its reader's
//!   project -- the listing's project file with the administrator and the
//!   recovery key `atomos init` wrote after its lines, which no listing
//!   shows: a machine's file as a machine of its project; and `yaml refused
//!   <field>` is refused at that field.
//! - **A transcript** (`console`) shows a command and its output as trycmd
//!   writes one: `$ ` before each command, `? failed` or `? <status>` after
//!   it where it does not succeed, then what it prints -- standard output
//!   and standard error together, as a terminal shows them -- read by
//!   `common::transcript`, the reader of the documentation's transcripts
//!   too, and held by `atomos_testkit::transcript`'s one rule: `[..]`
//!   stands for one field of a line, `...` on a line of its own for lines
//!   left out. Each is run here, in a project made as its
//!   reader makes one -- `atomos init`, then the listing the page or the
//!   comment above the block names -- and what the program says is held to
//!   what the page shows: the page is a golden file, each output written
//!   into it as the bless writes it and the page held whole
//!   (`common::transcript::Pages`), so that a count the program says moves
//!   fails here with the page's difference and is written by `cargo xtask
//!   bless atomos-cli manual` in the commit that moves it.
//! - A transcript fenced ```` ```console,ignore ```` is not run here: it
//!   builds, boots or asks a person, and the line above it says why, after
//!   `stage 3:`. Stage 3 follows its page (`tests/acceptance/manual.rs`),
//!   and each is named in this test's output, so that what is not run here
//!   is never a silent count.

#[expect(
    dead_code,
    reason = "the manual's reader alone: this target runs nothing through `run`"
)]
mod common;

use std::path::Path;

use atomos_config::project;
use atomos_terminal_text::transcript::Status;
use atomos_testkit::timeout::Timeout;

use common::manual::{
    Block, LANGUAGES, MANUAL, PASSPHRASE, STAGE_3, blocks, blocks_of, listing_fault, pages,
    prepared, reader, readers_own,
};
use common::transcript::{Pages, SAID_LINES, Shown, page_written, said_on, shown, status_held};

/// The programs a transcript run in stage 3 may run: atomos, and how its
/// reader makes and enters the project's directory.
const FOLLOWED: [&str; 3] = ["atomos", "mkdir", "cd"];

/// What is wrong with a block's shape: its language, and for a
/// transcript, its listing, its commands and where it is run.
fn shape_faults(block: &Block) -> Vec<String> {
    let at = &block.at;
    let Some(language) = block.language().filter(|_| block.fenced) else {
        return vec![format!(
            "{at}: a block of the manual is fenced and names its language, one of {LANGUAGES:?}"
        )];
    };
    if language == "yml" {
        return vec![format!("{at}: `yml` is written `yaml`, which is read")];
    }
    if !LANGUAGES.contains(&language) {
        return vec![format!(
            "{at}: `{language}` is shown and checked by nothing: one of {LANGUAGES:?}"
        )];
    }
    if !block.is_transcript() {
        // A command is shown in a transcript, which a stage runs: never in a
        // block that nobody runs, where it goes stale unseen.
        return block
            .text
            .lines()
            .position(|line| line.trim_start().starts_with("$ "))
            .map(|line| {
                format!(
                    "{at}: line {} shows a command, `$ `, in a `{language}` block that nothing \
                     runs: a command is shown in a `console` transcript, run here or in stage 3",
                    line + 1
                )
            })
            .into_iter()
            .collect();
    }
    let mut faults = Vec::new();
    let commands = block.shown();
    if commands.is_empty() {
        faults.push(format!(
            "{at}: a transcript shows its commands, each after `$ `, and this one shows none"
        ));
    }
    if block.run_here() {
        match block.listing.as_deref() {
            None => faults.push(format!(
                "{at}: a transcript that is run needs the project it runs in: `listing: \
                 <directory in manual/listings>` in the front matter, or `<!-- listing: \
                 <directory> -->` just above it"
            )),
            Some(listing) => {
                faults.extend(listing_fault(listing).map(|why| format!("{at}: {why}")));
            }
        }
        faults.extend(
            commands
                .iter()
                .filter(|shown| shown.command.first().map(String::as_str) != Some("atomos"))
                .map(|shown| {
                    format!(
                        "{at}: runs `{}`, and a transcript that is run here runs atomos alone",
                        shown.command.join(" ")
                    )
                }),
        );
    } else {
        let said = block.said_above.as_deref().unwrap_or_default();
        if !said.starts_with(STAGE_3) || said.len() <= STAGE_3.len() + 1 {
            faults.push(format!(
                "{at}: a transcript nobody runs here says where it is run, just above it: \
                 `<!-- {STAGE_3} <what runs it, and why not here> -->`"
            ));
        }
        if let Some(listing) = block.listing.as_deref() {
            faults.extend(listing_fault(listing).map(|why| format!("{at}: {why}")));
        }
        faults.extend(
            commands
                .iter()
                .filter(|shown| {
                    !shown
                        .command
                        .first()
                        .is_some_and(|program| FOLLOWED.contains(&program.as_str()))
                })
                .map(|shown| {
                    format!(
                        "{at}: runs `{}`, and stage 3 follows a page's {FOLLOWED:?} alone",
                        shown.command.join(" ")
                    )
                }),
        );
    }
    faults
}

/// What is wrong with one configuration the manual shows: anything but a
/// single `{{#include}}` of a listing's file that is what the fence says,
/// read in the reader's project: its project file the listing's, `own` --
/// the reader's administrator and recovery key, [`own_of_a_reader`] --
/// after it.
fn configuration_fault(block: &Block, own: &str) -> Option<String> {
    let at = &block.at;
    let refused = match block.info.get(1..) {
        Some([word, field]) if word == "refused" => Some(field.as_str()),
        Some([]) | None => None,
        Some(other) => {
            return Some(format!(
                "{at}: a configuration's fence is `yaml`, or `yaml refused <field>`, not \
                 `yaml {}`",
                other.join(" ")
            ));
        }
    };
    let Some(included) = block
        .text
        .trim()
        .strip_prefix("{{#include ")
        .and_then(|rest| rest.strip_suffix("}}"))
        .filter(|path| !path.contains(':') && !path.contains('\n'))
    else {
        return Some(format!(
            "{at}: shows configuration of its own -- a block of the manual is one \
             {{{{#include <file>}}}} of a whole file in manual/listings/"
        ));
    };
    let file = block
        .page
        .parent()
        .unwrap_or(Path::new(MANUAL))
        .join(included.trim());
    let listings = Path::new(MANUAL).join("listings");
    let (Ok(file), Ok(listings)) = (file.canonicalize(), listings.canonicalize()) else {
        return Some(format!("{at}: includes {included}, which is not there"));
    };
    if !file.starts_with(&listings) {
        return Some(format!("{at}: includes {included}, which is no listing"));
    }
    let directory = file.parent().unwrap_or(&listings);
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let text = std::fs::read_to_string(&file).expect("readable");
    if let Some(machine) = name.strip_suffix(SETTINGS) {
        return settings_fault(
            at,
            (included, machine),
            (directory, &text),
            refused.is_some(),
        );
    }
    let checked = if name == project::FILE {
        project::read(at, &format!("{text}\n{own}")).map(drop)
    } else {
        let listed = std::fs::read_to_string(directory.join(project::FILE))
            .unwrap_or_else(|_| panic!("{at}: {included} is in no project"));
        let source = format!("{listed}\n{own}");
        let read = project::read(project::FILE, &source).unwrap_or_else(|error| {
            panic!(
                "{at}: the project of {included}: {}",
                atomos_error::said(&error)
            )
        });
        let Some(entry) = read.machines.iter().find(|entry| entry.file() == name) else {
            return Some(format!(
                "{at}: includes {included}, which its project names no machine of"
            ));
        };
        // This machine alone, as a command that builds it reads it: what
        // only every machine of the project says is the project's listing's.
        project::image(at, &text)
            .and_then(|machine| {
                project::assemble_every(&read, project::FILE, vec![(entry, at.to_owned(), machine)])
            })
            .map(drop)
    };
    match (checked, refused) {
        (Ok(()), None) => None,
        (Err(error), None) => Some(format!(
            "{at}: does not check out: {}",
            atomos_error::said(&error)
        )),
        (Ok(()), Some(_)) => Some(format!("{at}: is marked refused and checks out")),
        (Err(error), Some(expected)) => (expected != error.field()).then(|| {
            format!(
                "{at}: refused at {}, and the fence says {expected:?}",
                error.field()
            )
        }),
    }
}

/// The ending of a machine's settings file, `<machine>.settings.yaml`.
const SETTINGS: &str = ".settings.yaml";

/// What is wrong with the settings file `included` of the machine
/// `machine`, its `text` in the listing's `directory`: read as the
/// installer reads a single machine's settings, which name it, and a
/// machine of the listing's project. Settings are shown as they work: a
/// fence that marks them refused is a fault of its own.
fn settings_fault(
    at: &str,
    (included, machine): (&str, &str),
    (directory, text): (&Path, &str),
    marked_refused: bool,
) -> Option<String> {
    if marked_refused {
        return Some(format!(
            "{at}: a machine's settings are shown as they work, never refused"
        ));
    }
    let listed = std::fs::read_to_string(directory.join(project::FILE))
        .unwrap_or_else(|_| panic!("{at}: {included} is in no project"));
    let read = project::read(project::FILE, &listed).unwrap_or_else(|error| {
        panic!(
            "{at}: the project of {included}: {}",
            atomos_error::said(&error)
        )
    });
    if !read
        .machines
        .iter()
        .any(|entry| entry.name.value.host_name() == machine)
    {
        return Some(format!(
            "{at}: includes {included}, the settings of a machine its project names not"
        ));
    }
    match atomos_settings::Settings::read_for(text, atomos_settings::Naming::Itself) {
        Ok(settings) if settings.hostname.as_deref() == Some(machine) => None,
        Ok(settings) => Some(format!(
            "{at}: {included} names the machine {:?}, and its file is {machine}'s",
            settings.hostname
        )),
        Err(error) => Some(format!(
            "{at}: does not check out: {}",
            atomos_error::said(&error)
        )),
    }
}

/// What `atomos init` writes into a reader's project file after its own
/// lines -- the reader's administrator and the recovery key -- made once,
/// as a reader of the manual makes a project.
fn own_of_a_reader() -> String {
    let directory =
        atomos_testkit::shallow::directory("manual").expect("a directory of the test's own");
    let home = directory.path().join("home");
    std::fs::create_dir(&home).expect("a home of the reader's own");
    let project = prepared("get-started/first-image", directory.path(), &home);
    let written =
        std::fs::read_to_string(project.join(project::FILE)).expect("the reader's project");
    readers_own(&written).to_owned()
}

/// What is wrong with running one transcript, a line each: in a project
/// made as its reader makes it, every command as the page writes it, its
/// status held to the page's, and what it printed kept in `pages`, which
/// holds the page whole.
fn run(block: &Block, pages: &mut Pages) -> Vec<String> {
    let Some(listing) = &block.listing else {
        return vec![format!("{}: runs in no listing", block.at)];
    };
    // The kit's directory for a path read back, in /tmp itself, not
    // CARGO_TARGET_TMPDIR nor TMPDIR (rule 31): a transcript shows the
    // reader's paths -- the working directory where it lies, which no link
    // shortens -- and a deep one would run past the summary's frame
    // (decision 0028), so the output the page shows would depend on where
    // the repository or the temporary directory is.
    let directory =
        atomos_testkit::shallow::read_back("manual").expect("a directory of the test's own");
    let home = directory.path().join("home");
    std::fs::create_dir(&home).expect("a home of the reader's own");
    let project = prepared(listing, directory.path(), &home);
    let mut wrong = Vec::new();
    for (index, shown) in block.shown().into_iter().enumerate() {
        let Some((program, arguments)) = shown.command.split_first() else {
            continue;
        };
        if program != "atomos" {
            wrong.push(format!(
                "{}: runs `{program}`, and a transcript that is run here runs atomos alone",
                block.at
            ));
            continue;
        }
        // What the reader types where a command asks: the passphrase of
        // their administrator key, which init made under it, and the words
        // of a recovery key the command makes, back from their paper.
        let mut command = reader(common::released::alone(), &project, &home)
            .args(arguments)
            .stdin(format!("{PASSPHRASE}\n"))
            .timeout(Timeout::Start);
        let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
        if let Some(typing_back) = common::recovery::typing_back(&project, &words) {
            command = command.answering(typing_back);
        }
        let ran = command
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        wrong.extend(status_held(&block.at, &shown, &ran));
        pages.record(block, index, &ran.stdout);
    }
    wrong
}

#[test]
fn every_block_the_manual_shows_is_run_or_read() {
    let mut wrong = Vec::new();
    let (mut run_here, mut read, mut elsewhere) = (0, 0, Vec::new());
    let mut printed = Pages::new(Path::new(MANUAL));
    let own = own_of_a_reader();
    for page in pages() {
        for block in blocks(&page) {
            let faults = shape_faults(&block);
            if !faults.is_empty() {
                wrong.extend(faults);
                continue;
            }
            if block.language() == Some("yaml") {
                read += 1;
                wrong.extend(configuration_fault(&block, &own));
            } else if block.run_here() {
                run_here += 1;
                wrong.extend(run(&block, &mut printed));
            } else if block.is_transcript() {
                elsewhere.push(format!(
                    "{}: {}",
                    block.at,
                    block.said_above.as_deref().unwrap_or_default()
                ));
            }
        }
    }
    // Each page whose transcripts ran held whole to what they printed.
    wrong.extend(printed.held());
    // What is run elsewhere, by name: never a silent count (§10).
    for named in &elsewhere {
        println!("not run here: {named}");
    }
    assert!(run_here > 0, "the manual shows no transcript to run");
    assert!(read > 0, "the manual shows no configuration to read");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The blocks of a page of the test's own, `text`.
fn read_as_a_page(text: &str) -> Vec<Block> {
    blocks_of(&Path::new(MANUAL).join("src/test/page.md"), text)
}

/// The first block of a page of the test's own, `text`, run: what is
/// wrong, and the page as the bless writes it from what the block printed.
fn run_alone(text: &str) -> (Vec<String>, String) {
    let block = read_as_a_page(text).remove(0);
    let mut pages = Pages::new(Path::new(MANUAL));
    let wrong = run(&block, &mut pages);
    let written = page_written(text, pages.of(&block.page)).expect("the page written");
    (wrong, written)
}

#[test]
fn a_block_is_what_mdbook_renders_indented_in_a_list_fenced_with_tildes_or_under_a_blank_line() {
    let found = read_as_a_page(
        "---\ntype: tutorial\nlisting: get-started/first-image\n---\n\n# A page\n\n\
         1. A step:\n\n   ```console\n   $ atomos validate\n   ```\n\n\
         <!-- listing: refused/first-image-mistake -->\n\n~~~console\n$ atomos validate\n~~~\n\n\
         \x20   an indented block\n\n<div>no comment</div>\n\n```console,ignore\n$ atomos build\n```\n\n\
         ```\nnothing named\n```\n",
    );
    assert_eq!(found.len(), 5, "{found:#?}");
    let indented = &found[0];
    assert_eq!(indented.at, "test/page.md:10");
    assert!(indented.run_here());
    assert_eq!(
        indented.text, "$ atomos validate\n",
        "the list's indentation is gone"
    );
    assert_eq!(
        indented.shown()[0].command,
        ["atomos", "validate"],
        "an indented command is a command"
    );
    assert_eq!(indented.listing.as_deref(), Some("get-started/first-image"));
    let tildes = &found[1];
    assert!(tildes.run_here(), "a fence of tildes is a fence");
    assert_eq!(
        tildes.listing.as_deref(),
        Some("refused/first-image-mistake"),
        "a comment above a blank line is the block's"
    );
    assert!(!found[2].fenced && found[2].language().is_none());
    assert_eq!(
        found[3].said_above, None,
        "an HTML block that is no comment says nothing of the block under it"
    );
    assert!(found[3].is_transcript() && !found[3].run_here());
    assert_eq!(found[4].language(), None);
}

#[test]
fn a_block_of_no_language_it_checks_is_refused() {
    let found = read_as_a_page(
        "# A page\n\n```yml\nname: x\n```\n\n```toml\nx = 1\n```\n\n    indented\n\n```\nbare\n\
         ```\n\n```text\nshown as it is\n```\n",
    );
    let faults: Vec<Vec<String>> = found.iter().map(shape_faults).collect();
    assert_eq!(
        faults[0],
        ["test/page.md:3: `yml` is written `yaml`, which is read"]
    );
    assert!(
        faults[1][0].contains("`toml` is shown and checked by nothing"),
        "{faults:?}"
    );
    assert!(
        faults[2][0].contains("is fenced and names its language"),
        "{faults:?}"
    );
    assert!(
        faults[3][0].contains("is fenced and names its language"),
        "{faults:?}"
    );
    assert!(faults[4].is_empty(), "{faults:?}");
}

#[test]
fn a_command_outside_a_transcript_is_refused() {
    let found = read_as_a_page(
        "# A page\n\n```text\nshown as it is\n  $ atomos build\n```\n\n\
         ```text\nA price of $ 5 is no command.\n```\n",
    );
    assert_eq!(
        shape_faults(&found[0]),
        [
            "test/page.md:3: line 2 shows a command, `$ `, in a `text` block that nothing runs: \
             a command is shown in a `console` transcript, run here or in stage 3"
        ]
    );
    assert_eq!(shape_faults(&found[1]), Vec::<String>::new());
}

#[test]
fn a_configuration_is_read_in_its_reader_s_project_with_their_administrator() {
    // The intranet server of the office's project says where a version
    // pushed to it arrives from, which only a project that admits an
    // administrator says: the reader's, whom init admitted.
    // The page sits in a directory of the manual's, as an include is
    // resolved from where it is.
    let block = blocks_of(
        &Path::new(MANUAL).join("src/get-started/page.md"),
        "# A page\n\n```yaml\n{{#include ../../listings/projects/office-machines/intranet.atomos.yaml}}\n```\n",
    )
    .remove(0);
    assert_eq!(configuration_fault(&block, &own_of_a_reader()), None);
    let alone = configuration_fault(&block, "").expect("refused without an administrator");
    assert!(
        alone.contains("updates: how versions reach a machine no version is pushed to"),
        "{alone}"
    );
}

#[test]
fn a_machine_s_settings_are_read_as_the_installer_reads_them_for_a_machine_of_the_project() {
    let shown = |fence: &str| {
        blocks_of(
            &Path::new(MANUAL).join("src/guides/networking/page.md"),
            &format!(
                "# A page\n\n```{fence}\n{{{{#include \
                 ../../../listings/networking/office-networks/gw.settings.yaml}}}}\n```\n"
            ),
        )
        .remove(0)
    };
    assert_eq!(
        configuration_fault(&shown("yaml"), &own_of_a_reader()),
        None
    );
    assert_eq!(
        configuration_fault(&shown("yaml refused hostname"), &own_of_a_reader()).as_deref(),
        Some(
            "guides/networking/page.md:3: a machine's settings are shown as they work, never \
             refused"
        )
    );
    let directory = Path::new(MANUAL).join("listings/networking/office-networks");
    let at = ("at", "gw.settings.yaml");
    assert_eq!(
        settings_fault(
            at.0,
            (at.1, "gw"),
            (&directory, "hostname: intranet\n"),
            false
        ),
        Some(
            "at: gw.settings.yaml names the machine Some(\"intranet\"), and its file is gw's"
                .to_owned()
        )
    );
    assert!(
        settings_fault(
            at.0,
            (at.1, "gw"),
            (&directory, "hostname: gw\nnetworks: 3\n"),
            false
        )
        .is_some_and(|fault| fault.starts_with("at: does not check out: ")),
    );
    assert_eq!(
        settings_fault(
            at.0,
            ("lab.settings.yaml", "lab"),
            (&directory, "hostname: lab\n"),
            false
        ),
        Some(
            "at: includes lab.settings.yaml, the settings of a machine its project names not"
                .to_owned()
        )
    );
}

#[test]
fn an_administrator_s_first_tasks_are_written_each_with_blocks_that_are_run_or_read() {
    // What an administrator asks the manual first -- a person and their
    // key, a network and a static address, a service and where a program
    // of their own runs, a kiosk, a warning, a build that failed -- is
    // written, never a planned page: each task page shows blocks the test
    // above runs or reads; the service's page, prose since a service's
    // `package` was struck (2026-12-24) and its example with it, the
    // overviews and the explanation they lead through are written too.
    // That the first page reaches each is the manual's build's to refuse.
    let tasks = [
        "get-started/network-and-service.md",
        "guides/projects/create-a-project.md",
        "guides/projects/acknowledge-a-warning.md",
        "guides/users/add-users-and-ssh-keys.md",
        "guides/users/manage-administrators.md",
        "guides/networking/define-networks-and-vlans.md",
        "guides/services/choose-where-a-program-runs.md",
        "guides/services/run-a-kiosk.md",
        "guides/building/troubleshoot-a-build.md",
    ];
    let between = [
        "guides/services/expose-a-service.md",
        "guides/projects/index.md",
        "guides/users/index.md",
        "guides/networking/index.md",
        "guides/services/index.md",
        "concepts/closed-by-default.md",
    ];
    for page in tasks.iter().chain(&between) {
        let path = Path::new(MANUAL).join("src").join(page);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{page}: {}", atomos_error::said(&error)));
        let front = text.split("---\n").nth(1).unwrap_or_default();
        assert!(
            front.contains("type: ") && !front.contains("status: planned"),
            "{page} is written: {front}"
        );
        if tasks.contains(page) {
            assert!(!blocks_of(&path, &text).is_empty(), "{page} shows a block");
        }
    }
}

#[test]
fn a_transcript_runs_commands_in_a_listing_or_says_where_it_is_run() {
    let found = read_as_a_page(
        "# A page\n\n```console\nno command\n```\n\n```console\n$ atomos validate\n```\n\n\
         <!-- listing: ../../etc -->\n```console\n$ ls\n```\n\n<!-- listing: nowhere -->\n\
         ```console\n$ atomos validate\n```\n\n```console,ignore\n$ atomos build\n```\n\n\
         <!-- stage 3: it builds -->\n```console,ignore\n$ rm -rf build\n```\n\n\
         <!-- stage 3: it builds -->\n```console,ignore\n$ mkdir a\n$ cd a\n$ atomos build\n```\n",
    );
    let faults: Vec<Vec<String>> = found.iter().map(shape_faults).collect();
    assert_eq!(
        faults[0],
        [
            "test/page.md:3: a transcript shows its commands, each after `$ `, and this one shows \
             none",
            "test/page.md:3: a transcript that is run needs the project it runs in: `listing: \
             <directory in manual/listings>` in the front matter, or `<!-- listing: <directory> \
             -->` just above it",
        ]
    );
    assert!(
        faults[1][0].contains("needs the project it runs in"),
        "{faults:?}"
    );
    assert!(
        faults[2][0].contains("\"../../etc\" is no path of names under manual/listings/"),
        "{faults:?}"
    );
    assert!(faults[2][1].contains("runs `ls`"), "{faults:?}");
    assert!(
        faults[3][0].contains("manual/listings/nowhere is no project"),
        "{faults:?}"
    );
    assert!(faults[4][0].contains("says where it is run"), "{faults:?}");
    assert!(
        faults[5][0].contains("stage 3 follows a page's [\"atomos\", \"mkdir\", \"cd\"] alone"),
        "{faults:?}"
    );
    assert!(faults[6].is_empty(), "{faults:?}");
}

#[test]
fn a_block_reads_as_its_commands_each_with_its_status_and_its_output() {
    let block = "$ atomos validate\n? failed\nerror: here\n$ atomos lock update\n? 3\nnothing \
                 changed\n$ atomos completion bash\n? not a status\ncomplete\n";
    assert_eq!(
        shown(block),
        [
            Shown {
                command: vec!["atomos".into(), "validate".into()],
                status: Status::Fails,
                output: "error: here\n".into(),
            },
            Shown {
                command: vec!["atomos".into(), "lock".into(), "update".into()],
                status: Status::Exits(3),
                output: "nothing changed\n".into(),
            },
            Shown {
                command: vec!["atomos".into(), "completion".into(), "bash".into()],
                status: Status::Fails,
                output: "complete\n".into(),
            },
        ]
    );
    assert_eq!(shown("output before any command\n"), Vec::<Shown>::new());
}

#[test]
fn a_quoted_value_of_a_transcript_s_command_is_one_word() {
    // The first image's page gives its organisation and title quoted, as a
    // reader types them into a shell.
    assert_eq!(
        shown("$ atomos init --organisation \"Example Workshop\" --title 'My image'\n")[0].command,
        [
            "atomos",
            "init",
            "--organisation",
            "Example Workshop",
            "--title",
            "My image"
        ]
    );
}

#[test]
fn a_transcript_without_a_listing_or_of_another_program_is_refused() {
    let page = |text: &str| read_as_a_page(text).remove(0);
    let mut printed = Pages::new(Path::new(MANUAL));
    let nowhere = page("# A\n\n```console\n$ atomos validate\n```\n");
    assert_eq!(
        run(&nowhere, &mut printed),
        ["test/page.md:3: runs in no listing"]
    );
    let other = page("---\nlisting: get-started/first-image\n---\n# A\n\n```console\n$ ls\n```\n");
    assert_eq!(
        run(&other, &mut printed),
        ["test/page.md:6: runs `ls`, and a transcript that is run here runs atomos alone"]
    );
    assert_eq!(printed.of(&other.page), [], "nothing ran, nothing to write");
}

#[test]
fn a_transcript_that_says_another_status_or_another_output_is_named() {
    let page = |listing: &str, block: &str| {
        format!("---\nlisting: {listing}\n---\n# A\n\n```console\n{block}```\n")
    };
    let shown = page(
        "get-started/first-image",
        "$ atomos validate\n? 3\nsomething else\n",
    );
    let (found, written) = run_alone(&shown);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(
        found[0].lines().next(),
        Some("test/page.md:6: `atomos validate` exits with Some(0), and the page says 3")
    );
    // What it said comes with it, below the line -- its last lines alone
    // where it said more than a screen.
    assert!(
        found[0].contains("\n  on its output:\n    ")
            || found[0].contains("\n  on its output, its last 40 lines of "),
        "{}",
        found[0]
    );
    // The other output is the page's difference: the page as the bless
    // writes it shows what the program said, its status line as it was.
    assert!(
        written.starts_with(
            "---\nlisting: get-started/first-image\n---\n# A\n\n```console\n$ atomos validate\n? \
             3\nValidate ./first-image.atomos.yaml \u{b7} 6 steps\n"
        ) && !written.contains("something else"),
        "{written}"
    );
    let (refused, _) = run_alone(&page(
        "refused/first-image-mistake",
        "$ atomos validate\n...\n",
    ));
    assert_eq!(refused.len(), 1, "{refused:#?}");
    assert_eq!(
        refused[0].lines().next(),
        Some("test/page.md:6: `atomos validate` exits with Some(1), and the page says it succeeds")
    );
    // Why it failed is there to read: the error it said, under its
    // entry's label.
    assert!(
        refused[0]
            .lines()
            .any(|line| line.starts_with("    error[schema-mismatch]: ")),
        "{}",
        refused[0]
    );
    let (passed, _) = run_alone(&page(
        "get-started/first-image",
        "$ atomos validate\n? failed\n...\n",
    ));
    assert_eq!(passed.len(), 1, "{passed:#?}");
    assert_eq!(
        passed[0].lines().next(),
        Some("test/page.md:6: `atomos validate` exits with Some(0), and the page says it fails")
    );
}

#[test]
fn a_field_on_a_page_is_one_field_and_never_the_rest_of_a_line() {
    let page = |block: &str| {
        format!("---\nlisting: get-started/first-image\n---\n# A\n\n```console\n{block}```\n")
    };
    let holding = page("$ atomos validate\nValidate [..] \u{b7} 6 steps\n...\n");
    assert_eq!(run_alone(&holding), (Vec::new(), holding.clone()));
    // What a wide `[..]` passed: a line of several words, as one. The page
    // does not hold, and the bless writes the line as the program said it,
    // the field standing for its one word.
    let wide = page("$ atomos validate\n[..]\n...\n");
    let (wrong, written) = run_alone(&wide);
    assert_eq!(wrong, Vec::<String>::new());
    assert_eq!(
        written,
        page("$ atomos validate\n[..] ./first-image.atomos.yaml \u{b7} 6 steps\n...\n")
    );
}

#[test]
fn what_a_command_said_is_shown_by_its_last_lines() {
    assert_eq!(said_on("its output", b""), "");
    assert_eq!(
        said_on("its output", b"one\ntwo\n"),
        "\n  on its output:\n    one\n    two"
    );
    let many = (1..=SAID_LINES + 5)
        .map(|n| format!("line {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let said = said_on("standard error", many.as_bytes());
    let mut lines = said.lines().skip(1);
    assert_eq!(
        lines.next(),
        Some(
            format!(
                "  on standard error, its last {SAID_LINES} lines of {}:",
                SAID_LINES + 5
            )
            .as_str()
        )
    );
    assert_eq!(lines.next(), Some("    line 6"));
    assert_eq!(
        lines.last(),
        Some(format!("    line {}", SAID_LINES + 5).as_str())
    );
    assert_eq!(said.lines().count(), SAID_LINES + 2);
}

#[test]
fn a_transcript_runs_where_its_reader_is_after_atomos_init() {
    // The reader's project after `atomos init`: an administrator, the
    // vault, the keys -- which the listing does not show, and what the
    // program says depends on.
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let home = directory.path().join("home");
    std::fs::create_dir(&home).expect("a home");
    let project = prepared("get-started/first-image", directory.path(), &home);
    assert!(project.ends_with("first-image"), "named as its project is");
    assert!(project.join("atomos.project.vault").is_file());
    assert!(project.join("atomos.project.keys").is_dir());
    let file = std::fs::read_to_string(project.join("atomos.project.yaml")).expect("written");
    let listing = Path::new(MANUAL).join("listings/get-started/first-image");
    let shown = std::fs::read_to_string(listing.join("atomos.project.yaml")).expect("listed");
    assert!(
        file.starts_with(&shown) && file.contains("\nadministrators:\n  - name: reader\n"),
        "the listing, and the reader's administrator after it:\n{file}"
    );
    assert_eq!(
        std::fs::read(project.join("first-image.atomos.yaml")).expect("written"),
        std::fs::read(listing.join("first-image.atomos.yaml")).expect("listed"),
        "the listing's machine, over the one init wrote"
    );
    // And a listing's machine for a mistake, over the same project.
    common::manual::overlaid("refused/first-image-mistake", &project);
    let mistake = std::fs::read_to_string(project.join("first-image.atomos.yaml")).expect("read");
    assert!(mistake.contains("sleep: alowed"), "{mistake}");
    let again = std::fs::read_to_string(project.join("atomos.project.yaml")).expect("written");
    assert_eq!(again.matches("administrators:").count(), 1, "{again}");
}

#[test]
fn atomos_init_writes_the_project_file_the_first_tutorial_shows() {
    // The tutorial's project is what `atomos init` writes in a directory of
    // its name, apart from the administrator it lists, which is each reader's
    // own: the listing goes stale the moment init writes another file.
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let project = directory.path().join("first-image");
    std::fs::create_dir(&project).expect("the project's directory");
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
    let ran = reader(common::released::alone(), &project, directory.path())
        .args(arguments)
        .stdin(format!("{PASSPHRASE}\n{PASSPHRASE}\n"))
        .answering(
            common::recovery::typing_back(&project, &arguments)
                .expect("init makes the project's recovery key"),
        )
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(ran.status.success(), "{said}");
    let listing = Path::new(MANUAL).join("listings/get-started/first-image");
    let written = std::fs::read_to_string(project.join("atomos.project.yaml")).expect("written");
    let shown = std::fs::read_to_string(listing.join("atomos.project.yaml")).expect("listed");
    // The organisation and the title are facts only the reader knows (Q-504):
    // the tutorial gives them to init, which writes them as given. The
    // administrator and the recovery key are inserted after the last entry,
    // above the file's closing comment, which stays the last.
    let (entries, closing) = shown.rsplit_once("\n\n#").expect("a closing comment");
    assert!(
        written.starts_with(&format!("{entries}\n\nadministrators:"))
            && written.ends_with(&format!("\n\n#{closing}")),
        "manual/listings/get-started/first-image/atomos.project.yaml is not what atomos init \
         writes around the administrator; it writes:\n{written}"
    );
    assert!(project.join("first-image.atomos.yaml").is_file(), "{said}");
}

#[test]
#[should_panic(expected = "is a link, and a listing holds files alone")]
fn a_listing_that_holds_a_link_is_refused() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let listing = directory.path().join("listing");
    std::fs::create_dir(&listing).expect("made");
    std::os::unix::fs::symlink("/", listing.join("root")).expect("linked");
    common::manual::copied(&listing, &directory.path().join("copy"));
}
