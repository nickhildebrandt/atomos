// SPDX-License-Identifier: Apache-2.0

//! `atomos init`, as somebody starting a project runs it (Q-223): in a
//! directory named for the machine, the passphrase from standard input as a
//! script gives it.

#[expect(
    dead_code,
    reason = "`run`, a summary read back and a page's commands: this target makes its \
              directories itself"
)]
mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use common::run;

/// A directory of this test's own, named as a project is, in a parent of
/// the test's own: the parent, and the directory.
fn named_directory(name: &str) -> (tempfile::TempDir, PathBuf) {
    let parent = tempfile::Builder::new()
        .prefix(&format!("atomos-init-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = parent.path().join(name);
    std::fs::create_dir(&at).expect("a directory");
    (parent, at)
}

const PHRASE: &str = "a passphrase for the new project";

/// The project `atomos init` made in `at`, with its organisation and its
/// title written where init left them as comments -- facts only the person
/// knows, which `atomos validate` asks for until they are there (Q-504).
fn facts_written(at: &Path) {
    let file = at.join("atomos.project.yaml");
    let made = std::fs::read_to_string(&file).expect("made");
    let written: String = made
        .lines()
        .map(|line| {
            if line.starts_with("# organisation: ") {
                "organisation: Example Studio\n".to_owned()
            } else if line.starts_with("# title: ") {
                "title: The studio's machines\n".to_owned()
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    assert_ne!(written, made, "init leaves both as comments:\n{made}");
    std::fs::write(&file, written).expect("written");
}

#[test]
fn a_path_wider_than_the_summary_s_column_is_said_whole_and_read_back_whole() {
    // Without a terminal, at the hundred columns a log has: a project whose
    // paths no column beside a label has room for. Each is said whole, on
    // lines of its own from the frame's left edge, and the frame holds
    // around the rest (decision 0028); read back as the acceptance tests
    // read a build's.
    let (_parent, deep) =
        named_directory("a-directory-named-at-such-length-that-no-column-holds-its-paths");
    let at = deep.join("gw");
    std::fs::create_dir(&at).expect("the project's directory");
    // Told no headcount: the site is written without one, said among what
    // is next, and asked for by `validate` (decision 0154).
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    assert!(
        said.contains("how many work from the site: write it in the project's file"),
        "{said}"
    );
    let (ok, asked) = run(&at, &["--yes", "validate"], &[]);
    assert!(
        !ok && asked.contains("`sites.people` is not written")
            && asked.contains("people: <count>  # how many people work from the site"),
        "{asked}"
    );
    // The administrator's key, made in the project's directory: wider than
    // the whole frame, so on a line of its own under its row, past the
    // frame's right edge, and what follows it on the next.
    let key = common::administrator_key(&at).display().to_string();
    assert!(key.len() > 100, "wider than the frame: {key}");
    assert_eq!(
        common::summary::report_line(&said, "Key"),
        format!("{key}, made now"),
        "{said}"
    );
    assert!(
        said.lines()
            .any(|line| line == format!("\u{2502} {key}, \u{2502}")),
        "on one line, never cut:\n{said}"
    );
    assert_eq!(
        common::summary::report_line(&said, "Secure Boot"),
        "db key and certificate made in ./atomos.project.keys",
        "{said}"
    );
    let framed: Vec<&str> = said
        .lines()
        .skip_while(|line| !line.starts_with('\u{250c}'))
        .take_while(|line| !line.starts_with('\u{2514}'))
        .collect();
    assert!(
        framed
            .iter()
            .filter(|line| !line.contains(&key))
            .all(|line| line.chars().count() == 100),
        "{said}"
    );
}

#[test]
fn a_project_made_by_init_validates_and_its_secrets_stay_out_of_git() {
    let (_parent, at) = named_directory("Office-GW");
    std::fs::write(at.join(".gitignore"), "target/").expect("one there already");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    // A project, and its one machine named after the directory, as a name
    // and a host name both take it.
    assert!(at.join("atomos.project.yaml").is_file(), "{said}");
    assert!(at.join("office-gw.atomos.yaml").is_file(), "{said}");
    let mode = |path: &Path| std::fs::metadata(path).expect("there").permissions().mode() & 0o777;
    assert_eq!(mode(&at.join("atomos.project.vault")), 0o600);
    assert_eq!(mode(&at.join("atomos.project.keys")), 0o700);
    // The project's Secure Boot db key, the builder's alone, and its
    // certificate (Q-405), in the project's keys: what every build of every
    // machine of it signs with.
    let project_keys = at.join("atomos.project.keys");
    assert_eq!(mode(&project_keys.join("secure-boot-db.key")), 0o600);
    assert_eq!(mode(&project_keys.join("secure-boot-db.crt")), 0o644);
    assert!(
        said.contains("db key and certificate made in ./atomos.project.keys"),
        "{said}"
    );
    // The machine's own directory holds its own PCR policy key (decision
    // 0065) and nothing else: what its images sign the policy with, made
    // here so that no build makes one unasked.
    let machine_keys = project_keys.join("office-gw");
    assert_eq!(mode(&machine_keys), 0o700);
    assert_eq!(mode(&machine_keys.join("pcr-policy.key")), 0o600);
    let mut held: Vec<String> = std::fs::read_dir(&machine_keys)
        .expect("the machine's keys")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    held.sort();
    assert_eq!(held, ["pcr-policy.key"], "the machine's own key alone");
    assert!(said.contains("pcr-policy.key made in"), "{said}");
    assert_eq!(
        std::fs::read_to_string(at.join(".gitignore")).expect("there"),
        "target/\n# The private halves of the keys atomos makes.\n/atomos.project.keys/\n",
        "the keys, and not the vault, which is committed"
    );
    // What it wrote is a project, taken from the directory as it is once
    // the person wrote the facts only they know -- and asked for them
    // before.
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(
        !ok && said.contains("`organisation` is not written")
            && said.contains("`title` is not written"),
        "{said}"
    );
    facts_written(&at);
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok && said.contains("office-gw.atomos.yaml"), "{said}");
    // A second init where there is one is refused.
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    // Each named, in the order of their names, whatever order the file
    // system lists them in.
    assert!(
        !ok && said.contains(
            "holds a configuration already -- atomos.project.vault, atomos.project.yaml, \
             office-gw.atomos.yaml --"
        ),
        "{said}"
    );
}

#[test]
fn a_vault_there_already_is_refused_and_kept_as_it_is() {
    // init takes back out what it made where it cannot finish; a vault of
    // before is never what it made, so it does not start beside one.
    let (_parent, at) = named_directory("lab");
    let vault = at.join("atomos.project.vault");
    std::fs::write(&vault, "a vault of before").expect("written");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(
        !ok && said.contains("holds a configuration already")
            && said.contains("atomos.project.vault"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(&vault).expect("still there"),
        "a vault of before"
    );
    assert!(
        !at.join("atomos.project.yaml").exists(),
        "nothing made: {said}"
    );
}

#[test]
fn a_weak_passphrase_leaves_nothing_behind_to_start_again_from() {
    let (_parent, at) = named_directory("lab");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &["lab", "lab"],
    );
    assert!(!ok && said.contains("too weak"), "{said}");
    assert!(
        std::fs::read_dir(&at).expect("readable").next().is_none(),
        "nothing left: {said}"
    );
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
}

/// Verifies: REQ-VAULT-287. Technique: scenario. Oracle: specification.
/// A founding cut short after the vault is written -- the recovery key's
/// file cannot be written in a directory that is read-only -- takes back everything init made, the vault
/// and its lock's directory among them, so that init runs again from
/// nothing.
#[test]
fn a_founding_cut_short_after_its_vault_leaves_nothing_behind() {
    let (parent, at) = named_directory("lab");
    let unwritable = parent.path().join("unwritable");
    std::fs::create_dir(&unwritable).expect("a directory");
    std::fs::set_permissions(&unwritable, std::fs::Permissions::from_mode(0o500))
        .expect("read-only");
    let nowhere = unwritable.join("recovery.key");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
            "--recovery-key-file",
            nowhere.to_str().expect("a path in UTF-8"),
        ],
        &[PHRASE, PHRASE],
    );
    std::fs::set_permissions(&unwritable, std::fs::Permissions::from_mode(0o700))
        .expect("writable again");
    assert!(!ok && said.contains("recovery.key"), "{said}");
    let left: Vec<_> = std::fs::read_dir(&at)
        .expect("readable")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    // Only the person's key, made where they had none: theirs, not the
    // project's, kept where this test keeps it.
    assert_eq!(left, [".administrator"], "{said}");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
}

/// Technique: fault injection -- the vault's lock cannot be taken, a file
/// standing where its directory goes, after init wrote the project's and
/// the machine's files. Oracle: specification (REQ-CONFIG-723): both are
/// taken back out, the file that stood there is kept, and the lock is
/// named.
#[test]
fn a_vault_lock_that_cannot_be_taken_takes_back_the_files_init_wrote() {
    let (_parent, at) = named_directory("lab");
    std::fs::write(at.join("atomos.project.keys"), "a file of the person's\n").expect("written");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(!ok && said.contains("atomos.project.keys"), "{said}");
    let mut left: Vec<_> = std::fs::read_dir(&at)
        .expect("readable")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    left.sort();
    // The file that stood there alone: not init's to take away. The
    // person's key is made only once the lock is held.
    assert_eq!(left, ["atomos.project.keys"], "{said}");
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.keys")).expect("kept"),
        "a file of the person's\n"
    );
}

#[test]
fn what_is_there_already_is_kept_and_said_and_a_directory_that_is_not_there_is_refused() {
    let (_parent, at) = named_directory("kept");
    // The keys directory made by hand, and a .gitignore that says it.
    std::fs::create_dir(at.join("atomos.project.keys")).expect("made");
    std::fs::set_permissions(
        at.join("atomos.project.keys"),
        std::fs::Permissions::from_mode(0o700),
    )
    .expect("the operator's alone");
    let gitignore = "/atomos.project.keys/\n";
    std::fs::write(at.join(".gitignore"), gitignore).expect("written");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    assert_eq!(
        common::summary::report_line(&said, ".gitignore"),
        "said it already",
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(at.join(".gitignore")).expect("there"),
        gitignore,
        "nothing said twice"
    );
    // Named, and not there.
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
            "missing",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(!ok && said.contains("reading missing"), "{said}");
}

#[test]
fn the_project_s_consent_is_asked_and_never_given_for_anybody() {
    // Q-521: under `--yes` nobody is there to ask, and nothing answers for
    // the person -- refused before anything is written.
    let (_parent, at) = named_directory("consent");
    let (ok, said) = run(
        &at,
        &["--yes", "init", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(
        !ok && said.contains("say --proprietary true or --proprietary false"),
        "{said}"
    );
    assert!(
        std::fs::read_dir(&at).expect("readable").next().is_none(),
        "nothing made: {said}"
    );
    // Asked, a line that is neither answer -- a passphrase meant for the
    // next question -- is refused without saying it.
    let (ok, said) = run(
        &at,
        &["init", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE, PHRASE],
    );
    assert!(
        !ok && said.contains("was answered with none of true, false"),
        "{said}"
    );
    assert!(!said.contains(PHRASE), "the answer is not said: {said}");
    assert!(
        std::fs::read_dir(&at).expect("readable").next().is_none(),
        "nothing made: {said}"
    );
    // Asked and answered `false`: written so, and the installation the
    // project's one machine is raises what it goes without, which the
    // project acknowledges before it builds.
    let (ok, said) = run(
        &at,
        &["init", "--mail", "ada@example.org", "--people", "4"],
        &["false", PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("written");
    assert!(project.contains("\nproprietary: false\n"), "{project}");
    facts_written(&at);
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(!ok && said.contains("proprietary-left-out"), "{said}");
}

/// The copy of a new project's `AGENTS.md` the manual shows, in its
/// tutorial's project: every project's is held to it. It is the listing's
/// file rather than one under `tests/golden/`, as the manual includes
/// nothing outside `manual/listings/`.
const AGENTS_COPY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../manual/listings/get-started/first-image/AGENTS.md"
);

#[test]
fn a_new_project_s_agents_md_is_the_manual_s_copy_and_names_commands_the_command_line_takes() {
    // REQ: decision 0277 §10 (F4) -- every new project's AGENTS.md, from
    // one source with the manual, naming the loop's commands. Technique:
    // a golden copy for the file (the manual's, which a page shows), and
    // every command it names, in blocks and prose alike, put to the
    // grammar. Oracle: the manual's copy, and `atomos_cli::command`, the
    // parser the program parses with.
    let (_parent, at) = named_directory("agents");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    assert_eq!(
        common::summary::report_line(&said, "AGENTS.md"),
        "written: the loop and the limits for agents",
        "{said}"
    );
    let written = std::fs::read_to_string(at.join("AGENTS.md")).expect("written");
    let mode = std::fs::metadata(at.join("AGENTS.md"))
        .expect("there")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o644, "read by whoever reads the project");
    atomos_testkit::golden::held(AGENTS_COPY, &written);
    let named = common::command_lines::shown_on_page("AGENTS.md", &written);
    let wrong: Vec<String> = named
        .iter()
        .filter_map(common::command_lines::refused)
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // The loop's two commands of decision 0277 §10's interface are among
    // them, and the one an agent never runs is named as such.
    let commands: Vec<String> = named
        .iter()
        .map(|command| {
            command
                .words
                .iter()
                .take(2)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    for name in ["atomos validate", "atomos test", "atomos publish"] {
        assert!(
            commands.iter().any(|command| command == name),
            "{name}: {commands:?}"
        );
    }
}

#[test]
fn a_person_s_agents_md_keeps_what_they_wrote_and_gains_the_loop_and_the_limits_after_it() {
    // REQ: "a file atomos changes keeps what a person wrote" (the schema's
    // README) for the project's AGENTS.md (decision 0277 §10). Technique:
    // the partition of a project directory that holds a person's
    // AGENTS.md already. Oracle: the rule itself -- their bytes first and
    // whole, then the manual's copy.
    let (_parent, at) = named_directory("theirs");
    let theirs = "# Our conventions\n\nFormat with `cargo fmt` before every commit.\n";
    std::fs::write(at.join("AGENTS.md"), theirs).expect("written");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    assert_eq!(
        common::summary::report_line(&said, "AGENTS.md"),
        "the loop and the limits for agents added after what it says",
        "{said}"
    );
    let written = std::fs::read_to_string(at.join("AGENTS.md")).expect("there");
    let copy = std::fs::read_to_string(AGENTS_COPY).expect("the manual's copy");
    assert_eq!(written, format!("{theirs}\n{copy}"));
}

#[test]
fn the_configuration_s_words_agents_md_names_are_the_ones_validate_reads() {
    // REQ: decision 0277 §10 -- the limits an agent keeps name a test
    // turned round, `holds: false`, and an `acknowledge` entry; before 1.0
    // a renamed key is refused at its line (decision 0082), and an agent
    // told a former word would be misled. Technique: each word written as
    // the file names it into a project `atomos init` made -- a project that
    // takes nothing proprietary, whose warning wants an acknowledgement.
    // Oracle: `atomos validate`, which refuses the project until the entry
    // is there and then takes it whole.
    let (_parent, at) = named_directory("words");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=false",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let named = std::fs::read_to_string(at.join("AGENTS.md")).expect("written");
    for word in ["`holds: false`", "`acknowledge`"] {
        assert!(named.contains(word), "{word}:\n{named}");
    }
    let machine = at.join("words.atomos.yaml");
    let mut text = std::fs::read_to_string(&machine).expect("written");
    text.push_str(
        "\ntests:\n  - name: telnet-gone\n    file: /usr/sbin/telnetd\n    holds: false\n",
    );
    std::fs::write(&machine, text).expect("written");
    facts_written(&at);
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(!ok && said.contains("proprietary-left-out"), "{said}");
    // The entry as the refusal proposes it, with the digest of the facts
    // it answers.
    let digest = said
        .lines()
        .find_map(|line| line.trim().strip_prefix("digest: "))
        .unwrap_or_else(|| panic!("the refusal proposes an entry: {said}"));
    let project = at.join("atomos.project.yaml");
    let text = format!(
        "{}\nacknowledge:\n  - warning: proprietary-left-out\n    digest: {digest}\n    \
         because: the project admits free software alone\n",
        std::fs::read_to_string(&project).expect("written")
    );
    std::fs::write(&project, text).expect("written");
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok, "{said}");
}

#[test]
fn the_manual_s_agent_guide_shows_the_copy_every_project_s_agents_md_is_held_to() {
    // REQ: decision 0277 §10 with the brief's "one source shared with the
    // manual's page, so the two never disagree" (the coordinator's ruling
    // of 2026-12-23, (a)): the guide shows the loop and the limits as the
    // file every project gets.
    // Technique: the guide's blocks read by the manual's one reader of
    // them. Oracle: the path the guide includes, resolved as mdBook
    // resolves it from the page, is the copy `atomos init` is held to.
    let page = Path::new(common::manual::MANUAL).join("src/guides/testing/work-as-an-agent.md");
    let included: Vec<PathBuf> = common::manual::blocks(&page)
        .iter()
        .filter(|block| block.fenced && block.language() == Some("text"))
        .filter_map(|block| {
            block
                .text
                .trim()
                .strip_prefix("{{#include ")
                .and_then(|rest| rest.strip_suffix("}}"))
                .map(|path| page.parent().expect("its directory").join(path.trim()))
        })
        .collect();
    let copy = Path::new(AGENTS_COPY)
        .canonicalize()
        .expect("the copy is there");
    assert_eq!(
        included
            .iter()
            .filter_map(|path| path.canonicalize().ok())
            .collect::<Vec<_>>(),
        [copy],
        "{}: one block showing the copy, whole",
        page.display()
    );
}

/// What happens while init waits for its recovery key's words: another
/// person's `atomos admin init` run, or the project's directory made
/// read-only, or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Meanwhile {
    /// Nothing.
    Nothing,
    /// carl's entry listed.
    Listed,
    /// The directory made read-only, and nothing in it can be taken away.
    Unwritable,
}

/// `atomos init` in `at`, its recovery key's words typed back `right` or
/// not, once `meanwhile` happened: how it ended, and what it said.
fn begun_while(at: &Path, meanwhile: Meanwhile, right: bool) -> (Option<i32>, String) {
    let (place, carl) = (at.to_owned(), at.join(".administrator/carl"));
    let answer: common::recovery::Typed = Box::new(move |words| {
        match meanwhile {
            Meanwhile::Nothing => {}
            Meanwhile::Listed => {
                let (ok, said) = common::run_as(
                    &place,
                    &carl,
                    &[
                        "admin",
                        "init",
                        "office.atomos.yaml",
                        "carl",
                        "--mail=carl@example.org",
                    ],
                    &[PHRASE, PHRASE],
                );
                assert!(ok && said.contains("Administrator asked for"), "{said}");
            }
            Meanwhile::Unwritable => {
                std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o555))
                    .expect("made read-only");
            }
        }
        Some(if right {
            words.to_owned()
        } else {
            "words that are none of them".to_owned()
        })
    });
    let ended = common::answered_in(
        at,
        (
            &common::administrator_key(at),
            &[
                "--yes",
                "init",
                "--proprietary=true",
                "--people=4",
                "--administrator",
                "ada",
                "--mail",
                "ada@example.org",
            ],
        ),
        (&[PHRASE, PHRASE], vec![answer]),
        &[],
    );
    std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o755)).expect("writable");
    ended
}

/// Technique: an event -- what happens while init waits for its recovery
/// key's words typed back from the paper. Oracle: an entry another command
/// listed meanwhile is kept, whether the key is then made or refused; a
/// project nobody else touched is taken back out whole; and one that cannot
/// be taken back out is said, with what to take away.
#[test]
fn what_init_made_is_taken_back_only_where_it_is_its_own_still() {
    let files = |at: &Path| {
        [
            "atomos.project.yaml",
            "office.atomos.yaml",
            "atomos.project.vault",
        ]
        .map(|name| at.join(name).is_file())
    };
    for right in [true, false] {
        let (_parent, at) = named_directory("office");
        let (code, said) = begun_while(&at, Meanwhile::Listed, right);
        let project = std::fs::read_to_string(at.join("atomos.project.yaml"))
            .unwrap_or_else(|error| panic!("{}: {said}", atomos_error::said(&error)));
        assert!(
            project.contains("- name: ada") && project.contains("- name: carl"),
            "{project}"
        );
        assert_eq!(files(&at), [true; 3], "{said}");
        if right {
            assert_eq!(code, Some(0), "{said}");
            assert!(project.contains("\nrecovery:"), "{project}");
        } else {
            assert_ne!(code, Some(0), "{said}");
            assert!(
                said.contains("lists carl beside ada by now")
                    && said.contains("nothing of it was taken back out"),
                "{said}"
            );
        }
    }
    // Nobody else there: taken back out whole, and init runs again.
    let (_parent, at) = named_directory("office");
    let (code, said) = begun_while(&at, Meanwhile::Nothing, false);
    assert_ne!(code, Some(0), "{said}");
    assert_eq!(files(&at), [false; 3], "{said}");
    // Nothing can be taken away: said, with what to take away.
    let (_parent, at) = named_directory("office");
    let (code, said) = begun_while(&at, Meanwhile::Unwritable, false);
    assert_ne!(code, Some(0), "{said}");
    assert_eq!(files(&at), [true; 3], "{said}");
    assert!(
        said.contains("what init made could not be taken back out")
            && said.contains("before init runs again"),
        "{said}"
    );
}
