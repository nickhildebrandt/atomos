// SPDX-License-Identifier: Apache-2.0

//! The project's one recovery key, from the outside: printed by `atomos
//! init` and typed back, made for a project that has none and replaced,
//! admitting an administrator where none is left, every use said until it
//! is confirmed. Apart from the rest of `atomos admin`'s tests so that
//! each file stays within CONTRIBUTING.md 5d rule 10's 3,000 lines.

use std::path::{Path, PathBuf};

use atomos_vault::administrator::RecoveryKey;
use atomos_vault::project::Vault;

use crate::common::{self, PHRASE, Workspace, opened, run, run_as, says_whole, stored};
use crate::{
    admitted_in, files_of, founded, key_of, listed_recovery, opens, plane_on_its_machine,
    project_with, recovery_scope,
};

/// The 27 words of the recovery key `said` showed, in order, as a person
/// types them back from its rows: each word after its position, the frame
/// around them left out.
fn printed_words(said: &str) -> String {
    let tokens: Vec<&str> = said
        .split(|character: char| character.is_whitespace() || character == '\u{2502}')
        .filter(|token| !token.is_empty())
        .collect();
    let mut words = Vec::new();
    for pair in tokens.windows(2) {
        if pair[0] == (words.len() + 1).to_string()
            && pair[1].bytes().all(|byte| byte.is_ascii_lowercase())
        {
            words.push(pair[1]);
        }
    }
    assert_eq!(words.len(), 27, "the key shown: {said}");
    words.join(" ")
}

/// Every file under `at`, as bytes.
fn every_file(at: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(at).expect("readable").flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(every_file(&path));
        } else {
            out.push((path.clone(), std::fs::read(&path).expect("readable")));
        }
    }
    out
}

#[test]
fn init_prints_one_recovery_key_that_reads_back_opens_the_vault_and_is_kept_nowhere() {
    let at = Workspace::new("recovery-init");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--organisation=Example office",
            "--title=The office's machines",
            "--mail=ada@example.org",
            "--administrator",
            "ada",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    assert_eq!(
        said.matches("PROJECT RECOVERY KEY: opens ").count(),
        1,
        "shown once: {said}"
    );
    // The rows in columns, each word in a cell beside its position: never
    // a row's words run together.
    let rows: Vec<Vec<&str>> = said
        .lines()
        .skip_while(|line| !line.contains("The 27 words"))
        .skip(1)
        .take_while(|line| !line.contains("Notice"))
        .map(|line| {
            line.trim_matches(|character: char| character == '\u{2502}' || character == ' ')
                .split("  ")
                .map(str::trim)
                .filter(|cell| !cell.is_empty())
                .collect()
        })
        .collect();
    assert_eq!(rows.len(), 9, "{said}");
    for (row, cells) in rows.iter().enumerate() {
        let first = row * 3 + 1;
        assert_eq!(cells.len(), 6, "{said}");
        for (column, position) in [first, first + 1, first + 2].iter().enumerate() {
            assert_eq!(cells[column * 2], position.to_string(), "{said}");
        }
    }
    let words = printed_words(&said);
    let key = key_of(&at, &words);
    assert_eq!(key.public().expect("public"), listed_recovery(&at));
    assert!(opens(&at, key.key()), "the vault opens with it");
    assert!(opens(&at, &opened(&common::administrator_key(&at))));
    // Nothing on the disk holds it: not the project, not the vault, not
    // the administrator's key directory.
    let some: Vec<&str> = words.split(' ').skip(10).take(4).collect();
    for (path, bytes) in every_file(&at) {
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains("PROJECT RECOVERY KEY") && !text.contains(&some.join(" ")),
            "{} holds the recovery key",
            path.display()
        );
    }
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok && !said.contains("recovery-key-used"), "{said}");
    // Replaced before the vault holds anything, nothing is to be rotated.
    let paper = at.join("paper.txt").display().to_string();
    let (ok, said) = run(
        &at,
        &["key", "rotate", "recovery", "--recovery-key-file", &paper],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("nothing: the vault holds no entry"),
        "{said}"
    );
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(
        ok && said.contains("the recovery key")
            && said.contains("vouched for by ada")
            && said.contains("used 0 time(s)"),
        "{said}"
    );
}

#[test]
fn a_phrase_the_summary_s_frame_wrapped_is_found_whole() {
    // A long path on lines of its own under its row, from the frame's left
    // edge, and the text after it between its words: read line by line,
    // the phrase is in none of them.
    let framed = "\u{250c}\u{2500} Project made \u{2500}\u{2510}\n\
                  \u{2502} Written to             \u{2502}\n\
                  \u{2502} /a/long/path/key.txt, for \u{2502}\n\
                  \u{2502} you alone              \u{2502}\n\
                  \u{2514}\u{2500}\u{2518}\n";
    assert!(!framed.contains("for you alone"));
    assert!(says_whole(
        framed,
        "Written to /a/long/path/key.txt, for you alone"
    ));
    assert!(!says_whole(framed, "for somebody else"));
}

#[test]
fn a_recovery_key_file_is_written_for_its_owner_alone_and_never_over_another() {
    use std::os::unix::fs::PermissionsExt as _;

    let at = Workspace::new("recovery-file");
    let file = at.join("paper/recovery.txt");
    let file_text = file.display().to_string();
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--organisation=Example office",
            "--title=The office's machines",
            "--administrator",
            "ada",
            "--mail=ada@example.org",
            "--recovery-key-file",
            &file_text,
        ],
        &[PHRASE, PHRASE],
    );
    // The key's title, and none of its words: they are in the file alone.
    assert!(
        ok && said.contains("PROJECT RECOVERY KEY") && !said.contains("The 27 words"),
        "{said}"
    );
    // The path, however the frame wrapped it, and for whom.
    assert!(
        says_whole(&said, &format!("Written to {file_text}, for you alone")),
        "{said}"
    );
    let mode = std::fs::metadata(&file)
        .expect("written")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let key = key_of(&at, &std::fs::read_to_string(&file).expect("the key"));
    assert_eq!(key.public().expect("public"), listed_recovery(&at));

    // A file that is there is never written over, and nothing is made.
    let again = Workspace::new("recovery-file-again");
    let (ok, said) = run(
        &again,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--organisation=Example office",
            "--title=The office's machines",
            "--administrator",
            "ada",
            "--mail=ada@example.org",
            "--recovery-key-file",
            &file_text,
        ],
        &[PHRASE, PHRASE],
    );
    assert!(!ok && said.contains("is there already"), "{said}");
    assert!(
        std::fs::read_dir(&*again)
            .expect("readable")
            .next()
            .is_none(),
        "{said}"
    );
}

/// `words`, as typed on one line, with the word at each of `places`, from
/// zero, miscopied as another word of the list.
fn miscopied(words: &str, places: &[usize]) -> String {
    let mut miscopied: Vec<&str> = words.split(' ').collect();
    for place in places {
        miscopied[*place] = if miscopied[*place] == "zoo" {
            "zone"
        } else {
            "zoo"
        };
    }
    miscopied.join(" ")
}

#[test]
fn the_recovery_key_admits_an_administrator_with_every_other_gone_and_the_use_is_said() {
    let at = Workspace::new("recovery-admits");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--organisation=Example office",
            "--title=The office's machines",
            "--mail=ada@example.org",
            "--administrator",
            "ada",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let words = printed_words(&said);
    let key = key_of(&at, &words);
    plane_on_its_machine(&at);
    let (ok, said) = stored(&at, &["vault", "set", "isp"], (PHRASE, "hunter2"));
    assert!(ok, "{said}");
    // Ada's key is lost; bert asks.
    std::fs::remove_file(common::administrator_key(&at)).expect("lost");
    let bert = at.join("bert/id_atomos");
    common::asks(&at, &bert, "bert", PHRASE);
    let fingerprint = opened(&bert).public().expect("public").fingerprint();
    let add = [
        "admin",
        "add",
        "bert",
        "--right=full",
        "--recovery",
        "--fingerprint",
        &fingerprint,
    ];
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let vault = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");

    // Two words miscopied do not hold together, and nothing changes.
    let (ok, said) = run_as(&at, &bert, &add, &[&miscopied(&words, &[3, 20])]);
    assert!(!ok && said.contains("do not hold together"), "{said}");
    // Another project's recovery key is no key of this one.
    let others = common::recovery::another_projects("elsewhere");
    let (ok, said) = run_as(&at, &bert, &add, &[&others]);
    assert!(
        !ok && said.contains("not the project's recovery key"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project"),
        project
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault"),
        vault
    );

    // Typed in capitals on one line, one word miscopied, as a hand may:
    // corrected, and the paper's mistake said.
    let one_wrong = miscopied(&words, &[13]).to_uppercase();
    let (ok, said) = run_as(&at, &bert, &add, &[&one_wrong]);
    assert!(
        ok && said.contains("Administrator admitted by the recovery key")
            && says_whole(&said, "word 14 is probably"),
        "{said}"
    );
    let bert_key = opened(&bert);
    assert!(opens(&at, &bert_key));
    let written = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    let isp = Vault::open(&written, &bert_key)
        .and_then(|vault| vault.get("isp"))
        .expect("bert reads it");
    assert_eq!(isp.expose_secret().as_slice(), b"hunter2");
    assert_eq!(
        admitted_in(&at)
            .iter()
            .map(|each| each.name.as_str())
            .collect::<Vec<_>>(),
        ["ada", "bert"]
    );

    // Said by every command that reads a machine, until confirmed.
    let (ok, said) = run_as(&at, &bert, &["--yes", "validate"], &[]);
    assert!(
        ok && said.contains("warning[recovery-key-used]") && said.contains(&fingerprint),
        "{said}"
    );
    let (ok, said) = run_as(&at, &bert, &["admin", "list"], &[]);
    assert!(
        ok && said.contains("admitted by the recovery key")
            && said.contains("used 1 time(s), 1 not confirmed"),
        "{said}"
    );
    confirmed_only_by_another(&at, &bert);

    replaced_as_ada_leaves(&at, &bert, &key);
    confirmed_by_nobody_yet(&at, &bert);
}

/// In the project in `at`, whose recovery key `key` -- ada vouched for it --
/// admitted bert, his key at `bert`: bert removes ada, the key that was
/// lost, only with the recovery key replaced, and the paper ada may hold
/// opens nothing written after.
fn replaced_as_ada_leaves(at: &Path, bert: &Path, key: &RecoveryKey) {
    // Bert, an administrator now, removes the key that was lost: ada vouched
    // for the recovery key, and may hold its paper -- only with it replaced.
    let (ok, said) = run_as(at, bert, &["admin", "remove", "ada"], &[PHRASE]);
    assert!(!ok && said.contains("--rotate-recovery"), "{said}");
    let paper = at.join("paper.txt");
    let paper_text = paper.display().to_string();
    // Where the words and the sheet go is said only of a key made anew.
    for flag in ["--recovery-key-file", "--blank-sheet-output"] {
        let (ok, said) = run_as(
            at,
            bert,
            &["admin", "remove", "ada", flag, &paper_text],
            &[PHRASE],
        );
        assert!(
            !ok && said.contains(&format!("{flag} writes the new recovery key")),
            "{said}"
        );
        assert!(!paper.exists(), "nothing is written");
    }
    let (ok, said) = run_as(
        at,
        bert,
        &[
            "admin",
            "remove",
            "ada",
            "--rotate-recovery",
            "--recovery-key-file",
            &paper_text,
        ],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("Recovery key replaced") && said.contains("Administrator removed"),
        "{said}"
    );
    assert!(
        !opens(at, key.key()),
        "the paper ada may hold opens nothing written after"
    );
    let new = key_of(at, &std::fs::read_to_string(&paper).expect("the key"));
    assert!(opens(at, new.key()));
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(
        project.contains("  made:\n    by: bert\n") && project.contains("      uses: 1\n"),
        "{project}"
    );
    // bert's use, made by the key replaced, is covered by the replacement.
    let (ok, said) = run_as(at, bert, &["--yes", "validate"], &[]);
    assert!(ok && said.contains("warning[recovery-key-used]"), "{said}");
}

/// In the project in `at`, whose recovery key admitted bert -- his key at
/// `bert` -- after which ada, the first, left: carl, whom bert admits, rests
/// on the use and cannot confirm it, and the use is said with why; bert
/// removes carl, and is told to replace the key where carl saw its paper.
fn confirmed_by_nobody_yet(at: &Path, bert: &Path) {
    let carl = at.join("carl/id_atomos");
    common::asks(at, &carl, "carl", PHRASE);
    let carl_s = opened(&carl).public().expect("public").fingerprint();
    let (ok, said) = run_as(
        at,
        bert,
        &[
            "admin",
            "add",
            "carl",
            "--right=full",
            "--fingerprint",
            &carl_s,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = run_as(
        at,
        &carl,
        &["admin", "confirm", "bert", "--because", "bert said so"],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("leads back through bert, whom the use admitted"),
        "{said}"
    );
    let (ok, said) = run_as(at, &carl, &["--yes", "validate"], &[]);
    assert!(
        ok && said.contains("No administrator can confirm it yet"),
        "{said}"
    );
    let (ok, said) = run_as(at, bert, &["admin", "remove", "carl"], &[PHRASE]);
    assert!(
        ok && said.contains("where carl ever saw its paper"),
        "{said}"
    );
}

/// `atomos admin add <name> <right> --recovery` in `at`, run by the person
/// whose key is `held`, who asked, with the recovery key's `words` typed in
/// on one line and their fingerprint vouched for: whether it succeeded, and
/// what it said.
fn recovered(at: &Path, (held, name): (&Path, &str), right: &str, words: &str) -> (bool, String) {
    let fingerprint = opened(held).public().expect("public").fingerprint();
    run_as(
        at,
        held,
        &[
            "admin",
            "add",
            name,
            right,
            "--recovery",
            "--fingerprint",
            &fingerprint,
        ],
        &[&words.split_whitespace().collect::<Vec<_>>().join(" ")],
    )
}

/// `arguments`, a confirmation, rehearsed in `at` by `name`, whose key
/// is `key`: who would sign said, nothing asked -- standard input empty --
/// and the project as it was.
fn confirmation_rehearsed(at: &Path, (key, name): (&Path, &str), arguments: &[&str]) {
    let before = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let mut rehearsed = arguments.to_vec();
    rehearsed.push("--dry-run");
    let (ok, said) = run_as(at, key, &rehearsed, &[]);
    assert!(
        ok && said.contains("Use of the recovery key would be confirmed")
            && says_whole(&said, &format!("By {name}")),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project"),
        before
    );
}

#[test]
fn an_administrator_admitted_independently_confirms_a_use_and_takes_it_with_them() {
    let at = Workspace::new("recovery-confirmed");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--organisation=Example office",
            "--title=The office's machines",
            "--mail=ada@example.org",
            "--administrator",
            "ada",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let words = printed_words(&said);
    plane_on_its_machine(&at);
    let [dora, bert] = ["dora", "bert"].map(|name| at.join(format!("{name}/id_atomos")));
    for (name, held) in [("dora", &dora), ("bert", &bert)] {
        common::asks(&at, held, name, PHRASE);
    }
    let dora_s = opened(&dora).public().expect("public").fingerprint();
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "dora",
            "--right=full",
            "--fingerprint",
            &dora_s,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = recovered(&at, (&bert, "bert"), "--right=full", &words);
    assert!(ok, "{said}");
    // dora, whom ada admitted, rests on no use: her word clears it.
    let confirm = [
        "admin",
        "confirm",
        "bert",
        "--because",
        "ada asked bert to stand in",
    ];
    confirmation_rehearsed(&at, (&dora, "dora"), &confirm);
    let (ok, said) = run_as(&at, &dora, &confirm, &[PHRASE]);
    assert!(
        ok && said.contains("Use of the recovery key confirmed"),
        "{said}"
    );
    let (ok, said) = run_as(&at, &dora, &["--yes", "validate"], &[]);
    assert!(ok && !said.contains("recovery-key-used"), "{said}");
    let (ok, said) = run_as(&at, &dora, &confirm, &[PHRASE]);
    assert!(!ok && said.contains("waits to be confirmed"), "{said}");
    // Ada replaces the recovery key; dora, who signed of it -- the use she
    // confirmed -- does not leave by herself, which would leave that
    // signed by nobody.
    let paper = at.join("replaced.txt");
    let (ok, said) = run(
        &at,
        &[
            "key",
            "rotate",
            "recovery",
            "--recovery-key-file",
            &paper.display().to_string(),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let words = std::fs::read_to_string(&paper).expect("the paper");
    let (ok, said) = run_as(&at, &dora, &["admin", "remove", "dora"], &[PHRASE]);
    assert!(!ok && said.contains("signed of the recovery key"), "{said}");
    // Renewed, she signs it again; removed, she takes it with her.
    let (ok, said) = run_as(&at, &dora, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run_as(&at, &dora, &["--yes", "validate"], &[]);
    assert!(ok && !said.contains("recovery-key-used"), "{said}");
    let (ok, said) = run(&at, &["admin", "remove", "dora"], &[PHRASE]);
    assert!(
        ok && said.contains("where dora ever saw its paper"),
        "{said}"
    );
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(
        ok && said.contains("warning[recovery-key-used]")
            && said.contains("atomos admin confirm bert"),
        "{said}"
    );
    // The recovery key admits to a scoped right as well: the vault, which
    // it opens, stays the owners'.
    let carl = at.join("carl/id_atomos");
    common::asks(&at, &carl, "carl", PHRASE);
    let (ok, said) = recovered(&at, (&carl, "carl"), "--right=diagnostics", &words);
    assert!(
        ok && says_whole(&said, "not theirs: the owners' alone"),
        "{said}"
    );
    assert!(!opens(&at, &opened(&carl)));
}

/// In the project in `at`, whose recovery key admitted bert -- his key at
/// `bert` -- and nobody confirmed it: a confirmation written by hand
/// is refused, and bert confirms not his own.
fn confirmed_only_by_another(at: &Path, bert: &Path) {
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    // The confirmation goes at the end of the recovery key's block, under
    // its last use: the block stands where the schema's order puts it, with
    // other blocks after it.
    let block = project.find("\nrecovery:\n").expect("a recovery key") + 1;
    let end = project[block..]
        .match_indices('\n')
        .map(|(at, _)| block + at + 1)
        .find(|line| {
            project[*line..]
                .chars()
                .next()
                .is_none_or(|first| first != ' ' && first != '\n')
        })
        .unwrap_or(project.len());
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!(
            "{}      confirmed:\n        by: ada\n        because: ada lost her key\n        \
             signature: |\n          -----BEGIN SSH SIGNATURE-----\n          AAAA\n          \
             -----END SSH SIGNATURE-----\n{}",
            &project[..end],
            &project[end..]
        ),
    )
    .expect("written");
    let (ok, said) = run_as(at, bert, &["--yes", "validate"], &[]);
    assert!(
        !ok && said.contains("recovery.used.confirmed.signature"),
        "{said}"
    );
    std::fs::write(at.join("atomos.project.yaml"), &project).expect("written");
    let (ok, said) = run_as(
        at,
        bert,
        &["admin", "confirm", "bert", "--because", "I needed it"],
        &[PHRASE],
    );
    assert!(!ok && said.contains("the use admitted you"), "{said}");
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project"),
        project
    );
}

#[test]
fn the_recovery_key_is_made_once_for_a_project_of_before_and_replaced_by_an_administrator() {
    let at = project_with("recovery-rotate", "");
    founded(&at);
    let first = at.join("first.txt");
    let second = at.join("second.txt");
    let (first_text, second_text) = (first.display().to_string(), second.display().to_string());

    // Nothing to admit with, and nothing to replace, before it is made.
    let (ok, said) = run(
        &at,
        &["admin", "add", "anna", "--right", "full", "--recovery"],
        &["anything"],
    );
    assert!(!ok && said.contains("has no recovery key"), "{said}");
    let (ok, said) = run(&at, &["key", "rotate", "recovery"], &[PHRASE]);
    assert!(!ok && said.contains("no recovery key to replace"), "{said}");
    let confirm = |because: &str| {
        run(
            &at,
            &["admin", "confirm", "anna", "--because", because],
            &[PHRASE],
        )
    };
    let (ok, said) = confirm("a reason");
    assert!(!ok && said.contains("no use of it to confirm"), "{said}");

    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "recovery",
            "--recovery-key-file",
            &first_text,
        ],
        &[PHRASE],
    );
    assert!(ok && said.contains("Recovery key made"), "{said}");
    let old = key_of(&at, &std::fs::read_to_string(&first).expect("the key"));
    assert_eq!(old.public().expect("public"), listed_recovery(&at));
    assert!(opens(&at, old.key()));
    let (ok, said) = run(&at, &["key", "create", "recovery"], &[PHRASE]);
    assert!(!ok && said.contains("has a recovery key already"), "{said}");
    let (ok, said) = confirm("  ");
    assert!(!ok && said.contains("on one line"), "{said}");
    let (ok, said) = confirm("a reason");
    assert!(!ok && said.contains("waits to be confirmed"), "{said}");

    let (ok, said) = run(
        &at,
        &[
            "key",
            "rotate",
            "recovery",
            "--recovery-key-file",
            &first_text,
        ],
        &[PHRASE],
    );
    assert!(!ok && said.contains("is there already"), "{said}");
    let (ok, said) = run(
        &at,
        &[
            "key",
            "rotate",
            "recovery",
            "--recovery-key-file",
            &second_text,
        ],
        &[PHRASE],
    );
    assert!(ok && said.contains("Recovery key replaced"), "{said}");
    let new = key_of(&at, &std::fs::read_to_string(&second).expect("the key"));
    assert_eq!(new.public().expect("public"), listed_recovery(&at));
    assert!(opens(&at, new.key()));
    assert!(
        !opens(&at, old.key()),
        "the old key opens nothing written after"
    );
    let ada = opened(&common::administrator_key(&at));
    let written = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    let isp = Vault::open(&written, &ada)
        .and_then(|vault| vault.get("isp"))
        .expect("ada reads it");
    assert_eq!(isp.expose_secret().as_slice(), b"hunter2");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(
        project.contains(&format!(
            "  rotated:\n    - key: {}\n",
            old.public().expect("public")
        )) && project.contains("      by: ada\n"),
        "{project}"
    );
    replaced_and_vouched_for_still(&at, &first_text);
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok, "{said}");
}

/// In the project in `at`, whose recovery key was `old` -- a file -- before
/// ada replaced it: the old key admits nobody, a file that is not there is
/// read by nobody, and anna, admitted by ada, renews without vouching for
/// the key ada vouched for.
fn replaced_and_vouched_for_still(at: &Path, old: &str) {
    // The old key admits nobody any more, and a file that is not there is
    // read by nobody.
    let anna = at.join("anna/id_atomos");
    common::asks(at, &anna, "anna", PHRASE);
    let fingerprint = opened(&anna).public().expect("public").fingerprint();
    let missing = at.join("missing.txt").display().to_string();
    for (file, refused) in [
        (old, "not the project's recovery key"),
        (missing.as_str(), "reading the recovery key from"),
    ] {
        let (ok, said) = run(
            at,
            &[
                "admin",
                "add",
                "anna",
                "--right=full",
                "--recovery",
                "--recovery-key-file",
                file,
                "--fingerprint",
                &fingerprint,
            ],
            &[],
        );
        assert!(!ok && said.contains(refused), "{said}");
    }
    // An administrator who did not vouch for it renews, and ada's
    // vouching stands.
    let (ok, said) = run(
        at,
        &[
            "admin",
            "add",
            "anna",
            "--right=full",
            "--fingerprint",
            &fingerprint,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = run_as(at, &anna, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok && said.contains("Key renewed"), "{said}");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(project.contains("  made:\n    by: ada\n"), "{project}");
    // Ada renews: what she signed of the recovery key, her vouching and her
    // replacement, she signs again with the new key.
    let (ok, said) = run(at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(at, &["--yes", "validate"], &[]);
    assert!(ok, "{said}");
    // Anna removes her, replacing the key: ada's replacement is signed again
    // by anna, and the new key's words shown.
    let (ok, said) = run_as(
        at,
        &anna,
        &["admin", "remove", "ada", "--rotate-recovery"],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("PROJECT RECOVERY KEY: opens ") && !said.contains("where ada ever saw"),
        "{said}"
    );
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(
        !project.contains("by: ada")
            && project.matches("      uses: 0\n      by: anna\n").count() == 2,
        "{project}"
    );
    let (ok, said) = run_as(at, &anna, &["--yes", "validate"], &[]);
    assert!(ok, "{said}");
}

#[test]
fn a_recovery_key_whose_vault_cannot_be_written_leaves_no_key_file_and_every_file_as_it_was() {
    let at = project_with("recovery-fails", "");
    founded(&at);
    let before = files_of(&at);
    // The key file in a directory of its own, the project's read-only: the
    // key file is written, and the project's file and its vault cannot be
    // written beside themselves after it.
    let papers = at.join("papers");
    std::fs::create_dir(&papers).expect("made");
    let paper = papers.join("paper.txt");
    let paper_text = paper.display().to_string();
    let writable = |mode| {
        atomos_testkit::mode::set(&*at, mode).expect("its mode");
    };
    // The lock's directory is there, as a command on the project makes it.
    std::fs::create_dir_all(at.join("atomos.project.keys")).expect("made");
    writable(0o500);
    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "recovery",
            "--recovery-key-file",
            &paper_text,
        ],
        &[PHRASE],
    );
    writable(0o700);
    assert!(
        !ok && said.contains("no recovery key was made")
            && said.contains("was taken away again")
            && said.contains("could not be written"),
        "{said}"
    );
    assert!(
        !paper.exists(),
        "no file holds a key the project does not name"
    );
    assert_eq!(files_of(&at), before);

    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "recovery",
            "--recovery-key-file",
            &paper_text,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let key = key_of(&at, &std::fs::read_to_string(&paper).expect("the key"));
    assert_eq!(key.public().expect("public"), listed_recovery(&at));
    assert!(opens(&at, key.key()));
}

/// `text` with every space and frame line taken out, as [`says_whole`]
/// compares it.
fn bare(text: &str) -> String {
    text.chars()
        .filter(|character| {
            !character.is_whitespace() && !('\u{2500}'..='\u{257f}').contains(character)
        })
        .collect()
}

/// What the last box titled `title` in `said` holds below its title,
/// [`bare`].
fn last_box(said: &str, title: &str) -> String {
    let at = said.rfind(title).expect("the box") + title.len();
    let inside = &said[at..];
    bare(&inside[..inside.find('\u{2514}').expect("the box whole")])
}

/// One answer to a new key's words asked back: one word miscopied, the
/// fourteenth.
fn one_word_wrong() -> common::recovery::Typed {
    Box::new(|words: &str| Some(miscopied(words, &[13])))
}

/// One answer to a new key's words asked back: nothing, the end of input.
fn nothing_typed() -> common::recovery::Typed {
    Box::new(|_: &str| None)
}

#[test]
fn a_new_recovery_key_is_made_only_once_its_words_are_typed_back_whole() {
    let at = project_with("recovery-typed-back", "");
    founded(&at);
    let key = common::administrator_key(&at);
    let before = files_of(&at);
    let paper = at.join("paper.txt");
    let paper_text = paper.display().to_string();
    // A stop at every step -- before anything is typed back, after one
    // mistake, after two -- and the third mistake, which ends it: shown on
    // the terminal or written to a file, nothing is made, and the file is
    // taken away again.
    for (mistakes, stopped, ended) in [
        (0, true, "nothing was typed back"),
        (1, true, "nothing was typed back"),
        (2, true, "nothing was typed back"),
        (3, false, "did not match three times"),
    ] {
        for in_file in [false, true] {
            let mut arguments = vec!["key", "create", "recovery"];
            if in_file {
                arguments.extend(["--recovery-key-file", paper_text.as_str()]);
            }
            let answers = (0..mistakes)
                .map(|_| one_word_wrong())
                .chain(stopped.then(nothing_typed))
                .collect();
            let (code, said) =
                common::answered_in(&at, (&key, &arguments), (&[PHRASE], answers), &[]);
            assert!(
                code != Some(0)
                    && said.contains(ended)
                    && said
                        .contains("Nothing was made: the project and its vault are as they were"),
                "{said}"
            );
            assert_eq!(
                said.matches(common::recovery::MISTAKEN).count(),
                mistakes.min(2),
                "{said}"
            );
            if mistakes > 0 {
                // A mistake names its place, and no word: neither what was
                // typed nor what is right.
                assert_eq!(
                    last_box(&said, common::recovery::MISTAKEN),
                    bare(
                        "Paper word 14 on your paper is not the code's: compare it with the \
                         words shown and correct it Again type the 27 words back from your \
                         paper once more; a third mistake ends it"
                    ),
                    "{said}"
                );
            }
            assert_eq!(files_of(&at), before, "{said}");
            assert!(!paper.exists(), "{said}");
        }
    }
    // Typed back right after a mistake: made, and recorded so.
    let (code, said) = common::answered_in(
        &at,
        (&key, &["key", "create", "recovery"]),
        (&[PHRASE], vec![one_word_wrong(), common::recovery::right()]),
        &[],
    );
    assert!(
        code == Some(0) && said.contains("Recovery key made") && says_whole(&said, "Recorded made"),
        "{said}"
    );
    let made = key_of(
        &at,
        &common::recovery::shown_words(&said).expect("the words shown"),
    );
    assert!(opens(&at, made.key()));
}

#[test]
fn a_replacement_and_a_first_key_stopped_before_their_words_are_typed_back_change_nothing() {
    // Replaced: the old key stays the project's, and opens the vault.
    let at = Workspace::new("recovery-rotate-stopped");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail=ada@example.org",
            "--administrator",
            "ada",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let old = key_of(&at, &printed_words(&said));
    let key = common::administrator_key(&at);
    let before = files_of(&at);
    let paper = at.join("paper.txt");
    let paper_text = paper.display().to_string();
    let sheet = at.join("sheet.txt");
    let sheet_text = sheet.display().to_string();
    for arguments in [
        &["key", "rotate", "recovery"][..],
        &[
            "key",
            "rotate",
            "recovery",
            "--recovery-key-file",
            &paper_text,
        ],
        &[
            "key",
            "rotate",
            "recovery",
            "--blank-sheet-output",
            &sheet_text,
        ],
    ] {
        let (code, said) = common::answered_in(
            &at,
            (&key, arguments),
            (&[PHRASE], vec![nothing_typed()]),
            &[],
        );
        assert!(
            code != Some(0) && said.contains("nothing was typed back"),
            "{said}"
        );
        // The blank sheet written first goes with the key that was not
        // made: nothing is left in the way of the run after.
        if arguments.contains(&"--blank-sheet-output") {
            assert!(
                said.contains("Blank sheet written")
                    && said.contains("the blank sheet of a key that was not made"),
                "{said}"
            );
        }
        assert_eq!(files_of(&at), before, "{said}");
        assert!(!paper.exists(), "{said}");
        assert!(!sheet.exists(), "{said}");
        assert!(opens(&at, old.key()));
    }
    // A first key, by init: no project is made.
    let fresh = Workspace::new("recovery-init-stopped");
    let arguments = [
        "--yes",
        "init",
        "--proprietary=true",
        "--people=4",
        "--mail=ada@example.org",
        "--administrator",
        "ada",
    ];
    let (code, said) = common::answered_in(
        &fresh,
        (&common::administrator_key(&fresh), &arguments),
        (&[PHRASE, PHRASE], vec![nothing_typed()]),
        &[],
    );
    assert!(
        code != Some(0) && said.contains("nothing was typed back"),
        "{said}"
    );
    for made in ["atomos.project.yaml", "atomos.project.vault"] {
        assert!(!fresh.join(made).exists(), "{made}: {said}");
    }
}

#[test]
fn the_blank_sheet_is_written_first_for_any_printer_and_holds_no_word() {
    use std::os::unix::fs::PermissionsExt as _;

    let at = project_with("recovery-blank-sheet", "");
    founded(&at);
    let sheet = at.join("sheet.txt");
    let sheet_text = sheet.display().to_string();
    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "recovery",
            "--blank-sheet-output",
            &sheet_text,
        ],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("Blank sheet written")
            && says_whole(&said, "now, on any printer")
            && said.contains("Recovery key made"),
        "{said}"
    );
    // Written before the words are shown, so that they go onto it.
    assert!(
        said.find("Blank sheet written") < said.find(common::recovery::SHOWN),
        "{said}"
    );
    let made = key_of(
        &at,
        &common::recovery::shown_words(&said).expect("the words shown"),
    );
    assert!(opens(&at, made.key()));
    let written = std::fs::read_to_string(&sheet).expect("written");
    let permissions = std::fs::metadata(&sheet)
        .expect("there")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(permissions, 0o644, "any printer may print it");
    // The title, and nine rows of three numbered boxes, empty: no word.
    assert!(written.contains("PROJECT RECOVERY KEY"), "{written}");
    let rows: Vec<&str> = written
        .lines()
        .filter(|line| line.contains("_________"))
        .collect();
    assert_eq!(rows.len(), 9, "{written}");
    for row in rows {
        assert!(
            row.split_whitespace()
                .all(|cell| cell == "_________" || cell.bytes().all(|byte| byte.is_ascii_digit())),
            "{written}"
        );
    }
    // Never over a file that is there: refused before anything is asked or
    // made, the sheet and every file as they were.
    let before = files_of(&at);
    let (ok, said) = run(
        &at,
        &[
            "key",
            "rotate",
            "recovery",
            "--blank-sheet-output",
            &sheet_text,
        ],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("is there already") && !said.contains("Blank sheet written"),
        "{said}"
    );
    assert_eq!(files_of(&at), before, "{said}");
    assert_eq!(
        std::fs::read_to_string(&sheet).expect("still there"),
        written
    );
}

#[test]
fn a_project_renamed_after_its_recovery_key_was_made_is_recovered_with_the_same_paper() {
    let at = Workspace::new("recovery-renamed");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail=ada@example.org",
            "--administrator",
            "ada",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let words = printed_words(&said);
    let scope = recovery_scope(&at);
    // The project renamed: its recovery key is derived under the scope its
    // block records, not under its name.
    let file = at.join("atomos.project.yaml");
    let project = std::fs::read_to_string(&file).expect("the project");
    let renamed = project.replacen(&format!("name: {scope}\n"), "name: moved\n", 1);
    assert_ne!(renamed, project);
    std::fs::write(&file, &renamed).expect("renamed");
    assert_eq!(recovery_scope(&at), scope);
    // Ada's key is lost; bert asks, and the paper admits him.
    std::fs::remove_file(common::administrator_key(&at)).expect("lost");
    let bert = at.join("bert/id_atomos");
    common::asks(&at, &bert, "bert", PHRASE);
    let (ok, said) = recovered(&at, (&bert, "bert"), "--right=full", &words);
    assert!(
        ok && said.contains("Administrator admitted by the recovery key"),
        "{said}"
    );
    assert!(opens(&at, &opened(&bert)));
    // Replaced, the new key is derived under the name the project has now,
    // and its blank sheet, written first, is titled for it.
    let sheet = at.join("sheet.txt");
    let (ok, said) = run_as(
        &at,
        &bert,
        &[
            "key",
            "rotate",
            "recovery",
            "--blank-sheet-output",
            &sheet.display().to_string(),
        ],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("Blank sheet written") && said.contains("Recovery key replaced"),
        "{said}"
    );
    assert_eq!(recovery_scope(&at), "moved");
    let written = std::fs::read_to_string(&sheet).expect("written");
    assert!(
        written.contains("opens moved's machines")
            && !written.contains(&format!("opens {scope}'s")),
        "{written}"
    );
}

#[test]
fn a_renewal_vouches_for_the_recovery_key_again_and_the_vault_keeps_it() {
    let at = Workspace::new("recovery-renew");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--organisation=Example office",
            "--title=The office's machines",
            "--mail=ada@example.org",
            "--administrator",
            "ada",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let key = key_of(&at, &printed_words(&said));
    let before = opened(&common::administrator_key(&at));
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok && said.contains("Key renewed"), "{said}");
    let after = opened(&common::administrator_key(&at));
    assert_ne!(
        after.public().expect("public"),
        before.public().expect("public")
    );
    assert!(opens(&at, key.key()), "still encrypted to the recovery key");
    assert!(opens(&at, &after));
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let read = atomos_config::project::read("atomos.project.yaml", &project).expect("it reads");
    let made = &read.recovery.as_ref().expect("a recovery key").made;
    let signature =
        atomos_vault::administrator::Signature::read(&made.signature.value).expect("a signature");
    assert_eq!(signature.signer(), &after.public().expect("public"));
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok, "{said}");
}
