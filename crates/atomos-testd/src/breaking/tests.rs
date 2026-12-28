// SPDX-License-Identifier: Apache-2.0

//! The tests of the breaking run: each breaker by its kind and by its
//! module, the line the run says of each claim and the mending after it; a
//! module of its own beside `breaking` so that neither file is longer than
//! the rule's bound (C-LENGTH-1).

#![cfg(test)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_test_world::refusal::Provoked;
use atomos_user_database::multiplexer::{Multiplexer, Records};
use atomos_user_database::{Database, WITHIN};

use super::{
    Asked, BROKEN, Broken, ByItsKind, Declared, Module, OneByOne, Outcome, Patience, Undo, applied,
    broken, by_its_kind, declared, keymap_broken, mend, owned, run_over, set_otherwise,
};
use super::{KEYMAP_BROKEN, aside_of, copied_aside_s, loaded_back};
use crate::answer::{self, Answer};
use crate::claim::Claim;
use crate::held::{self, Stop, Stopped};
use crate::systemd;
use crate::systemd::tests::stand_in::Manager;

fn claim(kind: &str, fields: &[&str]) -> Claim {
    Claim {
        id: "a:b".to_owned(),
        origin: "a:1".to_owned(),
        live: false,
        kind: kind.to_owned(),
        fields: fields.iter().map(|field| (*field).to_owned()).collect(),
    }
}

#[test]
fn each_line_of_the_breaking_run_says_how_the_claim_came_out_why_and_when() {
    // Technique: partition of how a claim comes out of being broken,
    // with a reason and without one. Oracle: the line's form, which
    // `atomos test` reads (docs/boot/testd.md): the word, the claim,
    // why after a tab -- empty where nothing is said -- `took=` after
    // another and `at=` after a third (roadmap M0.268).
    let at = 1_798_134_594_123;
    let held = claim("command-succeeds", &["true"]);
    for (came, said) in [
        (
            Broken::Failed("nothing matched".to_owned()),
            "TESTD broken failed a:b [a:1]\tnothing matched\ttook=212\tat=1798134594123",
        ),
        (
            Broken::Failed(String::new()),
            "TESTD broken failed a:b [a:1]\t\ttook=212\tat=1798134594123",
        ),
        (
            Broken::Held("it held".to_owned()),
            "TESTD broken held a:b [a:1]\tit held\ttook=212\tat=1798134594123",
        ),
        (
            Broken::Unmended("why".to_owned()),
            "TESTD broken unmended a:b [a:1]\twhy\ttook=212\tat=1798134594123",
        ),
        (
            Broken::None("no breaker".to_owned()),
            "TESTD broken none a:b [a:1]\tno breaker\ttook=212\tat=1798134594123",
        ),
    ] {
        assert_eq!(came.line(&held, Asked::default(), (212, at)), said);
    }
}

/// The machines whose image the first base built from recipes is
/// (02-systembase: "the router example built from recipes boots and
/// passes its claims"): the office's gateway, the example projects'
/// router, and its file server, the server example.
const FIRST_IMAGES: [&str; 2] = ["gw01", "files"];

/// The claims of [`FIRST_IMAGES`] whose breaker by their kind runs a
/// program the first image does not carry, each with those programs:
/// what a typed breaker replaces, or the image comes to carry -- beside
/// the claims' own commands, which `atomos-config`'s
/// `claimed_programs` holds. A breaker that comes to run another such
/// program fails until it is said here.
const AWAITING_BREAKERS: &[(&str, &[&str])] = &[];

/// The scripts the daemon runs with `sh -c` to break a claim as its
/// kind says, and to mend it: none where its kind breaks it by no
/// script.
fn scripts_of(planned: &ByItsKind) -> Vec<String> {
    match planned {
        ByItsKind::Scripted { breaks, mends } => vec![breaks.clone(), mends.clone()],
        ByItsKind::Keymap => vec![
            KEYMAP_BROKEN.to_owned(),
            loaded_back(Path::new("/usr/share/atomos/keymap.bmap")),
        ],
        // Copied aside where the overlay does not move it.
        ByItsKind::MovedAside(path) => copied_aside_s(path, &aside_of(path))
            .into_iter()
            .flat_map(|(breaks, mends)| [breaks, mends])
            .collect(),
        _ => Vec::new(),
    }
}

/// The office's machines, each by its name, as the build reads them.
fn office() -> Vec<(String, atomos_config::schema::Config)> {
    use atomos_config::project;
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/office");
    let read_file =
        |name: &str| std::fs::read_to_string(directory.join(name)).expect("the office's files");
    let read =
        project::read(project::FILE, &read_file(project::FILE)).expect("the office's project");
    let machines = read
        .machines
        .iter()
        .map(|entry| {
            let file = entry.file();
            let machine = project::image(&file, &read_file(&file)).expect("the office's machine");
            (entry, file, machine)
        })
        .collect();
    project::assemble_every(&read, project::FILE, machines)
        .expect("the office assembled")
        .into_iter()
        .map(|(entry, _, config)| (entry.name.value.to_string(), config))
        .collect()
}

/// Verifies: archreview-r27 R27-4 and the review of 2026-12-24 (what
/// the daemon runs itself to break a claim is read by the one reader
/// of a claim's commands, and held to the first image's programs).
/// Technique: derivation over every claim of the first images, and
/// equality with the register of what still waits. Oracle: the first
/// image's list (`atomos-config`'s `programs::INTERIM`) and dash, the
/// image's shell, which reads every script.
#[test]
fn the_first_image_s_breakers_by_kind_run_only_programs_it_carries_but_those_awaiting() {
    use atomos_config::expectations::{derive, programs, wire};
    let mut foreign: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    let mut scripts = Vec::new();
    for (name, config) in office() {
        if !FIRST_IMAGES.contains(&name.as_str()) {
            continue;
        }
        let expectations = derive(&config);
        let declared = declared(&wire::breakers(&expectations));
        let (claims, unreadable) = crate::claim::read(&wire::write(&expectations));
        assert!(unreadable.is_empty(), "{unreadable:?}");
        for claim in claims {
            if declared.contains_key(&claim.id) {
                continue;
            }
            let fields: Vec<&str> = claim.fields.iter().map(String::as_str).collect();
            let Ok((planned, _)) = by_its_kind(&claim.kind, &fields) else {
                continue;
            };
            let mut found = std::collections::BTreeSet::new();
            for script in scripts_of(&planned) {
                programs::script(&script, &mut found)
                    .unwrap_or_else(|why| panic!("{}: {why}\n{script}", claim.id));
                scripts.push((claim.id.clone(), script));
            }
            found.retain(|program| !programs::carried(program));
            foreign.entry(claim.id).or_default().extend(found);
        }
    }
    foreign.retain(|_, programs| !programs.is_empty());
    // The gateway's ports are broken by scripts: the derivation reads
    // what the daemon runs.
    assert!(scripts.len() > 20, "{}", scripts.len());
    let awaiting: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        AWAITING_BREAKERS
            .iter()
            .map(|(id, programs)| {
                let programs = programs.iter().map(|program| (*program).to_owned());
                ((*id).to_owned(), programs.collect())
            })
            .collect();
    let table: Vec<String> = foreign
        .iter()
        .map(|(id, programs)| format!("        ({id:?}, &{programs:?}),"))
        .collect();
    assert_eq!(
        foreign,
        awaiting,
        "the breakers that run a program the image does not carry, as the table is to say \
         them:\n{}",
        table.join("\n")
    );
    let refused: Vec<String> = scripts
        .iter()
        .filter_map(|(id, script)| {
            let read = atomos_testkit::run::command("dash")
                .args(["-n", "-c", script])
                .output()
                .expect("dash, the image's shell, runs here");
            (!read.status.success()).then(|| {
                let said = String::from_utf8_lossy(&read.stderr);
                format!("{id}: {}\n{script}", said.trim())
            })
        })
        .collect();
    assert!(
        refused.is_empty(),
        "scripts dash does not read:\n{}",
        refused.join("\n\n")
    );
}

/// A test's: what is asked here answers at once.
const QUICK: Patience = Patience {
    breaking: Duration::from_millis(100),
    mending: Duration::from_millis(100),
};

/// Whether a voter may be taken, where nothing that takes one is
/// broken: never asked.
fn unasked() -> Result<(), String> {
    panic!("a breaker that takes no voter asked whether one may be taken")
}

/// `claim` broken as `declared` says, asked, mended and asked again, at
/// a test's pace, before a manager that forgets.
fn quick(claim: &Claim, declared: Option<&Declared>) -> Broken {
    let manager = Manager::forgetting();
    broken(
        (claim, declared),
        QUICK,
        (manager.machine(), unasked),
        &answer::about,
    )
    .0
}

fn scratch(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("atomos-breaking-{name}-"))
        .tempdir()
        .expect("a directory of the test's own")
}

#[test]
fn a_thing_that_cannot_be_put_back_says_where_and_why() {
    let temporary = scratch("unmendable");
    let gone = temporary.path().join("gone");
    let in_gone = gone.join("file");
    let undone = [
        (
            Undo::Write(in_gone.clone(), b"x".to_vec()),
            "could not be written back",
        ),
        (
            Undo::Rename {
                aside: in_gone.clone(),
                back: gone.join("back"),
            },
            "could not be moved back",
        ),
        (
            Undo::Relink {
                link: in_gone.clone(),
                target: gone.clone(),
            },
            "could not be linked back",
        ),
        (
            Undo::Chmod(in_gone.clone(), 0o644),
            "'s mode could not be put back",
        ),
        (
            Undo::Chown(in_gone.clone(), 0, 0),
            "'s owner could not be put back",
        ),
        (
            Undo::Acl(in_gone.clone(), Vec::new()),
            "'s access control list could not be put back",
        ),
        (Undo::Remove(in_gone.clone()), "could not be taken away"),
    ];
    for (undo, says) in undone {
        let why = undo
            .apply(held::MACHINE)
            .expect_err("nothing there to put back");
        assert!(
            why.contains(says) && why.ends_with("No such file or directory (os error 2)"),
            "{why}"
        );
    }
    let why = super::relinked(&in_gone, &gone)
        .map(|_| ())
        .expect_err("no link");
    assert!(why.starts_with("reading the link "), "{why}");
    assert!(why.ends_with("(os error 2)"), "{why}");
    let why = super::planted(&gone, "key", b"x")
        .map(|_| ())
        .expect_err("nowhere");
    assert!(
        why.starts_with("writing ") && why.ends_with("(os error 2)"),
        "{why}"
    );
}

#[test]
fn a_keymap_is_broken_and_the_compiled_one_loaded_back() {
    assert!(matches!(
        by_its_kind("keymap", &["de"]),
        Ok((ByItsKind::Keymap, Outcome::Otherwise))
    ));
    let temporary = scratch("keymap");
    let at = temporary.path();
    let Err(why) = keymap_broken(at, "true") else {
        panic!("nothing to load back is no breaker");
    };
    assert!(
        why.ends_with("holds no one keymap the build compiled to load back"),
        "{why}"
    );
    let cache = at.join("cached_UTF-8_del.kmap.gz");
    std::fs::write(&cache, "").expect("written");
    let Err(why) = keymap_broken(at, "false") else {
        panic!("a breaker that failed broke nothing");
    };
    assert!(why.contains("failed"), "{why}");
    let Ok(Undo::Run(mends)) = keymap_broken(at, "true") else {
        panic!("broken, and mended by a command");
    };
    assert_eq!(mends, format!("loadkeys -q -u '{}'", cache.display()));
}

#[test]
fn a_test_that_uses_its_file_up_finds_it_again_at_each_ask_of_its_breaking() {
    // Roadmap M3.151, decision 0277 §4 -- requirement: a test's files
    // are placed just before each ask and removed after it, the
    // breaking run's asks too, so the ask once mended finds its file as
    // the one while broken did. Technique: state-transition testing of
    // the break, ask, mend, ask cycle with an ask that uses its file
    // up, as an import moves what it imports into its store; placed
    // once around the cycle, the ask once mended finds nothing and the
    // breaker is called wrong. Oracles: the cycle's verdict -- failed
    // while broken, holding again once mended -- and nothing of the
    // file left at its place afterwards.
    use crate::fixtures::tests::{Machine, fixture};

    let machine = Machine::with(&[("/srv/import/readings.csv", b"4,2\n", 0o640)]);
    std::fs::create_dir(machine.at("/srv")).expect("the pool's mount point");
    let placing = machine.placing(vec![fixture(
        "tests:imported",
        "/srv/import/readings.csv",
        "readings",
    )]);
    let temporary = scratch("used-up");
    let marked = temporary.path().join("broke");
    let script = module(Module::Commands {
        breaks: format!("touch '{}'", marked.display()),
        mends: format!("rm '{}'", marked.display()),
    });
    let imported = machine.at("/srv/import/readings.csv");
    let asks = std::cell::Cell::new(0);
    let importing = |claim: &Claim| {
        placing.about(claim, |_| {
            asks.set(asks.get() + 1);
            match std::fs::remove_file(&imported) {
                Ok(()) if marked.exists() => Answer::Failed("broken".to_owned()),
                Ok(()) => Answer::Ok(crate::answer::value("imported")),
                Err(error) => {
                    Answer::Failed(format!("nothing to import: {}", atomos_error::said(&error)))
                }
            }
        })
    };
    let held = Claim {
        id: "tests:imported".to_owned(),
        ..claim("command-succeeds", &["true"])
    };
    let manager = Manager::forgetting();
    let (came, asked) = broken(
        (&held, Some(&script)),
        QUICK,
        (manager.machine(), unasked),
        &importing,
    );
    assert_eq!(came, Broken::Failed("broken".to_owned()));
    // What it was answered each time, as its lines say it.
    let line = |verdict: &str| format!("TESTD {verdict} {} [{}]", held.id, held.origin);
    assert!(
        asked
            .asked
            .as_deref()
            .is_some_and(|said| said.starts_with(&format!("{}\tbroken\ttook=", line("failed")))),
        "{asked:?}"
    );
    assert!(
        asked
            .mended
            .as_deref()
            .is_some_and(|said| said.starts_with(&format!("{}\t\ttook=", line("ok")))),
        "{asked:?}"
    );
    assert_eq!(asks.get(), 2, "asked while broken and once mended");
    assert!(!imported.exists());
    assert!(!machine.at("/srv/import").exists());
}

#[test]
fn a_claim_left_unbroken_is_not_broken_and_said_so() {
    // A breaker that breaks nothing and leaves a mark: run, the claim
    // would hold while broken and the run fail. Told to leave it, the
    // run does not run it.
    let temporary = scratch("unbroken");
    let at = temporary.path();
    let path = at.join("hostname");
    std::fs::write(&path, "gw\n").expect("written");
    let marked = at.join("broke");
    let held = claim("file-equals", &[&path.display().to_string(), "gw"]);
    let breakers = format!(
        "{}\tcommands\ttouch {}\ttrue\totherwise\n",
        held.id,
        marked.display()
    );
    let claims = std::slice::from_ref(&held);
    let manager = Manager::forgetting();
    assert!(run_over(
        claims,
        &[true],
        (&breakers, &format!("{}\n", held.id)),
        manager.machine()
    ));
    assert!(!marked.exists(), "its breaker was not run");
    assert_eq!(manager.times_asked(), 0, "nor systemd asked");
    assert!(
        !run_over(claims, &[true], (&breakers, ""), manager.machine()),
        "and run, it would be"
    );
    assert!(marked.exists());
    // Asked before it was broken and before it was mended.
    assert_eq!(manager.times_asked(), 2);
    // Broken as its kind is, it fails while broken, as it should: the
    // run passes, and the file is as it was.
    assert!(run_over(claims, &[true], ("", ""), manager.machine()));
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
    assert_eq!(manager.times_asked(), 4);
}

/// Verifies: M4.97 (a declared refusal is excused only while its breaker
/// is broken). Technique: state transition -- the refusal comes as the
/// breaker mends, after it was asked broken. Oracle: roadmap M4.97 (a
/// mend may provoke refusals of its own, which are no break).
#[test]
fn a_refusal_its_mend_provoked_is_not_excused_and_the_breaker_is_wrong() {
    use crate::denials::tests::{DENIED, excused_at, journalctl, kernel, quiet};
    let temporary = scratch("mend-refusing");
    let at = temporary.path();
    let path = at.join("hostname");
    std::fs::write(&path, "gw\n").expect("written");
    let held = claim("file-equals", &[&path.display().to_string(), "gw"]);
    // A refusal of its own time: no other test excuses it.
    let late = at.join("late");
    std::fs::write(
        &late,
        kernel(&DENIED.replace("1798123974.596", "1798123998.001")) + "\n",
    )
    .expect("written");
    let (journal, read) = journalctl(&quiet());
    let mending_refuses = Declared::Refusing {
        breaks: format!("echo broken > {}", path.display()),
        mends: format!(
            "echo gw > {} && cat {} >> {}",
            path.display(),
            late.display(),
            journal.path().join("printed").display()
        ),
        outcome: Outcome::Otherwise,
        provoked: Provoked::of("/usr/sbin/unbound", "open", "/etc/shadow"),
    };
    let manager = Manager::forgetting();
    let machine = systemd::Machine {
        journal: &read,
        ..manager.machine()
    };
    let came = broken(
        (&held, Some(&mending_refuses)),
        QUICK,
        (machine, unasked),
        &answer::about,
    )
    .0;
    assert!(
        matches!(&came, Broken::Held(why) if why.starts_with("AppArmor never refused")),
        "{came:?}"
    );
    assert!(!excused_at(1_798_123_998, 4));
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
}

/// Verifies: M4.97 (a breaker's window that cannot be read is no verdict
/// on the breaker). Technique: state transition -- the journal read as
/// the breaker breaks, and not as its window closes -- in both breaking
/// paths. Oracle: what the breaker did is unknown: `unmended`, with why,
/// never `held`.
#[test]
fn a_window_whose_journal_cannot_be_read_is_unmended_never_held() {
    use crate::denials::tests::quiet;
    let temporary = scratch("window-unread");
    let at = temporary.path();
    let path = at.join("hostname");
    std::fs::write(&path, "gw\n").expect("written");
    let held = claim("file-equals", &[&path.display().to_string(), "gw"]);
    // Read as the breaker breaks -- `--sync` and the read -- and gone
    // after.
    let (journal, read) = crate::journal::tests::counting(
        "journalctl",
        "if [ \"$n\" -gt 2 ]; then echo gone >&2; exit 1; fi; cat \"$(dirname \"$0\")/printed\"",
    );
    let printed = journal.path().join("printed");
    let quiet_journal = quiet().join("\n") + "\n";
    std::fs::write(&printed, &quiet_journal).expect("written");
    let declared = Declared::Refusing {
        breaks: format!("echo broken > {}", path.display()),
        mends: format!("echo gw > {}", path.display()),
        outcome: Outcome::Otherwise,
        provoked: Provoked::of("/usr/sbin/unbound", "open", "/etc/shadow"),
    };
    let manager = Manager::forgetting();
    let machine = systemd::Machine {
        journal: &read,
        ..manager.machine()
    };
    let came = broken(
        (&held, Some(&declared)),
        QUICK,
        (machine, unasked),
        &answer::about,
    )
    .0;
    assert!(
        matches!(&came, Broken::Unmended(why) if why.starts_with(
            atomos_test_world::refusal::REFUSALS_UNREAD
        )),
        "{came:?}"
    );
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
    // One at a time, as the line tells it: `mended`, with why, which
    // begins as the command line tells it apart.
    std::fs::remove_file(journal.path().join("runs")).expect("counted afresh");
    let line = format!(
        "{}\trefusing\techo broken > {}\techo gw > {}\totherwise\t/usr/sbin/unbound\topen\t/etc/shadow\n",
        held.id,
        path.display(),
        path.display()
    );
    let mut one = OneByOne::keeping(&line, machine, unasked);
    assert_eq!(
        one.broke(std::slice::from_ref(&held), &held.id),
        Ok(Outcome::Otherwise)
    );
    assert!(
        one.mended(&held.id)
            .is_err_and(|why| why.starts_with(atomos_test_world::refusal::REFUSALS_UNREAD))
    );
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
}

/// Verifies: M4.97 (a breaker's own refusal is declared, excused while
/// it is broken, and wanted then). Technique: state transition over a
/// breaking run -- the declared refusal comes while broken (excused, the
/// breaker right), never comes (the breaker wrong), the journal unread
/// before the break (not broken). Oracle: roadmap M4.97.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one breaking run, read top to bottom: refused, silent, unread, one at a time"
)]
fn a_refusing_breaker_is_right_where_its_refusal_came_while_broken_and_wrong_where_none_did() {
    use crate::denials::tests::{DENIED, journalctl, kernel, quiet};
    let temporary = scratch("refusing");
    let at = temporary.path();
    let path = at.join("hostname");
    std::fs::write(&path, "gw\n").expect("written");
    let held = claim("file-equals", &[&path.display().to_string(), "gw"]);
    let refusal = at.join("refusal");
    // A refusal of its own time: no other test excuses it.
    std::fs::write(
        &refusal,
        kernel(&DENIED.replace("1798123974.596", "1798123999.001")) + "\n",
    )
    .expect("written");
    let provoked = Provoked::of("/usr/sbin/unbound", "open", "/etc/shadow");
    let (journal, read) = journalctl(&quiet());
    let printed = journal.path().join("printed");
    // The break changes the file, and the profile refuses as declared:
    // its record reaches the journal while the claim is broken.
    let refusing = Declared::Refusing {
        breaks: format!(
            "echo broken > {} && cat {} >> {}",
            path.display(),
            refusal.display(),
            printed.display()
        ),
        mends: format!("echo gw > {}", path.display()),
        outcome: Outcome::Otherwise,
        provoked: provoked.clone(),
    };
    let manager = Manager::forgetting();
    let machine = systemd::Machine {
        journal: &read,
        ..manager.machine()
    };
    let came = broken(
        (&held, Some(&refusing)),
        QUICK,
        (machine, unasked),
        &answer::about,
    )
    .0;
    assert!(matches!(came, Broken::Failed(_)), "{came:?}");
    assert!(crate::denials::tests::excused_at(1_798_123_999, 4));
    // Broken again, its refusal is no longer new: it did not break as it
    // says, and is wrong.
    let silent = Declared::Refusing {
        breaks: format!("echo broken > {}", path.display()),
        mends: format!("echo gw > {}", path.display()),
        outcome: Outcome::Otherwise,
        provoked: provoked.clone(),
    };
    assert_eq!(
        broken(
            (&held, Some(&silent)),
            QUICK,
            (machine, unasked),
            &answer::about
        )
        .0,
        Broken::Held(
            "AppArmor never refused what the breaker declares: /usr/sbin/unbound refusing \
             open /etc/shadow: it did not break as it says"
                .to_owned()
        )
    );
    // A journal that cannot be read before the break: nothing is broken.
    let unread = systemd::Machine {
        journal: "/nonexistent/journalctl",
        ..manager.machine()
    };
    assert!(matches!(
        broken((&held, Some(&silent)), QUICK, (unread, unasked), &answer::about).0,
        Broken::Unmended(why) if why.starts_with("the refusals before it could not be read")
    ));
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
    // One at a time, as the line tells it: the same.
    let line = |breaks: &str| {
        format!(
            "{}\trefusing\t{breaks}\techo gw > {}\totherwise\t/usr/sbin/unbound\topen\t/etc/shadow\n",
            held.id,
            path.display()
        )
    };
    // Its own refusal, the next serial: the first is no longer new.
    let next = at.join("next");
    std::fs::write(
        &next,
        kernel(&DENIED.replace("1798123974.596:4", "1798123999.002:5")) + "\n",
    )
    .expect("written");
    let appended = format!(
        "echo broken > {} && cat {} >> {}",
        path.display(),
        next.display(),
        printed.display()
    );
    let claims = std::slice::from_ref(&held);
    let mut one = OneByOne::keeping(&line(&appended), machine, unasked);
    assert_eq!(one.broke(claims, &held.id), Ok(Outcome::Otherwise));
    assert_eq!(one.mended(&held.id), Ok(()));
    assert!(crate::denials::tests::excused_at(1_798_123_999, 5));
    let mut quiet_one = OneByOne::keeping(
        &line(&format!("echo broken > {}", path.display())),
        machine,
        unasked,
    );
    assert_eq!(quiet_one.broke(claims, &held.id), Ok(Outcome::Otherwise));
    assert!(
        quiet_one
            .mended(&held.id)
            .is_err_and(|why| why.starts_with("AppArmor never"))
    );
    let mut unread_one = OneByOne::keeping(&line("true"), unread, unasked);
    assert!(
        unread_one
            .broke(claims, &held.id)
            .is_err_and(|why| why.starts_with("the refusals before it could not be read"))
    );
}

/// Verifies: M4.97 (a refusing breaker breaks by its own script, as a
/// module's does). Technique: fault-injection -- the break changes the
/// file and then fails -- in both breaking paths. Oracle: a breaker that
/// could not break is wrong: `unmended`, with why, never `held`, and
/// nothing left broken one at a time; what it did mended all the same.
#[test]
fn a_refusing_breaker_that_cannot_break_is_wrong_and_what_it_did_is_mended() {
    use crate::denials::tests::{journalctl, quiet};
    let temporary = scratch("refusing-unbroken");
    let path = temporary.path().join("hostname");
    std::fs::write(&path, "gw\n").expect("written");
    let held = claim("file-equals", &[&path.display().to_string(), "gw"]);
    let (_journal, read) = journalctl(&quiet());
    let (breaks, mends) = (
        format!("echo broken > {} && exit 3", path.display()),
        format!("echo gw > {}", path.display()),
    );
    let declared = Declared::Refusing {
        breaks: breaks.clone(),
        mends: mends.clone(),
        outcome: Outcome::Otherwise,
        provoked: Provoked::of("/usr/sbin/unbound", "open", "/etc/shadow"),
    };
    let manager = Manager::forgetting();
    let machine = systemd::Machine {
        journal: &read,
        ..manager.machine()
    };
    let unbroken = |why: &str| {
        why.starts_with("it could not be broken: ") && why.ends_with("what it did is mended")
    };
    let came = broken(
        (&held, Some(&declared)),
        QUICK,
        (machine, unasked),
        &answer::about,
    )
    .0;
    assert!(
        matches!(&came, Broken::Unmended(why) if unbroken(why)),
        "{came:?}"
    );
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
    // One at a time, as the line tells it: not broken, so nothing to
    // mend.
    let line = format!(
        "{}\trefusing\t{breaks}\t{mends}\totherwise\t/usr/sbin/unbound\topen\t/etc/shadow\n",
        held.id
    );
    let mut one = OneByOne::keeping(&line, machine, unasked);
    let why = one
        .broke(std::slice::from_ref(&held), &held.id)
        .expect_err("its break failed");
    assert!(unbroken(&why), "{why}");
    assert_eq!(one.mended(&held.id), Err("it is not broken".to_owned()));
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
}

#[test]
fn the_specification_s_breakers_are_read_as_it_writes_them() {
    let written = SPECIFIED
        .lines()
        .skip_while(|line| !line.starts_with("system:hostname/live\tcommands\t"))
        .take_while(|line| !line.starts_with("```"))
        .collect::<Vec<_>>()
        .join("\n");
    let read = declared(&written);
    assert_eq!(read.len(), 3, "{written}");
    let Declared::Module {
        module:
            Module::Stopped {
                stopped,
                breaks,
                mends,
            },
        outcome: Outcome::Otherwise,
        voter: false,
    } = &read["memory:zram/swap"]
    else {
        panic!("{:?}", read["memory:zram/swap"]);
    };
    assert_eq!(
        stopped,
        &Stopped {
            units: vec![
                "dev-zram0.swap".to_owned(),
                "systemd-zram-setup@zram0.service".to_owned()
            ],
            stop: Stop::WithWhatRequiresThem,
        }
    );
    assert_eq!(breaks, &None);
    assert!(
        mends
            .as_deref()
            .is_some_and(|mends| mends.ends_with("; udevadm settle")),
        "{mends:?}"
    );
}

#[test]
fn the_breakers_file_is_read_as_the_document_writes_it() {
    let read = declared(
        "system:hostname/live\tcommands\thostname broken-by-a-test\thostname 'gw'\totherwise\n\
         system:locale/live\tunbreakable\tthe daemon's own environment\n\
         k3s:running\tcommands\tsystemctl stop k3s.service\tsystemctl start k3s.service\t\
         refused\tvoter\n\
         time:kept\tstopped\tatomos-time.service\trm -f /run/x\t\tstopped\n\
         ssh:host_key_agent\tstopped-alone\ta.service b.socket a.service\t\tsystemctl start c\t\
         otherwise\n\
         mounts:mounted/home\tstopped-by-script\thome.mount\tumount --lazy /home\t\tsilent\n\
         hardening:x\trefusing\tdeny\tallow\trefused\t/usr/sbin/unbound\tcapable\t-\n\
         wireguard:joined/vpn/camera\twireguard-peer-removed\tvpn\t\
         AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\tsilent\n",
    );
    assert_eq!(read.len(), 8);
    assert_eq!(
        read["hardening:x"],
        Declared::Refusing {
            breaks: "deny".to_owned(),
            mends: "allow".to_owned(),
            outcome: Outcome::Refused,
            provoked: Provoked::of("/usr/sbin/unbound", "capable", "-"),
        }
    );
    // A device's joining, broken by its peer taken away: device, then key.
    assert_eq!(
        read["wireguard:joined/vpn/camera"],
        failing(
            Module::WireguardPeer {
                device: "vpn".to_owned(),
                key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned(),
            },
            Outcome::Silent
        )
    );
    // Its breaking takes this server's voter, and the outcome its fault
    // makes of the claim is read by its word, each of the four
    // (M3.226).
    assert_eq!(
        read["k3s:running"],
        Declared::Module {
            module: Module::Commands {
                breaks: "systemctl stop k3s.service".to_owned(),
                mends: "systemctl start k3s.service".to_owned(),
            },
            outcome: Outcome::Refused,
            voter: true,
        }
    );
    assert_eq!(
        read["time:kept"],
        failing(
            Module::Stopped {
                stopped: Stopped {
                    units: vec!["atomos-time.service".to_owned()],
                    stop: Stop::WithWhatRequiresThem,
                },
                breaks: Some("rm -f /run/x".to_owned()),
                mends: None,
            },
            Outcome::Stopped
        )
    );
    assert_eq!(
        read["ssh:host_key_agent"],
        module(Module::Stopped {
            stopped: Stopped {
                units: vec!["a.service".to_owned(), "b.socket".to_owned()],
                stop: Stop::Alone,
            },
            breaks: None,
            mends: Some("systemctl start c".to_owned()),
        })
    );
    assert_eq!(
        read["system:hostname/live"],
        module(Module::Commands {
            breaks: "hostname broken-by-a-test".to_owned(),
            mends: "hostname 'gw'".to_owned(),
        })
    );
    assert_eq!(
        read["system:locale/live"],
        Declared::Unbreakable("the daemon's own environment".to_owned())
    );
    assert_eq!(
        read["mounts:mounted/home"],
        failing(
            Module::Stopped {
                stopped: Stopped {
                    units: vec!["home.mount".to_owned()],
                    stop: Stop::ByTheScript,
                },
                breaks: Some("umount --lazy /home".to_owned()),
                mends: None,
            },
            Outcome::Silent
        )
    );
}

#[test]
fn a_breakers_line_the_build_does_not_write_is_read_as_none() {
    let read = declared(
        "k3s:ready\tcommands\tstop\tstart\tsilent\tworkload\n\
         k3s:node\tcommands\tstop\tstart\tsilent\tvoter\tvoter\n\
         k3s:voters\tcommands\tstop\tstart\tsilent\tthe pool\n\
         k3s:said\tcommands\tstop\tstart\n\
         k3s:quiet\tcommands\tstop\tstart\tquiet\n\
         a:b\tstopped-otherwise\ta.service\t\t\totherwise\n\
         a:c\tstopped\t \tx\t\totherwise\n\
         a:d\tcommands\tonly a break\n\
         a:e\tstopped\ta.service\tx\totherwise\n\
         a:f\tstopped\ta.service\tx\t\n\
         hardening:y\trefusing\tdeny\tallow\t/usr/sbin/unbound\tcapable\t-\n\
         wireguard:joined/vpn/phone\twireguard-peer-removed\tvpn\tsilent\n\
         wireguard:joined/vpn/tablet\twireguard-peer-removed\tvpn\t\
         AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n\
         not a line the build writes\n",
    );
    // A unit named twice is held once; a line that names none, stops
    // otherwise, or is short of a script, is read as no breaker; nor one
    // that names no outcome, or a word that is none -- a device's peer
    // without its key among them. A breaker says it takes the voter once,
    // by that word alone: a line that says more, or another word -- the
    // workload's too, which an attack says and a breaker never -- is none
    // the build writes.
    for none in [
        "a:b",
        "a:c",
        "a:d",
        "a:e",
        "a:f",
        "k3s:ready",
        "k3s:node",
        "k3s:voters",
        "k3s:said",
        "k3s:quiet",
        "hardening:y",
        "wireguard:joined/vpn/phone",
        "wireguard:joined/vpn/tablet",
    ] {
        assert!(!read.contains_key(none), "{none}: {read:?}");
    }
    assert!(read.is_empty(), "{read:?}");
}

#[test]
fn a_breaker_that_takes_the_voter_breaks_only_while_the_others_keep_the_quorum() {
    // Requirement: decision 0148, amended 2026-12-26 -- the same
    // declaration for a breaker that stops k3s as for a claim: it
    // breaks only once the others keep the quorum, and where they do
    // not it is a breaker that could not break, said with why -- never
    // a pass. Technique: equivalence partitioning over the quorum's
    // answer, in both the breaking run's cycle and the line's one by
    // one. Oracle: the breaker's mark, made or not.
    let kept: crate::quorum::Kept = || Ok(());
    let short: crate::quorum::Kept = || Err("1 of the 2 other voters reached".to_owned());
    let temporary = scratch("voter");
    let at = temporary.path();
    let path = at.join("hostname");
    std::fs::write(&path, "gw\n").expect("written");
    let marked = at.join("broke");
    let held = claim("file-equals", &[&path.display().to_string(), "gw"]);
    let script = Declared::Module {
        module: Module::Commands {
            breaks: format!(
                "touch '{}' && echo other > '{}'",
                marked.display(),
                path.display()
            ),
            mends: format!("echo gw > '{}'", path.display()),
        },
        outcome: Outcome::Otherwise,
        voter: true,
    };
    let manager = Manager::forgetting();
    assert_eq!(
        broken(
            (&held, Some(&script)),
            QUICK,
            (manager.machine(), short),
            &answer::about,
        )
        .0,
        Broken::Unmended("it could not be broken: 1 of the 2 other voters reached".to_owned())
    );
    assert!(!marked.exists(), "its breaker was not run");
    assert_eq!(manager.times_asked(), 0, "nor systemd asked");
    assert!(matches!(
        broken(
            (&held, Some(&script)),
            QUICK,
            (manager.machine(), kept),
            &answer::about,
        )
        .0,
        Broken::Failed(_)
    ));
    assert!(marked.exists(), "its breaker was run");
    // One by one, as the line asks it.
    std::fs::remove_file(&marked).expect("taken away");
    let breakers = format!(
        "{}\tcommands\ttouch '{}'\ttrue\totherwise\tvoter\n",
        held.id,
        marked.display()
    );
    let mut short_of_it = OneByOne::keeping(&breakers, manager.machine(), short);
    assert_eq!(
        short_of_it.broke(std::slice::from_ref(&held), &held.id),
        Err("it could not be broken: 1 of the 2 other voters reached".to_owned())
    );
    assert!(!marked.exists(), "its breaker was not run");
    let mut keeping = OneByOne::keeping(&breakers, manager.machine(), kept);
    assert_eq!(
        keeping.broke(std::slice::from_ref(&held), &held.id),
        Ok(Outcome::Otherwise)
    );
    assert!(marked.exists(), "its breaker was run");
    assert_eq!(keeping.mended(&held.id), Ok(()));
}

/// The module's breaker `module`, whose breaking takes no voter.
fn module(module: Module) -> Declared {
    failing(module, Outcome::Otherwise)
}

/// The breaker its module declares, `module`, whose fault makes
/// `outcome` of its claim.
fn failing(module: Module, outcome: Outcome) -> Declared {
    Declared::Module {
        module,
        outcome,
        voter: false,
    }
}

/// The breaker of a claim untrue while `units` are stopped.
fn stopping(units: &[&str], breaks: Option<&str>, mends: Option<&str>) -> Declared {
    module(Module::Stopped {
        stopped: Stopped {
            units: units.iter().map(|unit| (*unit).to_owned()).collect(),
            stop: Stop::WithWhatRequiresThem,
        },
        breaks: breaks.map(str::to_owned),
        mends: mends.map(str::to_owned),
    })
}

#[test]
fn a_claim_untrue_while_its_unit_is_stopped_fails_while_held_and_holds_once_released() {
    let manager = Manager::forgetting();
    let stopped = manager.units.stopped("a.service");
    // The unit runs while its mark of being stopped is not there.
    let runs = claim(
        "command-succeeds",
        &["test", "!", "-e", &stopped.display().to_string()],
    );
    let (came, _) = broken(
        (&runs, Some(&stopping(&["a.service"], None, None))),
        QUICK,
        (manager.machine(), unasked),
        &answer::about,
    );
    assert!(matches!(came, Broken::Failed(_)), "{came:?}");
    // Started again, and nothing of the hold left.
    assert!(!stopped.exists());
    assert!(!manager.units.drop_in("a.service").exists());
    // systemd forgot before the breaking and before the mend.
    assert_eq!(manager.times_asked(), 2);
}

#[test]
fn a_claim_that_held_while_its_units_were_held_says_what_the_manager_said() {
    let manager = Manager::forgetting();
    let (came, _) = broken(
        (
            &claim("command-succeeds", &["true"]),
            Some(&stopping(&["a.service"], None, None)),
        ),
        QUICK,
        (manager.machine(), unasked),
        &answer::about,
    );
    assert_eq!(
        came,
        Broken::Held(
            "it held while it was broken; the manager said nothing of a.service since it \
             was held"
                .to_owned()
        )
    );
}

#[test]
fn a_hold_and_a_script_that_fail_are_said_and_nothing_is_left_held() {
    let manager = Manager::forgetting();
    let temporary = scratch("held-scripts");
    let mended = temporary.path().join("mended");
    let runs = claim("command-succeeds", &["true"]);
    // The rest of the breaking fails: the rest mended, the unit released.
    let (came, _) = broken(
        (
            &runs,
            Some(&stopping(
                &["a.service"],
                Some("echo partway >&2; false"),
                Some(&format!("touch {}", mended.display())),
            )),
        ),
        QUICK,
        (manager.machine(), unasked),
        &answer::about,
    );
    assert_eq!(
        came,
        Broken::Unmended(
            "it could not be broken: \"echo partway >&2; false\" failed: partway; what it \
             did is mended"
                .to_owned()
        )
    );
    assert!(mended.exists());
    assert!(!manager.units.stopped("a.service").exists());
    assert!(!manager.units.drop_in("a.service").exists());
    // A unit that will not stop: released, and said.
    let (came, _) = broken(
        (
            &runs,
            Some(&stopping(&["refused.service"], Some("false"), None)),
        ),
        QUICK,
        (manager.machine(), unasked),
        &answer::about,
    );
    let Broken::Unmended(why) = came else {
        panic!("{came:?}");
    };
    assert!(
        why.starts_with("it could not be broken: ")
            && why.ends_with("they are released and started again"),
        "{why}"
    );
    // A mend whose script fails: said, the units released all the same.
    let (came, _) = broken(
        (
            &runs,
            Some(&stopping(
                &["a.service"],
                None,
                Some("echo stuck >&2; false"),
            )),
        ),
        QUICK,
        (manager.machine(), unasked),
        &answer::about,
    );
    assert_eq!(
        came,
        Broken::Unmended("\"echo stuck >&2; false\" failed: stuck".to_owned())
    );
    assert!(!manager.units.stopped("a.service").exists());
    // The breaking, its mend and the start after it failing: each said.
    let (came, _) = broken(
        (
            &runs,
            Some(&stopping(
                &["unstartable.service"],
                Some("echo partway >&2; false"),
                Some("echo stuck >&2; false"),
            )),
        ),
        QUICK,
        (manager.machine(), unasked),
        &answer::about,
    );
    let Broken::Unmended(why) = came else {
        panic!("{came:?}");
    };
    assert!(
        why.starts_with(
            "it could not be broken: \"echo partway >&2; false\" failed: partway; and \
             mending what it did: \"echo stuck >&2; false\" failed: stuck; "
        ) && why.ends_with("failed: Failed to start unstartable.service"),
        "{why}"
    );
    assert!(!manager.units.drop_in("unstartable.service").exists());
}

#[test]
fn units_held_one_by_one_are_released_as_told_and_a_lost_hold_is_said() {
    let manager = Manager::forgetting();
    let held = claim("command-succeeds", &["true"]);
    let mut one_by_one = OneByOne::new(
        "a:b\tstopped\ta.service\t\techo stuck >&2; false\totherwise\n",
        manager.machine(),
    );
    assert_eq!(
        one_by_one.broke(std::slice::from_ref(&held), &held.id),
        Ok(Outcome::Otherwise)
    );
    assert!(manager.units.stopped("a.service").exists());
    // Its drop-in taken away behind the daemon's back, and its mend's
    // script failing: both said.
    std::fs::remove_file(manager.units.drop_in("a.service")).expect("taken away");
    let why = one_by_one.mended("a:b").expect_err("both failed");
    assert!(
        why.starts_with("\"echo stuck >&2; false\" failed: stuck; ")
            && why.contains("a.service.d/atomos-held.conf: "),
        "{why}"
    );
    assert!(!manager.units.stopped("a.service").exists());
    // Its drop-in taken away alone: the release says so.
    let mut one_by_one = OneByOne::new(
        "a:b\tstopped\ta.service\t\t\totherwise\n",
        manager.machine(),
    );
    assert_eq!(
        one_by_one.broke(std::slice::from_ref(&held), &held.id),
        Ok(Outcome::Otherwise)
    );
    std::fs::remove_file(manager.units.drop_in("a.service")).expect("taken away");
    let why = one_by_one.mended("a:b").expect_err("released partway");
    assert!(why.contains("a.service.d/atomos-held.conf: "), "{why}");
    // A hold that fails one by one is said as the breaker's.
    let mut one_by_one = OneByOne::new(
        "a:b\tstopped\trefused.service\t\t\totherwise\n",
        manager.machine(),
    );
    let why = one_by_one
        .broke(std::slice::from_ref(&held), &held.id)
        .expect_err("refused");
    assert!(why.starts_with("it could not be broken: "), "{why}");
}

/// Verifies: REQ-TEST-875. Technique: partition. Oracle: specification.
/// A kind of WireGuard's, and a module's peer taken away, are broken by
/// the daemon's own reader of the kernel, and what it took is put back
/// by it: a claim whose fields say no device, a peer of no key, and a
/// device the kernel has not, each said as that reader says it; a kind
/// none of WireGuard's is none of its breakers'.
#[test]
fn a_wireguard_claim_and_a_module_s_peer_are_broken_by_the_daemon_s_own_reader() {
    let manager = Manager::forgetting();
    let keyed = claim("wireguard-keyed", &[]);
    let mut one_by_one = OneByOne::new("", manager.machine());
    assert_eq!(
        one_by_one.broke(std::slice::from_ref(&keyed), &keyed.id),
        Err("it could not be broken: a WireGuard key claim names its device alone".to_owned())
    );
    let joined = claim("command-succeeds", &["true"]);
    let mut one_by_one = OneByOne::new(
        "a:b\twireguard-peer-removed\tvpn\tAAAA\tsilent\n",
        manager.machine(),
    );
    assert_eq!(
        one_by_one.broke(std::slice::from_ref(&joined), &joined.id),
        Err("it could not be broken: \"AAAA\" is no WireGuard public key".to_owned())
    );
    // A device no namespace of the test's has: refused, by the kernel
    // or for want of the family, and said.
    let taken = crate::wireguard::Taken::Port {
        device: "atomos-none".to_owned(),
        port: 51_820,
    };
    assert!(mend(Undo::Wireguard(taken), manager.machine()).is_err());
    // A kind none of WireGuard's is broken by none of its breakers.
    let other = ByItsKind::Wireguard {
        kind: "file-equals".to_owned(),
        fields: Vec::new(),
    };
    assert_eq!(
        applied(other).map(|_| ()),
        Err("no breaker for a file-equals claim".to_owned())
    );
}

#[test]
fn a_kernel_setting_is_given_another_value_on_its_last_match_and_given_back() {
    // Requirement: a kernel setting's claim is broken as its kind is
    // (docs/boot/testd.md, "How each claim is broken"), on the last
    // setting its name matches, and mended to what it held. Technique: a
    // tree standing for /proc/sys. Oracle: the files' contents.
    assert_eq!(
        by_its_kind("kernel-setting", &["net.ipv4.conf.*.send_redirects", "0"]),
        Ok((
            ByItsKind::Set {
                root: PathBuf::from("/proc/sys"),
                name: "net.ipv4.conf.*.send_redirects".to_owned(),
                value: "0".to_owned(),
                held: true,
            },
            Outcome::Otherwise
        ))
    );
    assert_eq!(
        by_its_kind("kernel-setting-not", &["kernel.sysrq", "1"]),
        Ok((
            ByItsKind::Set {
                root: PathBuf::from("/proc/sys"),
                name: "kernel.sysrq".to_owned(),
                value: "1".to_owned(),
                held: false,
            },
            Outcome::Otherwise
        ))
    );
    let root = scratch("setting");
    let card = |name: &str| {
        root.path()
            .join(format!("net/ipv4/conf/{name}/send_redirects"))
    };
    for name in ["all", "eth0.10", "lo"] {
        std::fs::create_dir_all(card(name).parent().expect("a parent")).expect("made");
        std::fs::write(card(name), "0\n").expect("written");
    }
    let undo = applied(ByItsKind::Set {
        root: root.path().to_owned(),
        name: "net.ipv4.conf.*.send_redirects".to_owned(),
        value: "0".to_owned(),
        held: true,
    })
    .expect("broken");
    // The last, by its path: the loopback's.
    let held = |name: &str| std::fs::read_to_string(card(name)).expect("read");
    assert_eq!(
        [held("all"), held("eth0.10"), held("lo")],
        ["0\n", "0\n", "1\n"]
    );
    undo.apply(held::MACHINE).expect("mended");
    assert_eq!(held("lo"), "0\n");
    // Held to another: given the value itself.
    let undo = set_otherwise(
        root.path(),
        "net/ipv4/conf/eth0.10/send_redirects",
        "1",
        false,
    )
    .expect("broken");
    assert_eq!(held("eth0.10"), "1\n");
    undo.apply(held::MACHINE).expect("mended");
    assert_eq!(held("eth0.10"), "0\n");
    // IPv4's forwarding of every interface: put back, and after it what
    // its change derives -- here the redirects the kernel turns on as
    // forwarding goes back off, written as the kernel would.
    for (path, value) in [
        ("net/ipv4/ip_forward", "0\n"),
        ("net/ipv4/conf/all/accept_redirects", "0\n"),
    ] {
        std::fs::write(root.path().join(path), value).expect("written");
    }
    let undo = set_otherwise(root.path(), "net.ipv4.ip_forward", "0", true).expect("broken");
    let setting = |path: &str| std::fs::read_to_string(root.path().join(path)).expect("read");
    assert_eq!(setting("net/ipv4/ip_forward"), "1\n");
    std::fs::write(
        root.path().join("net/ipv4/conf/all/accept_redirects"),
        "1\n",
    )
    .expect("written");
    undo.apply(held::MACHINE).expect("mended");
    assert_eq!(
        [
            setting("net/ipv4/ip_forward"),
            setting("net/ipv4/conf/all/accept_redirects")
        ],
        ["0\n", "0\n"]
    );
    // A name that matches nothing, and a setting the kernel refuses: no
    // breaker, and why.
    let why = set_otherwise(root.path(), "net.ipv4.conf.wg*.send_redirects", "0", true)
        .map(|_| ())
        .expect_err("nothing to break");
    assert!(why.contains("matches no setting under"), "{why}");
    std::fs::write(root.path().join("held"), "0\n").expect("written");
    atomos_testkit::mode::set(root.path().join("held"), 0o000).expect("a mode");
    let why = set_otherwise(root.path(), "held", "0", true)
        .map(|_| ())
        .expect_err("not readable");
    assert!(why.starts_with("reading "), "{why}");
    // What its change derives, not readable: no breaker, and the setting
    // left as it was, as nothing could be given back after it.
    let redirects = root.path().join("net/ipv4/conf/all/accept_redirects");
    atomos_testkit::mode::set(&redirects, 0o000).expect("a mode");
    let why = set_otherwise(root.path(), "net.ipv4.ip_forward", "0", true)
        .map(|_| ())
        .expect_err("what it derives not readable");
    assert!(
        why.starts_with(&format!("reading {}: ", redirects.display())),
        "{why}"
    );
    assert_eq!(setting("net/ipv4/ip_forward"), "0\n");
}

#[test]
fn a_file_s_claim_fails_while_its_file_is_broken_and_holds_again_once_mended() {
    let temporary = scratch("file");
    let at = temporary.path();
    let path = at.join("hostname");
    std::fs::write(&path, "gw\n").expect("written");
    let path = path.display().to_string();
    // Each says why it failed while broken: what the claim found instead.
    for (claim, why) in [
        (
            claim("file-equals", &[&path, "gw"]),
            format!("{path} holds \"broken by a test\""),
        ),
        (
            claim("file-contains", &[&path, "gw"]),
            format!("nothing in {path} matched \"gw\""),
        ),
        (
            claim("path-is", &[&path, "file"]),
            format!("{path} is not there"),
        ),
    ] {
        assert_eq!(quick(&claim, None), Broken::Failed(why), "{}", claim.kind);
        assert_eq!(std::fs::read_to_string(&path).expect("put back"), "gw\n");
    }
    let link = at.join("localtime");
    std::os::unix::fs::symlink("/usr/share/zoneinfo/Europe/Berlin", &link).expect("a link");
    let link = link.display().to_string();
    assert_eq!(
        quick(&claim("symlink-ends-with", &[&link, "Europe/Berlin"]), None),
        Broken::Failed(format!("{link} points at \"/atomos-broken\""))
    );
    assert_eq!(
        std::fs::read_link(&link).expect("put back"),
        Path::new("/usr/share/zoneinfo/Europe/Berlin")
    );
    atomos_testkit::mode::set(&path, 0o644).expect("a mode");
    assert_eq!(
        quick(&claim("file-mode", &[&path, "644"]), None),
        Broken::Failed(format!("{path} is 645, not 644"))
    );
    assert_eq!(
        std::fs::metadata(&path)
            .expect("there")
            .permissions()
            .mode()
            & 0o7777,
        0o644
    );
}

#[test]
fn an_access_control_list_is_taken_away_and_put_back() {
    let temporary = scratch("acl");
    let at = temporary.path();
    let path = at.join("journal");
    std::fs::create_dir(&path).expect("a directory");
    let said = path.display().to_string();
    // The entry names the test's own group, which every user namespace
    // it can run in maps: a group of another's is nobody where the
    // namespace does not map it, and the kernel refuses an entry naming
    // it with EINVAL, as it maps the entry's ID in (acl(5),
    // user_namespaces(7)). Said as `getfacl` says it, by its name where
    // the user database gives one: the test's own names none, so by its
    // number.
    let group = atomos_syscall::process::getegid().as_raw();
    let entry = format!("group:{group}:r-x");
    let claim = claim("file-acl", &[&said, &entry]);
    let multiplexer = Multiplexer::serving(&at.join("io.systemd.Multiplexer"), Records::default())
        .expect("the multiplexer serving");
    let accounts = Database::at(multiplexer.socket().to_path_buf(), WITHIN);
    let manager = Manager::forgetting();
    let ask = |claim: &Claim| answer::about_in(claim, &accounts);
    // The breaker: with no list to take away, nothing is broken, and
    // the claim it breaks is said to be one whose breaker is wrong.
    let (Broken::Unmended(why), _) =
        broken((&claim, None), QUICK, (manager.machine(), unasked), &ask)
    else {
        panic!("a list taken away where there is none");
    };
    assert!(
        why.starts_with(&format!(
            "it could not be broken: reading the access control list of {said}: "
        )),
        "{why}"
    );
    // owner rwx, group r-x, the test's group r-x, the mask r-x, others
    // r-x.
    let mut value = 2u32.to_le_bytes().to_vec();
    for (tag, bits, id) in [
        (1u16, 7u16, u32::MAX),
        (4, 5, u32::MAX),
        (8, 5, group),
        (0x10, 5, u32::MAX),
        (0x20, 5, u32::MAX),
    ] {
        value.extend(tag.to_le_bytes());
        value.extend(bits.to_le_bytes());
        value.extend(id.to_le_bytes());
    }
    atomos_syscall::fs::setxattr(&path, crate::answer::ACL, &value)
        .expect("an access control list: a filesystem that keeps one");
    assert_eq!(
        broken((&claim, None), QUICK, (manager.machine(), unasked), &ask).0,
        Broken::Failed(format!("{said} has no access control list"))
    );
    let back = atomos_syscall::fs::getxattr(said.as_str(), crate::answer::ACL).expect("put back");
    assert_eq!(back, value);
}

#[test]
fn a_key_or_a_log_where_none_may_be_is_planted_and_taken_away() {
    let temporary = scratch("planted");
    let at = temporary.path();
    let root = at.display().to_string();
    assert_eq!(
        quick(&claim("no-private-keys", &[&root]), None),
        Broken::Failed(format!("{root}/atomos-broken.key looks like a private key"))
    );
    assert_eq!(
        quick(&claim("no-log-files", &[&root]), None),
        Broken::Failed(format!(
            "{root}/atomos-broken.log: a file of its own beside the journal"
        ))
    );
    assert_eq!(std::fs::read_dir(at).expect("the directory").count(), 0);
}

/// Requirement: docs/boot/testd.md, the breaking run -- a claim with
/// no breaker is said as such, and a breaker after which the claim is
/// another's or fails is a breaker that is wrong. Technique:
/// equivalence partitioning over what the claim answers once mended and
/// over the declarations. Oracle: the outcome and the word the run's
/// line says it by.
#[test]
fn a_claim_unbreakable_or_not_its_own_again_once_mended_is_said_so() {
    let held = claim("file-equals", &["/nonexistent/hostname", "gw"]);
    let none = quick(
        &held,
        Some(&Declared::Unbreakable(
            "the daemon's own environment".to_owned(),
        )),
    );
    assert_eq!(
        none,
        Broken::None("the daemon's own environment".to_owned())
    );
    assert_eq!(none.came().word(), "none");
    // Broken and mended by scripts that change nothing, the claim
    // asked as `answers` answers it, every time.
    let nothing = Declared::Module {
        module: Module::Commands {
            breaks: "true".to_owned(),
            mends: "true".to_owned(),
        },
        outcome: Outcome::Otherwise,
        voter: false,
    };
    let asked = |answers: fn(&Claim) -> Answer| {
        let manager = Manager::forgetting();
        broken(
            (&held, Some(&nothing)),
            QUICK,
            (manager.machine(), unasked),
            &answers,
        )
        .0
    };
    let elsewhere = asked(|_| Answer::Elsewhere("the prober's"));
    assert_eq!(
        elsewhere,
        Broken::Unmended("it is asked elsewhere now: the prober's".to_owned())
    );
    assert_eq!(elsewhere.came().word(), "unmended");
    assert_eq!(
        asked(|_| Answer::Failed("it says other".to_owned())),
        Broken::Unmended("it does not hold again: it says other".to_owned())
    );
    // In the run, a claim of a kind no breaker breaks is counted
    // without one, and the run passes.
    let unbroken = claim("command-succeeds", &["true"]);
    let manager = Manager::forgetting();
    assert!(run_over(
        std::slice::from_ref(&unbroken),
        &[true],
        ("", ""),
        manager.machine()
    ));
}

#[test]
fn why_a_claim_failed_while_broken_is_said_whole_on_its_one_line() {
    // A command's why: the script over lines, a tab, and what it said.
    let why = "timeout 180 sh -c node=$0\nroot=/sys/fs/cgroup/$1\texited 1: a\\b\r";
    let held = claim("command-succeeds", &["true"]);
    let line = Broken::Failed(why.to_owned()).line(&held, Asked::default(), (212, 1));
    assert!(!line.contains(['\n', '\r']), "{line}");
    let (said, took) = line
        .strip_prefix("TESTD broken failed a:b [a:1]\t")
        .and_then(|rest| rest.rsplit_once("\ttook="))
        .expect(&line);
    assert_eq!(took, "212\tat=1");
    assert_eq!(atomos_test_world::unescape(said), why);
    // The record before when, as `atomos test` reads it.
    let record = line.strip_suffix("\tat=1").expect(&line);
    let read = atomos_test_world::broken::Broken::read(record).expect(&line);
    assert_eq!(read.why, why);
    assert_eq!(read.took, Some(212));
    assert_eq!(
        Broken::None(String::new()).line(&held, Asked::default(), (0, 1)),
        "TESTD broken none a:b [a:1]\t\ttook=0\tat=1"
    );
}

#[test]
fn a_claim_its_breaker_does_not_break_is_said_to_have_held() {
    let temporary = scratch("held");
    let at = temporary.path();
    let path = at.join("file");
    std::fs::write(&path, "gw\n").expect("written");
    let path = path.display().to_string();
    // A breaker that changes something else: the claim holds through it.
    let elsewhere = module(Module::Commands {
        breaks: "true".to_owned(),
        mends: "true".to_owned(),
    });
    assert!(matches!(
        quick(&claim("file-equals", &[&path, "gw"]), Some(&elsewhere)),
        Broken::Held(_)
    ));
    // One that cannot run is a breaker that is wrong.
    let refused = module(Module::Commands {
        breaks: "false".to_owned(),
        mends: "true".to_owned(),
    });
    assert!(matches!(
        quick(&claim("file-equals", &[&path, "gw"]), Some(&refused)),
        Broken::Unmended(_)
    ));
    // And a command's claim with no breaker of its module's has none.
    assert!(matches!(
        quick(&claim("command-succeeds", &["true"]), None),
        Broken::None(_)
    ));
}

/// The specification, which says which kinds are broken as they are.
const SPECIFIED: &str = include_str!("../../../../docs/boot/testd.md");

/// The words in backticks.
fn quoted(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// The kinds a table of the specification names in its first column,
/// below `header`.
fn tabled(header: &str) -> Vec<&'static str> {
    SPECIFIED
        .lines()
        .skip_while(|line| *line != header)
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .flat_map(|line| quoted(line.split('|').nth(1).unwrap_or_default()))
        .collect()
}

/// The kinds the specification says are not broken at all.
fn not_broken_at_all() -> Vec<&'static str> {
    let from = SPECIFIED
        .find("are not broken at all:")
        .expect("the specification says which kinds are not broken at all");
    let to = from + SPECIFIED[from..].find(".\n").expect("a sentence");
    quoted(&SPECIFIED[from..to])
}

/// The header of the specification's table of the kinds the daemon
/// breaks as they are, with the outcome each one's fault makes.
const BROKEN_BY: &str = "| Kind | Broken by | Its claim meets |";

/// Requirement: M3.226 -- every claim's outcome filled in from what
/// its fault does. Technique: specification-based, each row of the
/// table. Oracle: the specification's third column, the outcome's word,
/// against the outcome the daemon plants with each kind of the row.
#[test]
fn a_kind_s_fault_makes_the_outcome_the_specification_says() {
    // Fields of every shape a kind's claim has, as the table plans them,
    // each asked with as many of them as a claim of the kind has.
    let shapes: [&[&str]; 8] = [
        &["/nowhere"; 5],
        &["private", "tcp/22", "private", "-", "-"],
        &["private", "192.0.2.1"],
        &["private", "private", "wiki.example", "443"],
        &["private", "private", "tcp/443"],
        &[
            "private",
            "private",
            "http://wiki.example:8080/",
            "200",
            "10",
        ],
        &[
            "private",
            "wiki.example",
            "private",
            "internal",
            "443",
            "page",
        ],
        &["private", "private", "tcp/443", "5"],
    ];
    let rows: Vec<&str> = SPECIFIED
        .lines()
        .skip_while(|line| *line != BROKEN_BY)
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .collect();
    assert!(rows.len() > 20, "{rows:?}");
    let mut seen = 0;
    for row in rows {
        let cells: Vec<&str> = row.split('|').collect();
        let [_, kinds, _, meets, ..] = &cells[..] else {
            panic!("a row of three cells: {row}");
        };
        let [word] = &quoted(meets)[..] else {
            panic!("one outcome's word: {row}");
        };
        let outcome = Outcome::read(word).expect("an outcome's word");
        for kind in quoted(kinds) {
            let planted: Vec<Outcome> = shapes
                .iter()
                .flat_map(|shape| (0..=shape.len()).map(|count| &shape[..count]))
                .filter_map(|shape| by_its_kind(kind, shape).ok().map(|(_, outcome)| outcome))
                .collect();
            assert!(!planted.is_empty(), "{kind}: no shape plans its fault");
            assert!(
                planted.iter().all(|planted| *planted == outcome),
                "{kind}: {planted:?}, the specification {outcome:?}"
            );
            seen += 1;
        }
    }
    assert!(seen > 25, "{seen}");
}

#[test]
fn a_kind_is_broken_as_it_is_where_the_specification_says_and_nowhere_else() {
    let broken = tabled(BROKEN_BY);
    let every = tabled("| Kind | Fields |");
    assert!(
        broken.len() > 10 && every.len() > 20,
        "{broken:?} {every:?}"
    );
    // Fields of every shape a kind's claim has: a path, a network and a
    // port, a network and an address, a TLS server audited, a connection
    // timed.
    let shapes: [&[&str]; 8] = [
        &["/nowhere"; 5],
        &["private", "tcp/22", "private", "-", "-"],
        &["private", "192.0.2.1"],
        &["private", "private", "wiki.example", "443"],
        &["private", "private", "tcp/443"],
        &[
            "private",
            "private",
            "http://wiki.example:8080/",
            "200",
            "10",
        ],
        &[
            "private",
            "wiki.example",
            "private",
            "internal",
            "443",
            "page",
        ],
        &["private", "private", "tcp/443", "5"],
    ];
    for kind in every.iter().filter(|kind| **kind != "unbuilt") {
        // Planned for, as many fields as a claim of any kind has: what
        // would be done, and nothing is.
        let planned = shapes
            .iter()
            .any(|shape| (0..=shape.len()).any(|count| by_its_kind(kind, &shape[..count]).is_ok()));
        assert_eq!(
            planned,
            broken.contains(kind),
            "{kind}: broken as it is in the specification, or by its module's line"
        );
    }
    for kind in &broken {
        assert!(every.contains(kind), "{kind} is not a kind of claim");
    }
}

#[test]
fn the_kinds_not_broken_at_all_are_ones_nobody_asks_on_a_running_machine() {
    // Asked elsewhere -- by the build, not the prober -- and broken by no
    // kind's breaker.
    let broken = tabled(BROKEN_BY);
    let unbroken = not_broken_at_all();
    assert_ne!(unbroken, Vec::<&str>::new());
    for kind in unbroken {
        assert!(
            answer::not_from_here(kind).is_some(),
            "{kind} is answered here"
        );
        assert!(!broken.contains(&kind), "{kind} is broken after all");
        assert_eq!(
            by_its_kind(kind, &["private", "tcp/22", "private"]).map(|_| ()),
            Err(format!(
                "no breaker for a {kind} claim: its module says how to break it, or why it \
                 cannot"
            ))
        );
    }
}

#[test]
fn one_claim_is_broken_and_mended_as_it_is_told_and_says_why_not_otherwise() {
    let temporary = scratch("one-by-one");
    let at = temporary.path();
    let path = at.join("file");
    std::fs::write(&path, "gw\n").expect("written");
    let held = claim("file-equals", &[&path.display().to_string(), "gw"]);
    let manager = Manager::forgetting();
    let mut one_by_one = OneByOne::new(
        "a:b\tunbreakable\twhat nothing on a running machine changes\n",
        manager.machine(),
    );
    assert_eq!(
        one_by_one.broke(std::slice::from_ref(&held), &held.id),
        Err("what nothing on a running machine changes".to_owned()),
        "its module says why not"
    );
    let mut one_by_one = OneByOne::new("", manager.machine());
    assert_eq!(one_by_one.mended("a:b"), Err("it is not broken".to_owned()));
    // A claim the machine does not have: said so, nothing broken.
    assert_eq!(
        one_by_one.broke(std::slice::from_ref(&held), "a:c"),
        Err("no such claim".to_owned())
    );
    assert_eq!(manager.times_asked(), 0);
    assert_eq!(
        one_by_one.broke(std::slice::from_ref(&held), &held.id),
        Ok(Outcome::Otherwise)
    );
    assert_eq!(std::fs::read(&path).expect("there"), BROKEN);
    assert_eq!(
        one_by_one.broke(std::slice::from_ref(&held), &held.id),
        Err("it is broken already".to_owned())
    );
    assert_eq!(one_by_one.mended("a:b"), Ok(()));
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
    // systemd asked to forget before each.
    assert_eq!(manager.times_asked(), 2);
}

#[test]
fn a_manager_that_will_not_forget_keeps_a_claim_from_being_broken_or_mended() {
    let temporary = scratch("unforgetting");
    let at = temporary.path();
    let path = at.join("file");
    std::fs::write(&path, "gw\n").expect("written");
    let held = claim("file-equals", &[&path.display().to_string(), "gw"]);
    let marked = at.join("broke");
    let script = module(Module::Commands {
        breaks: format!("touch '{}'", marked.display()),
        mends: "true".to_owned(),
    });
    let refused = "it could not be broken: systemd did not forget its units' starts: Access \
                   denied";

    // The breaking run's: neither a script nor a kind's breaking begun.
    let manager = Manager::start(0);
    let (came, asked) = broken(
        (&held, Some(&script)),
        QUICK,
        (manager.machine(), unasked),
        &answer::about,
    );
    assert_eq!(came, Broken::Unmended(refused.to_owned()));
    assert_eq!(
        asked,
        super::Asked::default(),
        "nothing asked of a claim never broken"
    );
    assert!(!marked.exists(), "its breaker was not run");
    let (came, _) = broken(
        (&held, None),
        QUICK,
        (manager.machine(), unasked),
        &answer::about,
    );
    assert_eq!(came, Broken::Unmended(refused.to_owned()));
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
    // Broken, and refused before the mending: mended all the same, and
    // a breaker that is wrong.
    let manager = Manager::start(1);
    let (came, _) = broken(
        (&held, None),
        QUICK,
        (manager.machine(), unasked),
        &answer::about,
    );
    assert_eq!(
        came,
        Broken::Unmended("systemd did not forget its units' starts: Access denied".to_owned())
    );
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");

    // One by one: not broken; and refused once broken, mended all the
    // same, and said.
    let manager = Manager::start(0);
    let mut one_by_one = OneByOne::new(
        &format!("a:b\tcommands\t{}", "true\ttrue\totherwise"),
        manager.machine(),
    );
    assert_eq!(
        one_by_one.broke(std::slice::from_ref(&held), &held.id),
        Err(refused.to_owned())
    );
    let mut one_by_one = OneByOne::new("", manager.machine());
    assert_eq!(
        one_by_one.broke(std::slice::from_ref(&held), &held.id),
        Err(refused.to_owned())
    );
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
    let manager = Manager::start(1);
    let mut one_by_one = OneByOne::new("", manager.machine());
    assert_eq!(
        one_by_one.broke(std::slice::from_ref(&held), &held.id),
        Ok(Outcome::Otherwise)
    );
    assert_eq!(
        one_by_one.mended("a:b"),
        Err("systemd did not forget its units' starts: Access denied".to_owned())
    );
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
    assert_eq!(one_by_one.mended("a:b"), Err("it is not broken".to_owned()));
}

#[test]
fn a_breaker_that_fails_partway_is_mended_all_the_same_and_says_so() {
    // A module's script that changed the file before it failed (the
    // flagship's breaking boot, where Kea's file was edited and the
    // restart that followed hung): its mending run all the same, and
    // what that came to said beside why.
    let temporary = scratch("partway");
    let path = temporary.path().join("file");
    std::fs::write(&path, "gw\n").expect("written");
    let quoted = super::quoted(&path);
    let path_text = path.display().to_string();
    let partway = module(Module::Commands {
        breaks: format!("echo broken > {quoted} && false"),
        mends: format!("echo gw > {quoted}"),
    });
    let came = quick(&claim("file-equals", &[&path_text, "gw"]), Some(&partway));
    assert!(
        matches!(&came, Broken::Unmended(why) if why.starts_with("it could not be broken: ")
            && why.ends_with("; what it did is mended")),
        "{came:?}"
    );
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
    // A mending that fails too says why, beside the breaking's.
    let unmendable = module(Module::Commands {
        breaks: format!("echo broken > {quoted} && false"),
        mends: "echo cannot >&2; false".to_owned(),
    });
    let came = quick(
        &claim("file-equals", &[&path_text, "gw"]),
        Some(&unmendable),
    );
    assert!(
        matches!(&came, Broken::Unmended(why) if why.contains("; and mending what it did: ")
            && why.ends_with("failed: cannot")),
        "{came:?}"
    );
    // One at a time, on its line, the same.
    std::fs::write(&path, "gw\n").expect("written");
    let manager = Manager::forgetting();
    let breakers =
        format!("a:b\tcommands\techo broken > {quoted} && false\techo gw > {quoted}\totherwise\n");
    let mut one_by_one = OneByOne::new(&breakers, manager.machine());
    let held = claim("file-equals", &[&path_text, "gw"]);
    let why = one_by_one
        .broke(std::slice::from_ref(&held), &held.id)
        .expect_err("it fails partway");
    assert!(why.ends_with("; what it did is mended"), "{why}");
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
    assert_eq!(one_by_one.mended("a:b"), Err("it is not broken".to_owned()));
    // And a kind's script, as the prober's kinds are broken.
    let scripted = super::applied(ByItsKind::Scripted {
        breaks: format!("echo broken > {quoted} && false"),
        mends: format!("echo gw > {quoted}"),
    });
    assert!(
        scripted
            .as_ref()
            .is_err_and(|why| why.ends_with("; what it did is mended")),
        "{scripted:?}"
    );
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
}

// Requirement: the unowned socket a breaker of `sockets-attributed`
// makes is at a port no tunnel of the claim's is at, so that the rule
// of a tunnel's port never counts it as that interface's and the claim
// fails as it must (roadmap M3.170; the review's finding 4).
// Technique: boundary (no tunnel; a tunnel at 4799; tunnels at 4799 and
// 4800; fields that are no pairs). Oracle: the device's port, the last
// word of the daemon's own `vxlan <name> <identifier> <port>`.
#[test]
fn an_unowned_socket_is_made_at_a_port_no_tunnel_of_the_claim_s_is_at() {
    let port = |fields: &[&str]| match by_its_kind("sockets-attributed", fields) {
        Ok((ByItsKind::Commanded { breaks, .. }, _)) => breaks[0].last().expect("a port").clone(),
        _ => panic!("an unowned socket's plan"),
    };
    assert_eq!(port(&[]), "4799");
    assert_eq!(port(&["wireguard/vpn", "4799"]), "4800");
    assert_eq!(
        port(&[
            "wireguard/vpn",
            "4799",
            "links/vx0",
            "4800",
            "wireguard/site",
            "51820"
        ]),
        "4801"
    );
    assert!(by_its_kind("sockets-attributed", &["wireguard/vpn"]).is_err());
}

// Requirement: the claims of the machine's sockets are broken by the
// daemon's own commands, each a program and its words, no shell, and
// mended as far as a breaker went where one fails (Q-230; roadmap
// M3.170). Technique: partition (each kind's plan; a breaker that
// works, one that fails partway, one that cannot be run). Oracle: the
// commands' effects on a file of the test's own, and the plans' words.
#[test]
fn the_sockets_claims_are_broken_by_commands_and_mended_as_far_as_they_went() {
    let Ok((ByItsKind::Commanded { breaks, mends }, Outcome::Otherwise)) = by_its_kind(
        "listeners-declared",
        &["lan", "provider", "9,10,22", "uplink", "consumer", "11"],
    ) else {
        panic!("a listener's plan");
    };
    assert_eq!(
        breaks,
        [owned(&[
            "systemd-run",
            "--quiet",
            "--collect",
            "--unit=atomos-broken-sockets",
            "/usr/lib/atomos/atomos-testd",
            "listen",
            "0.0.0.0",
            "tcp/12",
        ])],
        "the first port no network declares, served or not"
    );
    assert_eq!(
        mends,
        [owned(&[
            "systemctl",
            "stop",
            "atomos-broken-sockets.service"
        ])]
    );
    assert!(by_its_kind("listeners-declared", &["lan"]).is_err());
    let Ok((ByItsKind::Commanded { breaks, mends }, Outcome::Otherwise)) =
        by_its_kind("sockets-attributed", &[])
    else {
        panic!("an unowned socket's plan");
    };
    assert_eq!(breaks.len(), 1);
    assert_eq!(
        breaks[0][..5],
        owned(&[
            "systemd-run",
            "--quiet",
            "--collect",
            "--wait",
            "--unit=atomos-broken-sockets"
        ])
    );
    assert!(breaks[0].ends_with(&owned(&[
        "/usr/lib/atomos/atomos-testd",
        "vxlan",
        "atomos-broken",
        "4242",
        "4799"
    ])));
    assert_eq!(
        mends,
        [owned(&[
            "/usr/lib/atomos/atomos-testd",
            "unlink",
            "atomos-broken"
        ])],
        "the daemon's own verbs: an image need carry no ip"
    );

    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let mark = directory.path().join("broken");
    let path = mark.to_str().expect("a path of text");
    let undo = super::applied(ByItsKind::Commanded {
        breaks: vec![owned(&["touch", path])],
        mends: vec![owned(&["rm", path])],
    })
    .expect("broken");
    assert!(mark.exists());
    undo.apply(held::MACHINE).expect("mended");
    assert!(!mark.exists());
    let why = super::applied(ByItsKind::Commanded {
        breaks: vec![owned(&["touch", path]), owned(&["false"])],
        mends: vec![owned(&["rm", path])],
    })
    .expect_err("it fails partway");
    assert!(
        why.starts_with("false failed") && why.ends_with("; what it did is mended"),
        "{why}"
    );
    assert!(!mark.exists());
    let why = super::applied(ByItsKind::Commanded {
        breaks: vec![owned(&["/nonexistent/breaker"])],
        mends: vec![owned(&["false"])],
    })
    .expect_err("it cannot be run");
    assert!(
        why.starts_with("/nonexistent/breaker ")
            && why.ends_with("; and mending what it did: false failed: "),
        "{why}"
    );
}

#[test]
fn a_directory_copied_aside_is_mended_as_far_as_each_step_went() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let back = directory.path().join("held");
    let aside = directory.path().join("held.atomos-broken");
    std::fs::create_dir(&back).expect("made");
    std::fs::write(back.join("one"), "1").expect("written");
    std::fs::write(back.join("two"), "2").expect("written");
    atomos_testkit::mode::set(&back, 0o750).expect("its mode");
    // Copied aside and taken away whole; copied back whole, its own
    // mode with it, and the copy gone.
    let undo = super::copied_aside(&back, &aside).expect("moved aside");
    assert!(!back.exists() && aside.join("two").exists());
    undo.apply(held::MACHINE).expect("mended");
    assert_eq!(
        std::fs::read_to_string(back.join("two")).expect("back"),
        "2"
    );
    assert_eq!(
        std::fs::metadata(&back).expect("back").permissions().mode() & 0o777,
        0o750
    );
    assert!(!aside.exists());
    // Taken away in part: filled again from the copy.
    let undo = super::copied_aside(&back, &aside).expect("moved aside");
    std::fs::create_dir(&back).expect("what was left");
    std::fs::write(back.join("one"), "1").expect("written");
    undo.apply(held::MACHINE).expect("mended");
    assert_eq!(
        std::fs::read_to_string(back.join("two")).expect("back"),
        "2"
    );
    assert!(!aside.exists());
    // A copy that could not be made: what it made taken away, the
    // directory untouched, and said.
    let nowhere = directory.path().join("missing/held.atomos-broken");
    let Err(why) = super::copied_aside(&back, &nowhere) else {
        panic!("copied where nothing can be");
    };
    assert!(why.ends_with("; what it did is mended"), "{why}");
    assert_eq!(
        std::fs::read_to_string(back.join("one")).expect("there"),
        "1"
    );
    assert_eq!(
        std::fs::read_to_string(back.join("two")).expect("there"),
        "2"
    );
}

#[test]
fn a_kind_that_says_how_and_cannot_is_a_breaker_that_is_wrong() {
    // A file nothing may write, as the kernel's files are: the claim's
    // kind says how to break it, and that does not work.
    let temporary = scratch("unwritable");
    let at = temporary.path();
    let missing = at.join("not/there").display().to_string();
    let came = quick(&claim("file-equals", &[&missing, "gw"]), None);
    assert!(
        matches!(&came, Broken::Unmended(why) if why.starts_with("it could not be broken: ")),
        "{came:?}"
    );
}

/// Verifies: docs/boot/testd.md ("How each claim is broken"): a
/// `timezone` claim of Chatham's is broken to Kathmandu's, every other
/// to Chatham's; and a path that is not there is neither moved aside,
/// its mode flipped nor reowned, each said with what and where.
/// Technique: partition of the kinds' breakings; fault-injection by a
/// path that is not there. Oracle: the specification's table, and the
/// failure each says.
#[test]
fn a_zone_is_broken_to_another_s_offset_and_a_path_not_there_is_not_broken() {
    let elsewhere =
        |zone: &str| ByItsKind::Relinked(PathBuf::from("/etc/localtime"), PathBuf::from(zone));
    assert_eq!(
        by_its_kind("timezone", &["Pacific/Chatham"]),
        Ok((
            elsewhere("/usr/share/zoneinfo/Asia/Kathmandu"),
            Outcome::Otherwise
        ))
    );
    assert_eq!(
        by_its_kind("timezone", &["Europe/Berlin"]),
        Ok((
            elsewhere("/usr/share/zoneinfo/Pacific/Chatham"),
            Outcome::Otherwise
        ))
    );
    let temporary = scratch("not-there");
    let missing = temporary.path().join("not-there");
    for (planned, what) in [
        (ByItsKind::MovedAside(missing.clone()), "moving"),
        (ByItsKind::Flipped(missing.clone()), "reading"),
        (ByItsKind::Reowned(missing.clone()), "reading"),
    ] {
        let why = super::applied(planned).err();
        assert!(
            why.as_deref()
                .is_some_and(|why| why.starts_with(&format!("{what} {}: ", missing.display()))),
            "{why:?}"
        );
    }
    assert!(!missing.exists(), "nothing was made");
}

/// Requirement: M3.226 -- a claim broken counts only where it
/// failed as the fault its breaker planted makes it fail. Technique:
/// decision table over the planted outcome and the answer while broken:
/// every pair of the four outcomes, held, and asked elsewhere. Oracle:
/// the brief's rule -- the planted outcome alone is shown, any other
/// failure is "failed, but not for this fault" with what was seen.
#[test]
fn a_claim_broken_counts_only_where_it_failed_as_its_fault_makes_it_fail() {
    let failing = |outcome: Outcome| match outcome {
        Outcome::Otherwise => Answer::Failed("why".to_owned()),
        Outcome::Refused => Answer::Refused("why".to_owned()),
        Outcome::Silent => Answer::Silent("why".to_owned()),
        Outcome::Stopped => Answer::Stopped("why".to_owned()),
    };
    for planted in Outcome::ALL {
        for seen in Outcome::ALL {
            let came = super::judged(planted, &failing(seen), "");
            if seen == planted {
                assert_eq!(came, Broken::Failed("why".to_owned()));
            } else {
                assert_eq!(
                    came,
                    Broken::Unproven(format!(
                        "failed, but not for this fault: {} where its fault makes {}: why",
                        seen.said(),
                        planted.said()
                    ))
                );
            }
        }
        for held in [
            Answer::Ok(crate::answer::value("gw")),
            Answer::Measured("38 ns".to_owned()),
        ] {
            assert_eq!(
                super::judged(planted, &held, "; a.service was started by b.service"),
                Broken::Held(
                    "it held while it was broken; a.service was started by b.service".to_owned()
                )
            );
        }
        assert_eq!(
            super::judged(planted, &Answer::Elsewhere("the prober's"), ""),
            Broken::Unproven("it was asked elsewhere while it was broken: the prober's".to_owned())
        );
        // Not asked, and about what is not built: no outcome of the
        // machine's either way, as the networks' window judges it.
        for (unanswered, why) in [
            (
                Answer::Unasked("not asked: no wire".to_owned()),
                "not asked: no wire",
            ),
            (Answer::Unbuilt("not built".to_owned()), "not built"),
        ] {
            assert_eq!(
                super::judged(planted, &unanswered, ""),
                Broken::Unproven(format!(
                    "it was not answered as asked while it was broken: {why}"
                ))
            );
        }
    }
    // A comparison that does not hold is another answer.
    assert_eq!(
        super::judged(
            Outcome::Otherwise,
            &Answer::compared(false, "it is 1".to_owned(), "0".to_owned(), "1".to_owned()),
            ""
        ),
        Broken::Failed("it is 1".to_owned())
    );
}

/// Regression of the gap the brief names, on the machine's side: a
/// claim whose breaker changes what it reads, asked while a program it
/// runs does not end -- a silence -- and silent still when the
/// breaking's patience is over, is unproven, never shown.
#[test]
fn a_silence_beside_a_fault_that_changes_an_answer_proves_nothing() {
    let temporary = scratch("silence");
    let path = temporary.path().join("hostname");
    std::fs::write(&path, "gw\n").expect("written");
    let held = claim("file-equals", &[&path.display().to_string(), "gw"]);
    let manager = Manager::forgetting();
    let (came, _) = broken(
        (&held, None),
        Patience {
            breaking: Duration::ZERO,
            mending: Duration::ZERO,
        },
        (manager.machine(), unasked),
        &|claim| {
            if std::fs::read_to_string(&path).is_ok_and(|said| said == "gw\n") {
                answer::about(claim)
            } else {
                Answer::Silent("hostname did not answer within 60 seconds".to_owned())
            }
        },
    );
    assert_eq!(
        came,
        Broken::Unproven(
            "failed, but not for this fault: no answer where its fault makes another \
             answer: hostname did not answer within 60 seconds"
                .to_owned()
        )
    );
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
}

/// Requirement: M3.226 -- each way a claim comes out of being broken
/// is said by its own word, as `atomos test` reads it. Technique:
/// every variant. Oracle: docs/boot/testd.md, "Breaking what it asked".
#[test]
fn each_way_out_of_breaking_is_said_by_its_word() {
    for (came, word) in [
        (Broken::Failed(String::new()), "failed"),
        (Broken::Held(String::new()), "held"),
        (Broken::Unproven(String::new()), "unproven"),
        (Broken::Unmended(String::new()), "unmended"),
        (Broken::None(String::new()), "none"),
    ] {
        assert_eq!(came.came().word(), word);
    }
}

/// Requirement: M3.226 -- a failure of another kind while broken is no
/// answer to the fault yet: the claim is asked again within the
/// breaking's patience, and shown where it then fails as planted.
/// Technique: a stand-in asker silent at the first question while
/// broken -- a service the breaker started again still starting -- and
/// the claim's own answer after. Oracle: docs/boot/testd.md, "Breaking
/// what it asked".
#[test]
fn a_claim_that_fails_otherwise_first_is_asked_again_until_it_fails_as_planted() {
    let temporary = scratch("asked-again");
    let path = temporary.path().join("hostname");
    std::fs::write(&path, "gw\n").expect("written");
    let held = claim("file-equals", &[&path.display().to_string(), "gw"]);
    let manager = Manager::forgetting();
    let silenced = std::cell::Cell::new(false);
    let (came, _) = broken(
        (&held, None),
        Patience {
            breaking: atomos_testkit::timeout::Timeout::Answer.duration(),
            mending: Duration::ZERO,
        },
        (manager.machine(), unasked),
        &|claim| {
            let broken = std::fs::read_to_string(&path).is_ok_and(|said| said != "gw\n");
            if broken && !silenced.replace(true) {
                Answer::Silent("hostname did not answer within 60 seconds".to_owned())
            } else {
                answer::about(claim)
            }
        },
    );
    assert!(silenced.get(), "it was asked while broken");
    assert!(matches!(&came, Broken::Failed(_)), "{came:?}");
    assert_eq!(std::fs::read_to_string(&path).expect("there"), "gw\n");
}

#[test]
fn a_claim_about_what_is_not_built_is_asked_as_the_claim_inside_it_while_broken() {
    // A claim about what is not built, broken as the claim inside it:
    // the inside's answer says how it failed, and why.
    let temporary = scratch("unbuilt-reason");
    let path = temporary.path().join("file");
    std::fs::write(&path, "gw\n").expect("written");
    let path = path.display().to_string();
    let Broken::Failed(why) = quick(
        &claim("unbuilt", &["the installer", "file-equals", &path, "gw"]),
        None,
    ) else {
        panic!("as the claim inside it");
    };
    assert!(why.starts_with(&format!("{path} holds ")), "{why}");
}

#[test]
fn a_claim_about_what_is_not_built_is_broken_as_the_claim_inside_it() {
    assert_eq!(
        by_its_kind("unbuilt", &["the installer", "file-mode", "/etc/x", "644"]),
        Ok((
            ByItsKind::Flipped(PathBuf::from("/etc/x")),
            Outcome::Otherwise
        ))
    );
    let why = by_its_kind("unbuilt", &["the installer", "command-succeeds", "true"])
        .expect_err("a command's claim");
    assert!(why.contains("a command-succeeds claim"), "{why}");
}
