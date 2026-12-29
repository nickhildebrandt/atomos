// SPDX-License-Identifier: Apache-2.0

//! `atomos diff` from the outside (the owner, 2026-12-24: what a change of
//! the project changes in each image, before the build): the served
//! machine's project (`data/machines/served`), copied twice -- the
//! baseline as it is, the project changed -- and compared.
//!
//! Each test names its technique and its oracle; the oracle of what is
//! said is the configuration as written, read back through the answer
//! `--json` gives (CLI-041), so that a test holds the model, not the
//! summary's layout, which `src/diff`'s own tests hold.

#[expect(
    dead_code,
    reason = "the program's runner, the copier and the acknowledgements alone: this target reads \
              configurations and writes nothing"
)]
mod common;

use std::path::Path;

use atomos_testkit::timeout::Timeout;
use atomos_vault::administrator::{Administrator, Appointment, Day, PrivateKey};

use common::{Workspace, copied};

/// `atomos diff` of the project at `project` against `baseline` with
/// `arguments`: whether it succeeded, what it answered on standard output
/// -- its summaries, or its document -- and what it said on standard
/// error.
fn diffed(project: &Path, baseline: &Path, arguments: &[&str]) -> (bool, String, String) {
    let out = common::atomos()
        .timeout(Timeout::Start)
        .args([
            "diff".as_ref(),
            "-p".as_ref(),
            project.as_os_str(),
            "--baseline".as_ref(),
            baseline.as_os_str(),
        ])
        .args(arguments)
        .output()
        .expect("run");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The answer of `atomos diff --json`, read: its machines.
fn machines_answered(project: &Path, baseline: &Path) -> Vec<atomos_json::Value> {
    let (ok, out, said) = diffed(project, baseline, &["--json"]);
    assert!(ok, "{said}\n{out}");
    let answer: atomos_json::Value = atomos_json::from_str(&out).expect("one JSON document");
    assert_eq!(answer["findings"], atomos_json::json!([]), "{out}");
    answer["result"]["machines"]
        .as_array()
        .expect("the machines")
        .clone()
}

/// The served machine's project, copied into `at`'s `name`.
fn served_copied(at: &Path, name: &str) -> std::path::PathBuf {
    let project = at.join(name);
    copied(Path::new("data/machines/served"), &project);
    project
}

/// An SSH host authority's public half, as a build writes it beside the
/// project.
const INSTANCE_AUTHORITY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILE4dtw96ltaO7nn+jhuuqRrzOYjYN6Ubyt7acsDA+l0";

/// An SSH login on the served machine, one person's.
const LOGIN: &str = "users:\n  - name: keeper\n    service: false\nssh:\n  reachable_from: \
                     [lan]\n  users:\n    - user: keeper\n      keys:\n        - ssh-ed25519 \
                     AAAAC3NzaC1lZDI1NTE5AAAAIF2UfL2IffZcbVWK7xZA38MLGBPs+MlG9L7kB8Hsu/So keeper\n";

/// What `atomos validate --plan` of the project at `project` says on
/// standard output: its plan, each step with the beginning of its key.
fn planned_text(project: &Path) -> String {
    let out = common::atomos()
        .timeout(Timeout::Start)
        .args(["validate".as_ref(), "--plan".as_ref(), project.as_os_str()])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The project's entry of an administrator whose key lapsed a month and a
/// day ago, signed by itself: past its renewal, which every command that
/// reads the project refuses.
fn lapsed_entry() -> String {
    let key = PrivateKey::generate().expect("a key");
    let expires = Day::of(std::time::SystemTime::now()).days_later(-31);
    let record = Administrator {
        name: "ada".to_owned(),
        key: key.public().expect("public"),
        created: expires.days_later(-365),
        expires,
    };
    let signature = record
        .admitted_by(&key, &Appointment::owner("ada@example.org"))
        .expect("signed")
        .to_string();
    let signature: String = signature
        .lines()
        .flat_map(|line| ["        ", line, "\n"])
        .collect();
    format!(
        "administrators:\n  - name: ada\n    mail: ada@example.org\n    key: {}\n    created: \
         {}\n    expires: {expires}\n    rights:\n      - right: full\n    admitted:\n      by: \
         ada\n      signature: |\n{signature}",
        record.key, record.created
    )
}

/// The file at `file` with `from` written as `to`, once.
fn rewritten(file: &Path, from: &str, to: &str) {
    let text = std::fs::read_to_string(file).expect("read");
    assert_eq!(
        text.matches(from).count(),
        1,
        "{from} once in {}",
        file.display()
    );
    std::fs::write(file, text.replace(from, to)).expect("written");
}

/// Verifies: REQ-BUILD-16. Technique: one change -- a service's port moved -- whose effects the
/// configuration names. Oracle: the opening the firewall writes from `speaks` and
/// `reachable_from` (`atomos_config::openings`), moved from 8081 to 8082 on lan; and the image's
/// claims of that port.
///
/// The network's part and the claims of a change, each with the line it comes from, and who
/// reaches what as the ruleset answers it (D-20261224-1434-18, -19, -1440; REQ-FIREWALL-218).
#[test]
fn a_service_moved_to_another_port_opens_the_one_closes_the_other_and_says_its_claims() {
    let at = Workspace::new("diff-moved");
    let baseline = served_copied(&at, "baseline");
    let project = served_copied(&at, "project");
    let machine = project.join("served.atomos.yaml");
    rewritten(&machine, "TCP-LISTEN:8081", "TCP-LISTEN:8082");
    rewritten(&machine, "speaks: [tcp/8081]", "speaks: [tcp/8082]");

    let machines = machines_answered(&project, &baseline);
    assert_eq!(machines.len(), 1);
    let served = &machines[0];
    assert_eq!(served["machine"], "served");
    let opened: Vec<(&str, u64, &str)> = served["openings"]
        .as_array()
        .expect("openings")
        .iter()
        .map(|opening| {
            assert_eq!(opening["network"], "lan");
            assert_eq!(opening["protocol"], "tcp");
            (
                opening["change"].as_str().expect("a change"),
                opening["port"].as_u64().expect("a port"),
                opening["because"].as_str().expect("a reason"),
            )
        })
        .collect();
    assert_eq!(opened.len(), 2, "{served}");
    assert_eq!((opened[0].0, opened[0].1), ("added", 8082));
    assert_eq!((opened[1].0, opened[1].1), ("removed", 8081));
    assert!(opened[0].2.contains("spare"), "{}", opened[0].2);

    // The claims of the port: the service's, from its line, and what
    // answers on its network, from the network's; each with its line.
    let claims = served["claims"].as_array().expect("claims");
    let field =
        |claim: &atomos_json::Value| claim["from"]["field"].as_str().expect("a field").to_owned();
    assert!(
        claims
            .iter()
            .any(|claim| field(claim).starts_with("services")),
        "{served}"
    );
    assert!(
        claims
            .iter()
            .any(|claim| claim["id"] == "firewall:answers/lan" && claim["change"] == "changed"),
        "{served}"
    );
    for claim in claims {
        assert!(claim["from"]["line"].as_u64().is_some(), "{claim}");
    }
    // Who reaches what, as the ruleset answers the claims of the port:
    // the new port reached from lan by the rule its opening writes, the
    // old one gone with what was answered of it (D-20261224-1434-19).
    let reaches = served["reaches"].as_array().expect("reaches");
    let answered = |change: &str, port: &str, side: &str| {
        reaches.iter().any(|reach| {
            reach["change"] == change
                && reach["claim"].as_str().is_some_and(|claim| {
                    claim.starts_with("services:reachable/") && claim.ends_with(port)
                })
                && reach[side]["verdict"] == "reached"
                && reach[side]["fate"] == "accepted"
                && reach[side]["by"].as_str().is_some_and(|by| {
                    by.starts_with(&format!("`iifname \"lan\" tcp dport {port} "))
                })
        })
    };
    assert!(answered("added", "8082", "now"), "{served}");
    assert!(answered("removed", "8081", "was"), "{served}");
    // The step that lays the service changed, and its module says so.
    let steps = served["steps"].as_array().expect("steps");
    assert!(
        steps.iter().any(|step| step["change"] == "changed"),
        "{served}"
    );
    assert!(served.get("risk").is_none(), "the same risk: {served}");

    // The summary says the same, on standard output, and the routes on
    // standard error (CLI-040).
    let (ok, out, said) = diffed(&project, &baseline, &[]);
    assert!(ok, "{said}");
    assert!(out.contains("Changes to served"), "{out}");
    assert!(out.contains("tcp/8082 from lan"), "{out}");
    assert!(out.contains("─ Reaches ─"), "{out}");
    assert!(
        said.contains(&format!(
            "Compare {} with {}",
            project.display(),
            baseline.display()
        )),
        "{said}"
    );
    assert!(said.contains("Plan the project's served"), "{said}");
    assert!(!said.contains("Changes to served"), "{said}");
}

/// Verifies: REQ-BUILD-16. Technique: the same project on both sides. Oracle: the empty change,
/// every step kept -- the plan's count, which `validate` says.
///
/// No change is said where there is none.
#[test]
fn a_project_compared_with_itself_changes_nothing_and_every_step_keeps_its_key() {
    let at = Workspace::new("diff-same");
    let baseline = served_copied(&at, "baseline");
    let project = served_copied(&at, "project");
    let machines = machines_answered(&project, &baseline);
    let served = &machines[0];
    for part in ["steps", "decisions", "openings", "claims", "findings"] {
        assert_eq!(served[part], atomos_json::json!([]), "{part}: {served}");
    }
    assert!(
        served["kept"].as_u64().is_some_and(|kept| kept > 0),
        "{served}"
    );
    let (ok, out, said) = diffed(&project, &baseline, &["-m", "served"]);
    assert!(ok, "{said}");
    assert!(
        out.contains("none: the project makes the image its baseline makes"),
        "{out}"
    );

    // Without `-p`, the project is the one in the directory it runs in.
    let out = common::atomos()
        .timeout(Timeout::Start)
        .current_dir(&project)
        .args(["diff".as_ref(), "--baseline".as_ref(), baseline.as_os_str()])
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains("none: the project makes the image its baseline makes"),
        "{said}"
    );
}

/// Verifies: REQ-BUILD-16. Technique: the project's keys beside the project alone, as a
/// checkout of it holds none. Oracle: `validate --plan`, whose plan the authority changes; and
/// no change said.
///
/// What a build wrote beside the project is the instance's, not a commit's: both sides are
/// bound by it, and it is no change of the project.
#[test]
fn what_a_build_wrote_beside_the_project_binds_both_sides_alike() {
    let at = Workspace::new("diff-keys");
    let baseline = served_copied(&at, "baseline");
    let project = served_copied(&at, "project");
    // SSH on both: what the authority is trusted by.
    for side in [&baseline, &project] {
        let file = side.join("served.atomos.yaml");
        let text = std::fs::read_to_string(&file).expect("read");
        std::fs::write(&file, format!("{text}{LOGIN}")).expect("written");
        atomos_config::recommended::write(side).expect("its choices written");
    }
    let unbound = planned_text(&project);
    let keys = project.join("atomos.project.keys");
    std::fs::create_dir(&keys).expect("its keys");
    std::fs::write(
        keys.join("ssh-host-authority.pub"),
        format!("{INSTANCE_AUTHORITY}\n"),
    )
    .expect("an authority");
    // The authority is in the image: the plan changes with it.
    assert_ne!(planned_text(&project), unbound);

    let machines = machines_answered(&project, &baseline);
    let served = &machines[0];
    for part in ["steps", "decisions", "openings", "claims", "findings"] {
        assert_eq!(served[part], atomos_json::json!([]), "{part}: {served}");
    }
}

/// Verifies: REQ-BUILD-16. Technique: partition -- one machine whose baseline this atomos
/// refuses, one it reads. Oracle: the refusal's words, the other machine's answer, the exit.
///
/// A machine that does not read under this atomos is said with what refused it; every other
/// is compared, and the command fails at its end (the coordinator, 2026-12-25).
#[test]
fn a_machine_the_baseline_cannot_be_read_as_is_said_and_the_others_are_compared() {
    let at = Workspace::new("diff-unreadable");
    let baseline = served_copied(&at, "baseline");
    let project = served_copied(&at, "project");
    for side in [&baseline, &project] {
        std::fs::copy(
            side.join("served.atomos.yaml"),
            side.join("second.atomos.yaml"),
        )
        .expect("copied");
        rewritten(
            &side.join("atomos.project.yaml"),
            "  - name: served\n    instances: one\n",
            "  - name: served\n    instances: one\n  - name: second\n    instances: one\n",
        );
    }
    // A file the baseline's served ships, not in its checkout: what its
    // own check refuses, and no other machine's -- a field this atomos does
    // not know would refuse every machine of the baseline, each of which
    // reads the others.
    let file = baseline.join("served.atomos.yaml");
    let text = std::fs::read_to_string(&file).expect("read");
    std::fs::write(
        &file,
        format!("{text}files:\n  - from: ./absent\n    to: /etc/motd\n"),
    )
    .expect("written");

    let (ok, out, said) = diffed(&project, &baseline, &["--json"]);
    assert!(!ok);
    assert!(
        said.contains("served not compared: each is said with what refused it"),
        "{said}"
    );
    let answer: atomos_json::Value = atomos_json::from_str(&out).expect("one JSON document");
    let machines = answer["result"]["machines"].as_array().expect("machines");
    assert_eq!(machines.len(), 2, "{answer}");
    assert_eq!(machines[0]["machine"], "served");
    let refused = machines[0]["refused"]["baseline"]
        .as_str()
        .expect("what refused the baseline's");
    assert!(refused.contains("absent"), "{refused}");
    assert!(machines[0]["refused"].get("project").is_none(), "{answer}");
    assert_eq!(machines[1]["machine"], "second");
    assert_eq!(machines[1]["steps"], atomos_json::json!([]), "{answer}");

    let (ok, out, _) = diffed(&project, &baseline, &[]);
    assert!(!ok);
    assert!(out.contains("Changes to second"), "{out}");
    assert!(out.contains("refused: "), "{out}");
}

/// Verifies: REQ-BUILD-16. Technique: error guessing -- an administrator's key past its renewal
/// in the baseline alone. Oracle: `validate` of the baseline refuses it; `diff` compares it.
///
/// The baseline's keys are its past: a key since renewed or removed is no reason to refuse
/// comparing it.
#[test]
fn a_baseline_with_a_key_since_lapsed_is_compared_not_refused() {
    let at = Workspace::new("diff-lapsed");
    let baseline = served_copied(&at, "baseline");
    let project = served_copied(&at, "project");
    let file = baseline.join("atomos.project.yaml");
    let text = std::fs::read_to_string(&file).expect("read");
    std::fs::write(&file, format!("{text}\n{}", lapsed_entry())).expect("written");
    // What a project with administrators chooses, written as `atomos init`
    // writes it.
    atomos_config::recommended::write(&baseline).expect("its choices written");
    common::administrator::held_acknowledged(
        &baseline,
        "a baseline compared, which is never built",
    );
    let out = common::atomos()
        .timeout(Timeout::Start)
        .args(["validate".as_ref(), baseline.as_os_str()])
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && said.contains("administrators.expires"),
        "{said}"
    );

    let machines = machines_answered(&project, &baseline);
    assert_eq!(machines[0]["machine"], "served");
    assert!(machines[0].get("refused").is_none(), "{}", machines[0]);
}

/// Verifies: REQ-BUILD-16. Technique: partition -- a second machine on one side, then the
/// other. Oracle: its absent side, and every claim, step and opening of it added (or removed).
///
/// A machine added to the project is new, everything of it added; one taken out is gone.
#[test]
fn a_machine_only_one_side_has_is_new_or_gone_and_everything_of_it_is_said() {
    let at = Workspace::new("diff-machines");
    let baseline = served_copied(&at, "baseline");
    let project = served_copied(&at, "project");
    std::fs::copy(
        project.join("served.atomos.yaml"),
        project.join("second.atomos.yaml"),
    )
    .expect("copied");
    rewritten(
        &project.join("atomos.project.yaml"),
        "  - name: served\n    instances: one\n",
        "  - name: served\n    instances: one\n  - name: second\n    instances: one\n",
    );

    let machines = machines_answered(&project, &baseline);
    let names: Vec<&str> = machines
        .iter()
        .map(|machine| machine["machine"].as_str().expect("a name"))
        .collect();
    assert_eq!(names, ["served", "second"]);
    let second = &machines[1];
    assert!(second.get("baseline").is_none(), "{second}");
    assert!(second["risk"]["now"].is_string() && second["risk"].get("was").is_none());
    assert_eq!(second["kept"], 0);
    for part in ["claims", "openings", "steps"] {
        let changes = second[part].as_array().expect(part);
        assert!(!changes.is_empty(), "{part}: {second}");
        assert!(
            changes.iter().all(|change| change["change"] == "added"),
            "{part}: {second}"
        );
    }

    let machines = machines_answered(&baseline, &project);
    let gone = &machines[1];
    assert_eq!(gone["machine"], "second");
    assert!(gone.get("project").is_none(), "{gone}");
    assert!(
        gone["claims"]
            .as_array()
            .expect("claims")
            .iter()
            .all(|claim| claim["change"] == "removed"),
        "{gone}"
    );
    assert!(
        gone["steps"]
            .as_array()
            .expect("steps")
            .iter()
            .all(|step| step["change"] == "removed" && step.get("position").is_none()),
        "{gone}"
    );
}

/// Verifies: REQ-BUILD-16. Technique: error guessing. Oracle: the message.
///
/// A machine named that neither side has is refused with the names both have (§6).
#[test]
fn a_machine_neither_side_has_is_refused_with_the_names_both_have() {
    let at = Workspace::new("diff-nobody");
    let baseline = served_copied(&at, "baseline");
    let project = served_copied(&at, "project");
    let (ok, _, said) = diffed(&project, &baseline, &["-m", "nobody"]);
    assert!(!ok);
    assert!(
        said.contains(
            "neither the project nor its baseline has a machine called \"nobody\"; theirs are \
             served"
        ),
        "{said}"
    );
}

/// Verifies: REQ-BUILD-16. Technique: partition -- a path that does not exist, a project's file
/// that does not, an empty directory, a directory with no project in it, a machine's file, a
/// machine's file whose project does not read, a file of another kind, a project whose file
/// does not read, a path through a file -- each once on each side, `-p` and `--baseline`, the other
/// side a project. Oracle: the side's word and flag, and the step each names, by hand.
///
/// Each refusal of a side says which side it is and what to give: `atomos init` makes a
/// project, a commit's checkout makes a baseline, and a machine's file is named by its
/// project and `-m` (clarity rounds 28 and 39).
#[test]
fn a_side_that_names_no_project_is_refused_as_that_side_with_what_to_give() {
    let at = Workspace::new("diff-sides");
    let good = served_copied(&at, "good");
    std::fs::create_dir(at.join("empty")).expect("made");
    let other = served_copied(&at, "other");
    std::fs::write(other.join("notes.txt"), "a note\n").expect("written");
    let broken = served_copied(&at, "broken");
    std::fs::write(broken.join("atomos.project.yaml"), "name: [served\n").expect("broken");
    // A directory that holds something but no project: a checkout is made at a path of its
    // own.
    std::fs::create_dir(at.join("full")).expect("made");
    std::fs::write(at.join("full/notes.txt"), "a note\n").expect("written");
    for side in [Side::PROJECT, Side::BASELINE] {
        for (named, said) in side.refusals(&at) {
            assert_eq!(side.refused(&good, &named), said, "{}", side.word);
        }
        // A project whose file does not read, by its directory and by a machine's file: the
        // configuration's refusal, shown as every one is, as this side's.
        for named in [broken.clone(), broken.join("served.atomos.yaml")] {
            let said = side.refused(&good, &named);
            assert!(
                said.starts_with(&format!(
                    "error[schema-mismatch]: the {}, {}: ",
                    side.word,
                    named.display()
                )),
                "{}: {said}",
                side.word
            );
            assert!(
                said.contains(&format!(
                    "--> {}:",
                    broken.join("atomos.project.yaml").display()
                )),
                "{}: {said}",
                side.word
            );
        }
        let through = other.join("served.atomos.yaml/x");
        let said = side.refused(&good, &through);
        assert!(
            said.starts_with(&format!(
                "error: the {}, {}, cannot be read: {} names a project, by its directory or its \
                 atomos.project.yaml: ",
                side.word,
                through.display(),
                side.flag
            )),
            "{}: {said}",
            side.word
        );
    }
    // Nothing named with -p, in a directory that holds no project: said as that, not as a
    // `-p .` nobody gave.
    let out = common::atomos()
        .timeout(Timeout::Start)
        .current_dir(at.join("empty"))
        .args(["diff".as_ref(), "--baseline".as_ref(), good.as_os_str()])
        .output()
        .expect("run");
    assert!(!out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "error: nothing is named with -p, and the working directory holds no \
         atomos.project.yaml: -p names a project, by its directory or its atomos.project.yaml, \
         or `atomos init` makes one here\n"
    );
    // A project named by its file is a project, on either side.
    let file = good.join("atomos.project.yaml");
    let (ok, out, said) = diffed(&file, &file, &[]);
    assert!(ok, "{said}");
    assert!(
        out.contains("none: the project makes the image its baseline makes"),
        "{out}"
    );
}

/// A side of `atomos diff`, as its refusals name it.
#[derive(Debug, Clone, Copy)]
struct Side {
    /// Its word.
    word: &'static str,
    /// The flag that names it.
    flag: &'static str,
}

impl Side {
    const PROJECT: Self = Self {
        word: "project",
        flag: "-p",
    };
    const BASELINE: Self = Self {
        word: "baseline",
        flag: "--baseline",
    };

    /// What `atomos diff` says on standard error with `named` on this side and the project
    /// `good` on the other, which must refuse it and answer nothing.
    fn refused(self, good: &Path, named: &Path) -> String {
        let (project, baseline) = if self.word == "project" {
            (named, good)
        } else {
            (good, named)
        };
        let (ok, out, said) = diffed(project, baseline, &[]);
        assert!(!ok, "{}: {}: {said}", self.word, named.display());
        assert_eq!(out, "", "{}: {}", self.word, named.display());
        said
    }

    /// What makes a project of this side at `path`, a directory there or, `absent`, nothing:
    /// `atomos init` reads the directory it makes a project in, so where none is, it is made
    /// first.
    fn made(self, path: &Path, absent: bool) -> String {
        if self.word == "project" && absent {
            format!(
                "`mkdir {0}` and then `atomos init {0}` make one there",
                path.display()
            )
        } else if self.word == "project" {
            format!("`atomos init {}` makes one there", path.display())
        } else {
            format!(
                "`git worktree add {} <COMMIT>` makes a commit's checkout there, the last \
                 release's or any other",
                path.display()
            )
        }
    }

    /// Each path of `at` that names no project, with all this side's refusal of it says: a
    /// path that does not exist, a project's file that does not, an empty directory, a
    /// directory of something else, a machine's file, a file of another kind.
    fn refusals(self, at: &Path) -> Vec<(std::path::PathBuf, String)> {
        let Self { word, flag } = self;
        let (nowhere, empty, full) = (at.join("nowhere"), at.join("empty"), at.join("full"));
        let (missing, other) = (nowhere.join("atomos.project.yaml"), at.join("other"));
        let (machine, stray) = (other.join("served.atomos.yaml"), other.join("notes.txt"));
        let named = |path: &Path| path.display().to_string();
        let full_made = if word == "project" {
            self.made(&full, false)
        } else {
            "`git worktree add <PATH> <COMMIT>` makes a commit's checkout at a path of its own, \
             the last release's or any other"
                .to_owned()
        };
        let no_project = |path: &Path, made: String| {
            format!(
                "error: the {word}, {}, holds no project: {flag} names a directory with an \
                 atomos.project.yaml in it; {made}\n",
                named(path)
            )
        };
        let absent = |path: &Path| {
            format!(
                "error: the {word}, {}, does not exist: {flag} names a project, by its \
                 directory or its atomos.project.yaml; {}\n",
                named(path),
                self.made(&nowhere, true)
            )
        };
        vec![
            (nowhere.clone(), absent(&nowhere)),
            (missing.clone(), absent(&missing)),
            (empty.clone(), no_project(&empty, self.made(&empty, false))),
            (full.clone(), no_project(&full, full_made)),
            (
                machine.clone(),
                format!(
                    "error: the {word}, {}, is a machine's file, not a project: give {flag} its \
                     project, {}, and -m served to compare that machine alone\n",
                    named(&machine),
                    named(&other)
                ),
            ),
            (
                stray.clone(),
                format!(
                    "error: the {word}, {}, is no project: {flag} names a project, by its \
                     directory or its atomos.project.yaml\n",
                    named(&stray)
                ),
            ),
        ]
    }
}

/// `atomos diff` of `project` against `baseline`, both directories of `at`, run there: its
/// standard error and its standard output, as a person reads them, each step's time elided;
/// and whether it succeeded.
fn diffed_in(at: &Path, project: &str, baseline: &str) -> (bool, String) {
    let out = common::atomos()
        .timeout(Timeout::Start)
        .current_dir(at)
        .args(["diff", "-p", project, "--baseline", baseline])
        .output()
        .expect("run");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    (out.status.success(), common::seconds_elided(&said))
}

/// The example project called `name`, copied into `at`'s `into`, its
/// directories open to read as a checkout under umask 022 has them: a
/// directory a machine copies into its image is refused as private on disk
/// where its mode is not written.
fn example_copied(at: &Path, name: &str, into: &str) -> std::path::PathBuf {
    let project = at.join(into);
    copied(&Path::new("../../examples").join(name), &project);
    readable_by_all(&project);
    project
}

/// Every directory under `directory`, and it, at 0755.
fn readable_by_all(directory: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)).expect("opened");
    for entry in std::fs::read_dir(directory).expect("the directory") {
        let entry = entry.expect("an entry");
        if entry.file_type().expect("its type").is_dir() {
            readable_by_all(&entry.path());
        }
    }
}

/// The directory of this target's goldens.
fn golden(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/diff")
        .join(name)
}

/// Verifies: REQ-BUILD-16. Technique: one change -- the office gateway's keyboard -- whose
/// step every later step of the plan is built on. Oracle: approved (`tests/golden/diff/`),
/// read when it was blessed against the plan `atomos validate --plan` gives of the office.
///
/// The change is said once, with its file, its line and how many steps run again because of
/// it, and each of those names it by its number; the progress is one route, titled with the
/// two projects (clarity round 28).
#[test]
fn one_change_is_said_once_with_its_place_and_the_steps_built_on_it_name_it() {
    let at = Workspace::new("diff-office");
    example_copied(&at, "office", "baseline");
    let project = example_copied(&at, "office", "project");
    rewritten(
        &project.join("gw01.atomos.yaml"),
        "keyboard: de",
        "keyboard: us",
    );
    let (ok, said) = diffed_in(&at, "project", "baseline");
    assert!(ok, "{said}");
    atomos_testkit::golden::held(golden("office-keyboard.txt"), said);
}

/// Verifies: REQ-BUILD-16. Technique: two projects of other names. Oracle: approved
/// (`tests/golden/diff/`), the route's title and the answer's first summary; the exit.
///
/// A baseline that is another project is compared all the same, and the answer says so
/// first; the exit is 0, as it is whether or not anything changed.
#[test]
fn a_baseline_of_another_project_is_said_first() {
    let at = Workspace::new("diff-studio");
    example_copied(&at, "office", "office");
    example_copied(&at, "studio", "studio");
    let (ok, said) = diffed_in(&at, "studio", "office");
    assert!(ok, "{said}");
    // The route's title, and the answer up to the end of its first summary.
    let title = said.lines().next().expect("a title");
    let first: Vec<&str> = said
        .lines()
        .skip_while(|line| !line.starts_with('\u{250c}'))
        .take_while(|line| !line.starts_with('\u{2514}'))
        .collect();
    atomos_testkit::golden::held(
        golden("studio-against-office.txt"),
        format!("{title}\n{}\n", first.join("\n")),
    );
}
