// SPDX-License-Identifier: Apache-2.0

//! The tests of reading a configuration: each place a reading starts from,
//! what it reads, resolves and refuses, and the warnings it says.

#![cfg(test)]

use std::path::{Path, PathBuf};

use atomos_config::warnings::{self, Said, Warning};
use proptest::strategy::Strategy as _;

use super::{
    Absent, Place, READ, Reading, Reads, Waiting, backing_up, checked, filled_of, hand_written,
    linking, named_by_its_file, places, project_cache, project_read, restoring, waited, warned,
};

/// Verifies: REQ-CONFIG-724. Technique: equivalence partitioning over how
/// many variables stand at one place -- one, two. Oracle: R139-7's note --
/// each named, the value or the values said as a command's not run here,
/// the refusal whole after it.
#[test]
fn a_waiting_refusal_names_each_variable_that_stands_at_its_place() {
    let said = |names: &[&str]| {
        Waiting {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            refusal: "gw.atomos.yaml:3:9: not a port".to_owned(),
            place: None,
        }
        .said()
    };
    assert!(
        said(&["port"]).starts_with("a value holds `${port}`, a command's value, not run here"),
        "{}",
        said(&["port"])
    );
    let two = said(&["host", "port"]);
    assert!(
        two.starts_with("values hold `${host}` and `${port}`, a command's value, not run here")
            && two.ends_with("-- gw.atomos.yaml:3:9: not a port"),
        "{two}"
    );
}

/// Verifies: REQ-CONFIG-724. Technique: error guessing -- what is handed
/// to the parting of waiting refusals that is no configuration's refusal,
/// and the values of no machine's places. Oracle: `waited`'s and
/// `filled_of`'s contracts -- an error of another kind is handed back as
/// it is, never taken for one that waits; no place, no value.
#[test]
fn an_error_of_another_kind_never_waits_and_no_place_holds_a_value() {
    let error = waited(anyhow::anyhow!("the cache is full"), &|_, _| {
        Some(vec!["port".to_owned()])
    });
    assert_eq!(error.to_string(), "the cache is full");
    assert!(!error.is::<super::Waits>());
    assert_eq!(filled_of(&[]).expect("no place reads nothing"), Vec::new());
}

/// Verifies: REQ-CONFIG-724. Technique: partition over where a command's
/// variable is -- nowhere, a machine's file, the project's file at a number
/// its stand-in is not -- and a project's file that does not read. Oracle:
/// the review of 2026-12-31, finding 1 -- a raise looks for a record only
/// where a variable of the project is a command's, and runs none to tell.
#[test]
fn a_project_is_commanded_where_a_variable_of_any_of_its_files_is_a_command_s() {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let project = at.join("atomos.project.yaml");
    let ran = at.join("ran");
    let command = format!("command: [/usr/bin/touch, {}]", ran.display());
    std::fs::write(
        &project,
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: 1\n\
         machines:\n  - name: gw\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "users:\n  - name: admin\n    service: false\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(at).expect("its choices written");
    let commanded = || super::commanded(&project);
    assert!(!commanded().expect("it reads"), "literals alone");
    let machine = std::fs::read_to_string(at.join("gw.atomos.yaml")).expect("the machine");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        format!("{machine}variables:\n  - name: seat\n    {command}\ndescription: ${{seat}}\n"),
    )
    .expect("its variable");
    assert!(commanded().expect("it reads"), "a machine's command");
    std::fs::write(at.join("gw.atomos.yaml"), &machine).expect("written back");
    let written = std::fs::read_to_string(&project).expect("the project");
    assert!(written.contains("people: 1"), "{written}");
    std::fs::write(
        &project,
        format!(
            "{}variables:\n  - name: people\n    {command}\n",
            written.replacen("people: 1", "people: ${people}", 1)
        ),
    )
    .expect("the project's variable");
    assert!(
        commanded().expect("it waits"),
        "the project's command, at a number its stand-in is not"
    );
    std::fs::write(&project, "nonsense: [\n").expect("written");
    assert!(commanded().is_err(), "a project's file that does not read");
    assert!(!ran.exists(), "no command ran");
}

/// Verifies: REQ-BUILD-741. Technique: scenario. Oracle: specification.
///
/// A machine's file read on a thread of its own, as a project's machines
/// are built at once: once handed in, the command's thread shows a
/// refusal of it from the text that thread read, and that thread keeps
/// nothing of it.
#[test]
fn what_a_machine_s_thread_read_is_handed_to_the_command_s() {
    let at = tempfile::Builder::new()
        .prefix("atomos-reading-handed-")
        .tempdir()
        .expect("a directory of the test's own");
    let machine = at.path().join("gw.atomos.yaml");
    std::fs::write(&machine, "hostname: gw\n").expect("written");
    let display = machine.display().to_string();
    let shown = || READ.with_borrow(|read| read.get(&display).cloned());
    let reads = std::thread::scope(|threads| {
        threads
            .spawn(|| {
                hand_written(&machine).expect("read");
                let reads = Reads::taken();
                assert_eq!(shown(), None, "taken from the thread that read it");
                reads
            })
            .join()
            .expect("read without a panic")
    });
    assert_eq!(shown(), None, "read on another thread");
    reads.handed_in();
    assert_eq!(shown().as_deref(), Some("hostname: gw\n"));
}

/// Verifies: REQ-BUILD-16. Technique: partition -- a machine of a
/// project, a file of its own. Oracle: the machine's entry.
///
/// A machine is known by its name in its project, which `atomos diff`
/// pairs two projects' machines by; a file of its own has none.
#[test]
fn a_machine_is_named_by_its_entry_and_a_file_of_its_own_by_nothing() {
    let machine = super::machine_at(
        Path::new("atomos.project.yaml"),
        "gw",
        Path::new("gateway.atomos.yaml"),
    );
    assert_eq!(machine.name(), Some("gw"));
    assert_eq!(Place::File(PathBuf::from("gw.img")).name(), None);
}

/// The machine `name` of the project whose file is `project`, as a
/// command that reads the project anew has it.
fn assembled(project: &Path, name: &str) -> atomos_config::schema::Config {
    super::resolution(project)
        .and_then(|project| Ok(project.machine(name)?.machine.config.into_config()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
}

/// The journal of one write, `id`, under `key`, in `directory`: the
/// project's file there given `after` where it holds `before`, its new
/// text written beside it.
fn journal_of(
    key: &atomos_yaml_edit::JournalKey,
    (directory, id): (&Path, &str),
    (before, after): (&str, &str),
) {
    let project = directory.join("atomos.project.yaml");
    let staged = format!(".atomos-edit.{id}.joined.atomos.project.yaml");
    std::fs::write(directory.join(&staged), after).expect("written");
    let digest = |text: &str| {
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(text.as_bytes()))
    };
    let text = format!(
        "atomos-edit-journal\n{} {} {} {}\n",
        atomos_hexadecimal::encode(project.as_os_str().as_encoded_bytes()),
        atomos_hexadecimal::encode(&staged),
        digest(before),
        digest(after),
    );
    let journal = atomos_yaml_edit::Journal::read(Path::new("journal"), text.as_bytes())
        .expect("a journal")
        .sealed(key, directory, id)
        .expect("sealed");
    std::fs::write(
        directory.join(format!(".atomos-edit.{id}.journal")),
        journal,
    )
    .expect("written");
}

#[test]
fn a_refusal_shows_the_text_that_was_read_and_not_the_file_on_disk() {
    // An edit reads the project's file as it would be, before it is
    // written: a refusal of that text shows that text's line.
    let at = tempfile::Builder::new()
        .prefix("atomos-reading-as-read-")
        .tempdir()
        .expect("a directory of the test's own");
    let project = at.path().join("atomos.project.yaml");
    std::fs::write(
        &project,
        "name: on-disk
",
    )
    .expect("written");
    let display = project.display().to_string();
    hand_written(&project).expect("read");
    let changed = "name: as-it-would-be
domian: x
";
    project_read(&project, &display, changed).expect_err("refused");
    let shown = READ.with_borrow(|read| read.get(&display).cloned());
    assert_eq!(shown.as_deref(), Some(changed));
}

#[test]
fn a_write_cut_short_beside_a_file_is_finished_before_it_is_read_and_said_once() {
    let at = tempfile::Builder::new()
        .prefix("atomos-reading-finished-")
        .tempdir()
        .expect("a directory of the test's own");
    let directory = std::fs::canonicalize(at.path()).expect("a directory");
    let project = directory.join("atomos.project.yaml");
    std::fs::write(&project, "name: before\n").expect("written");
    // The user's own journal key, as every write of theirs makes it.
    let key = atomos_yaml_edit::Keyring::of_user()
        .made()
        .expect("this user's journal key");
    let id = key.identity().expect("a write's name");
    journal_of(&key, (&directory, &id), ("name: before\n", "name: after\n"));
    assert_eq!(hand_written(&project).expect("read"), "name: after\n");
    let said = super::recovery_warnings();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].entry.id, "write-finished");
    assert!(
        said[0].text.contains(&project.display().to_string()),
        "{}",
        said[0].text
    );
    assert_eq!(super::recovery_warnings(), Vec::new());
    // A journal planted with digests that fit the file, sealed under a
    // key that is not this user's, and one that is no journal at all:
    // the file stays as it is, the read goes on, and each file is said
    // once, however often it is read past, and left.
    let planted = atomos_yaml_edit::JournalKey::generated().expect("another key");
    let planted_id = planted.identity().expect("a write's name");
    journal_of(
        &planted,
        (&directory, &planted_id),
        ("name: after\n", "name: planted\n"),
    );
    let malformed = directory.join(".atomos-edit.1-2.journal");
    std::fs::write(&malformed, "no journal\n").expect("written");
    for _ in 0..2 {
        assert_eq!(hand_written(&project).expect("read"), "name: after\n");
    }
    let said = super::recovery_warnings();
    let foreign = [
        malformed,
        directory.join(format!(
            ".atomos-edit.{planted_id}.joined.atomos.project.yaml"
        )),
        directory.join(format!(".atomos-edit.{planted_id}.journal")),
    ];
    assert_eq!(said.len(), foreign.len(), "{said:?}");
    for (said, file) in said.iter().zip(&foreign) {
        assert_eq!(said.entry.id, "write-foreign");
        assert_eq!(
            said.text,
            format!(
                "{}: not written by atomos for this user; ignored, remove it if it is not \
                 yours",
                file.display()
            )
        );
        assert!(file.exists(), "{}", file.display());
    }
    // One of the user's own that cannot be finished -- the file was
    // changed after the crash -- refuses the read, naming it.
    let id = key.identity().expect("a write's name");
    journal_of(&key, (&directory, &id), ("name: other\n", "name: new\n"));
    let refused = hand_written(&project).expect_err("refused");
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.contains(&format!(".atomos-edit.{id}.journal records a write")),
        "{said}"
    );
    // A bare name is a file of the working directory.
    super::finished_beside(Path::new("atomos.project.yaml")).expect("nothing cut short");
}

#[test]
fn a_file_of_no_project_caps_no_cache() {
    // The prober's configuration, the one file built alone: no project,
    // so no `cache.size` and no project its roots are of -- the
    // operator's cap alone holds.
    let place = Place::File(PathBuf::from("/nowhere/prober.atomos.yaml"));
    assert_eq!(project_cache(&place), None);
}

#[test]
fn a_machine_s_inputs_are_the_variables_its_configuration_holds_read_beside_its_file() {
    // Requirement: decision 0282 T4 and the manifest's `variables` (the
    // values substituted into this machine's configuration); a file's
    // variables are read beside that file. Technique: state over a
    // project of two machines, one file below the project's, with a
    // project variable each uses, one only `b` uses, and one the
    // project's own file uses; oracle: each machine's variables by name
    // and the value read beside `b`'s file, not the project's.
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let choices = "target: installation\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\n";
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: two\ndescription: \"two of ${edition}\"\nsites:\n  - name: office\n    \
         timezone: UTC\n    people: 1\nmachines:\n  - name: a\n    instances: one\n  - name: \
         b\n    instances: one\n    file: machines/b.atomos.yaml\nretention:\n  security_evidence: 90d\nvariables:\n  - name: edition\n    value: one\n  - name: shared\n    value: \
         s\n  - name: rev\n    value: r\norganisation: Example Studio\ntitle: Two \
         machines\nlanguage: en\n",
    )
    .expect("written");
    std::fs::write(
        at.join("a.atomos.yaml"),
        format!("{choices}description: \"a ${{shared}}\"\n"),
    )
    .expect("written");
    std::fs::create_dir(at.join("machines")).expect("made");
    std::fs::write(at.join("VERSION"), "the project's").expect("written");
    std::fs::write(at.join("machines/VERSION"), "b's own").expect("written");
    std::fs::write(
        at.join("machines/b.atomos.yaml"),
        format!(
            "variables:\n  - name: version\n    file: VERSION\n{choices}description: \"b \
             ${{shared}} ${{rev}} ${{version}}\"\n"
        ),
    )
    .expect("written");
    let project = super::resolution(&at.join("atomos.project.yaml"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
    let assembled = project
        .machines()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
    let names = |machine: &super::Machine| -> Vec<String> {
        machine
            .variables
            .iter()
            .map(|filled| filled.name.clone())
            .collect()
    };
    assert_eq!(names(&assembled[0]), ["edition", "shared"]);
    assert_eq!(
        names(&assembled[1]),
        ["edition", "shared", "rev", "version"]
    );
    assert_eq!(
        assembled[1]
            .config
            .description
            .as_ref()
            .map(|description| description.value.as_str()),
        Some("b s r b's own")
    );
}

/// A project of four machines in three files at `at` -- `a`, with no
/// variable; `b` below the project's directory, with one a file fills;
/// the router pair `gw`, two machines of one file, with one a command
/// fills that leaves a file of its own in `runs` each time it runs --
/// the project's own file with a literal. Answers the project's file and
/// `runs`.
fn a_project_of_three_files(at: &Path) -> (PathBuf, PathBuf) {
    let choices = "target: installation\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\n";
    let project = at.join("atomos.project.yaml");
    std::fs::write(
        &project,
        "name: two\ndescription: \"two of ${edition}\"\nsites:\n  - name: office\n    \
         timezone: UTC\n    people: 1\nmachines:\n  - name: a\n    instances: one\n  - name: \
         b\n    instances: one\n    file: machines/b.atomos.yaml\n  - name: gw\n    \
         instances: pair\nretention:\n  security_evidence: \
         90d\nvariables:\n  - name: edition\n    value: one\norganisation: Example \
         Studio\ntitle: Three machines\nlanguage: en\n",
    )
    .expect("written");
    std::fs::write(
        at.join("a.atomos.yaml"),
        format!("{choices}description: a\n"),
    )
    .expect("written");
    std::fs::create_dir(at.join("machines")).expect("made");
    std::fs::write(at.join("machines/VERSION"), "b's own").expect("written");
    std::fs::write(
        at.join("machines/b.atomos.yaml"),
        format!(
            "variables:\n  - name: version\n    file: VERSION\n{choices}description: \"b \
             ${{version}}\"\n"
        ),
    )
    .expect("written");
    let runs = at.join("runs");
    std::fs::create_dir(&runs).expect("made");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        format!(
            "variables:\n  - name: serial\n    command: [/usr/bin/mktemp, -p, {}]\n\
             {choices}description: \"gw ${{serial}}\"\n",
            runs.display()
        ),
    )
    .expect("written");
    (project, runs)
}

/// The variable `name` of `file`, as a record names it.
fn recorded_as(
    file: &str,
    name: &str,
    from: &str,
    (value, sha256): (atomos_json::Value, Option<String>),
) -> atomos_engine::manifest::Variable {
    atomos_engine::manifest::Variable {
        file: file.to_owned(),
        name: name.to_owned(),
        from: from.to_owned(),
        value,
        sha256,
    }
}

/// Verifies: REQ-BUILD-708, REQ-BUILD-717. Technique: equivalence
/// partitioning over a file of the project -- its own, a machine's below
/// it, a machine's that declares none, a router pair's one file of two
/// machines -- and over a variable's origin: a literal, a file, a
/// command. Oracle: Q-328 and §14b -- the record names every variable
/// the reading filled, once, of every file, each with the file as the
/// project names it, a file's by its SHA-256 alone; a pair's command
/// runs once for both members.
#[test]
fn the_record_names_every_file_s_variables_once() {
    let directory = tempfile::tempdir().expect("a directory");
    let (project, runs) = a_project_of_three_files(directory.path());
    // A record is a build's, read as the build reads it.
    let recorded = super::resolution_with(&project, built())
        .and_then(|project| project.recorded())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
    let ran: Vec<String> = std::fs::read_dir(&runs)
        .expect("its runs")
        .map(|entry| entry.expect("a run").path().display().to_string())
        .collect();
    assert_eq!(ran.len(), 1, "the pair's command runs once: {ran:?}");
    assert_eq!(
        recorded,
        [
            recorded_as(
                "atomos.project.yaml",
                "edition",
                "a literal",
                (atomos_json::json!("one"), None)
            ),
            recorded_as(
                "machines/b.atomos.yaml",
                "version",
                "the file VERSION",
                (
                    atomos_json::Value::Null,
                    Some(atomos_hexadecimal::encode(
                        atomos_cryptography::digest::content(b"b's own")
                    ))
                )
            ),
            recorded_as(
                "gw.atomos.yaml",
                "serial",
                &format!("/usr/bin/mktemp -p {}", runs.display()),
                (atomos_json::json!(ran[0]), None)
            ),
        ]
    );
}

/// Verifies: REQ-BUILD-708, REQ-BUILD-696. Technique: fault injection
/// -- a reading that dropped what it resolved would leave the build's
/// check of what the machines need of each other (Q-464) nothing to
/// judge, and the check meets everything without one. Oracle: §14b and
/// Q-464 -- the machine of a project, read as a build reads it, carries
/// the one resolution of every file of its project, and it names every
/// machine of it, the one read and the other.
#[test]
fn a_machine_s_reading_keeps_the_resolution_of_its_whole_project() {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let (project, _) = a_project_of_three_files(at);
    // The project without its pair, whose file provides no network for
    // its two members to share and so assembles into no machine.
    let text = std::fs::read_to_string(&project).expect("the project");
    let pair = "  - name: gw\n    instances: pair\n";
    assert!(text.contains(pair), "{text}");
    std::fs::write(&project, text.replace(pair, "")).expect("written");
    std::fs::remove_file(at.join("gw.atomos.yaml")).expect("the pair's file gone");
    let place = super::machine_of(&project, "a");
    let route = atomos_output::Output::new(false).route("Read a machine of a project");
    let reading = Reading::on(&route);
    checked(&place, &route, &reading)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
    let Place::Machine { project, .. } = &place else {
        panic!("a machine of its project");
    };
    let machines: Vec<&str> = project
        .machines()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
        .iter()
        .map(|machine| machine.name.as_str())
        .collect();
    assert_eq!(machines, ["a", "b"]);
}

/// Verifies: REQ-BUILD-708. Technique: equivalence partitioning over the
/// file a build from a record asks for -- the project's, named from
/// another spelling of its path or through a link to its directory; a
/// machine's below it; one the record names nothing of; one of another
/// project; one of no project. Oracle: Q-328 -- a build from a record
/// hands each file of its project the record's variables of that file,
/// and no other's.
#[test]
fn a_build_from_a_record_hands_each_file_its_own_variables() {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let (project, _) = a_project_of_three_files(at);
    let edition = recorded_as(
        atomos_config::project::FILE,
        "edition",
        "a literal",
        (atomos_json::json!("one"), None),
    );
    let version = recorded_as(
        "machines/b.atomos.yaml",
        "version",
        "the file VERSION",
        (atomos_json::Value::Null, Some("0a".repeat(32))),
    );
    let taken = super::Taken {
        project: project.clone(),
        variables: vec![edition.clone(), version.clone()],
        whole: true,
    };
    let spelled = at.join("machines/../atomos.project.yaml");
    assert_eq!(
        taken.of(Some((&spelled, atomos_config::project::FILE))),
        [edition]
    );
    assert_eq!(
        taken.of(Some((&project, "machines/b.atomos.yaml"))),
        std::slice::from_ref(&version)
    );
    assert_eq!(taken.of(Some((&project, "a.atomos.yaml"))), Vec::new());
    // Through a link to the project's directory: the same project.
    let linked = tempfile::tempdir().expect("a directory for the link");
    let link = linked.path().join("project");
    std::os::unix::fs::symlink(at, &link).expect("linked");
    assert_eq!(
        taken.of(Some((
            &link.join("atomos.project.yaml"),
            "machines/b.atomos.yaml"
        ))),
        [version]
    );
    // Another project's file of the same name, and a file of none: the
    // record names nothing of either.
    let elsewhere = tempfile::tempdir().expect("another directory");
    let other = elsewhere.path().join("atomos.project.yaml");
    assert_eq!(
        taken.of(Some((&other, atomos_config::project::FILE))),
        Vec::new()
    );
    assert_eq!(taken.of(None), Vec::new());
}

/// Verifies: REQ-BUILD-708, REQ-CONFIG-724. Technique: partition over the
/// projects one process takes records for -- one, another, the first
/// again, the same record and another. Oracle: Q-328 with the review of
/// 2026-12-31 (finding 2's image read from its record) -- a record taken
/// is its project's alone: a file of another project, or of none, takes
/// nothing of it, as one process's tests read many projects; and a project
/// takes one record, taken again as it is.
#[test]
fn a_record_is_taken_for_its_project_alone_and_once() {
    let one = tempfile::tempdir().expect("a directory");
    let another = tempfile::tempdir().expect("another directory");
    let (one, another) = (
        one.path().join("atomos.project.yaml"),
        another.path().join("atomos.project.yaml"),
    );
    for project in [&one, &another] {
        std::fs::write(project, "name: office\n").expect("a project");
    }
    let taken = |whole| super::Taken {
        project: one.clone(),
        variables: Vec::new(),
        whole,
    };
    taken(true).kept().expect("the first record of the project");
    taken(true).kept().expect("the same record again");
    assert_eq!(
        super::Taken::for_file(Some((&one, atomos_config::project::FILE))),
        Some((Vec::new(), true))
    );
    assert_eq!(
        super::Taken::for_file(Some((&another, atomos_config::project::FILE))),
        None
    );
    assert_eq!(super::Taken::for_file(None), None);
    let refused = taken(false)
        .kept()
        .expect_err("another record of the project");
    assert_eq!(atomos_error::said(refused.as_ref()), super::ONE_RECORD);
}

#[test]
fn a_machine_of_a_project_is_its_project_s_wherever_it_is_built_from() {
    let directory = tempfile::tempdir().expect("a directory");
    let real = std::fs::canonicalize(directory.path()).expect("there");
    std::fs::write(
        real.join("atomos.project.yaml"),
        "name: office\nmachines:\n  - name: gw\n    instances: one\n",
    )
    .expect("written");
    std::os::unix::fs::symlink(&real, real.join("linked")).expect("linked");
    let machine = |project: PathBuf| super::machine_of(&project, "gw");
    // Its file through a link, and its name as the file says it.
    assert_eq!(
        project_cache(&machine(real.join("linked/atomos.project.yaml"))),
        Some((
            atomos_cache::roots::Project {
                file: real.join("atomos.project.yaml"),
                name: "office".to_owned(),
            },
            None
        )),
        "through a link"
    );
    // One that is not there is where it would be, and does not read.
    let gone = real.join("gone/atomos.project.yaml");
    assert_eq!(super::project_named(&gone), gone);
    assert!(super::resolution(&gone).is_err());
    // And a path that is none stays as it is.
    assert_eq!(super::project_named(Path::new("")), PathBuf::new());
}

#[test]
fn each_finding_is_said_once_by_its_entry_or_as_acknowledged() {
    // Requirement: every finding a command raised is said, by its entry
    // or grey with the configuration's reason (decision 0042, round
    // 16). Technique: one of each saying -- information, operational,
    // acknowledged. Oracle: nothing is refused on the way; the labels
    // are atomos-output's to test.
    let said = |entry, because: Option<&str>| Said {
        warning: Warning::new(entry, "what it says"),
        because: because.map(str::to_owned),
        lapsed: None,
    };
    let all = [
        said(&warnings::PACKAGE_UNIT_DISABLED, None),
        said(&warnings::ARCHIVE_NOT_ASKED, None),
        said(
            &warnings::BELOW_RECOMMENDED_MEMORY,
            Some("the console is remote"),
        ),
    ];
    warned(&atomos_output::Output::new(false), &all);
}

#[test]
fn a_machine_keeps_its_own_keys_below_the_instance_s() {
    // Two machines of one project are two identities; the project's CA
    // root is the whole instance's, above them.
    let machine = super::machine_at(
        Path::new("office/atomos.project.yaml"),
        "gw01",
        Path::new("office/gw01.atomos.yaml"),
    );
    assert_eq!(machine.keys(), Path::new("office/atomos.project.keys/gw01"));
    assert_eq!(
        machine.shared_keys(),
        Path::new("office/atomos.project.keys")
    );
    assert_eq!(machine.home(), Path::new("office/atomos.project.yaml"));
    // Its project's file, which its project's tests' files are read
    // beside (roadmap M3.151); a file of its own has none.
    assert_eq!(
        machine.project(),
        Some(Path::new("office/atomos.project.yaml"))
    );
    let single = Place::File(PathBuf::from("gw.atomos.yaml"));
    assert_eq!(single.project(), None);
    assert_eq!(single.keys(), single.shared_keys());
    // The root where `--keys` holds one, else beside the project.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-root-in-")
        .tempdir()
        .expect("a directory of the test's own");
    let given = temporary.path().to_path_buf();
    assert_eq!(machine.root_in(None), machine.shared_keys());
    assert_eq!(machine.root_in(Some(&given)), machine.shared_keys());
    std::fs::write(given.join("ca-root.crt"), "a root").expect("written");
    assert_eq!(machine.root_in(Some(&given)), given);
}

#[test]
fn atomos_s_own_file_is_the_one_machine_of_a_project_of_nothing_else() {
    // The prober's file, with no project beside it: read as the one
    // machine of a project that declares nothing else, called as its
    // file is named.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-own-file-")
        .tempdir()
        .expect("a directory of the test's own");
    let file = temporary.path().join("prober.atomos.yaml");
    std::fs::write(&file, "target: vm\n").expect("a configuration");
    atomos_config::recommended::write(&file).expect("its choices written");
    let place = Place::File(file.clone());
    assert_eq!(place.home(), file);
    let route = atomos_output::Output::new(false).route("Read atomos's own file");
    let reading = Reading::on(&route);
    let (_, read) = checked(&place, &route, &reading).expect("it reads");
    assert_eq!(read.config.name.value, "prober");
    assert!(read.unused.is_empty(), "{:?}", read.unused);
    // A file not named as a machine's is called as it is named.
    assert_eq!(named_by_its_file(Path::new("x/gw.yaml")), "gw.yaml");
    assert_eq!(named_by_its_file(Path::new("/")), "");
}

/// Verifies: REQ-BUILD-708. Technique: equivalence partitioning -- a
/// configuration of no project, its variables a literal and a file.
/// Oracle: Q-328 -- the record names every variable the reading filled,
/// a file of no project's by its own name, a file's value by its SHA-256
/// alone.
#[test]
fn the_record_names_a_lone_file_s_variables_by_its_own_name() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-lone-record-")
        .tempdir()
        .expect("a directory of the test's own");
    let file = temporary.path().join("kiosk.atomos.yaml");
    std::fs::write(temporary.path().join("SEAT"), "front").expect("written");
    std::fs::write(
        &file,
        "target: installation\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\nvariables:\n  \
         - name: hall\n    value: east\n  - name: seat\n    file: SEAT\ndescription: \
         \"${hall} ${seat}\"\n",
    )
    .expect("a configuration");
    let route = atomos_output::Output::new(false).route("Read a configuration alone");
    let reading = Reading::on(&route);
    let (_, read) = checked(&Place::File(file), &route, &reading)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
    assert_eq!(
        read.recorded,
        [
            recorded_as(
                "kiosk.atomos.yaml",
                "hall",
                "a literal",
                (atomos_json::json!("east"), None)
            ),
            recorded_as(
                "kiosk.atomos.yaml",
                "seat",
                "the file SEAT",
                (
                    atomos_json::Value::Null,
                    Some(atomos_hexadecimal::encode(
                        atomos_cryptography::digest::content(b"front")
                    ))
                )
            ),
        ]
    );
}

#[test]
fn an_image_is_one_whatever_is_beside_it_and_a_configuration_never_alone() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-places-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let image = at.join("image.qcow2");
    std::fs::write(&image, b"QFI\xfb\0\0\0\x03").expect("an image");
    let single = at.join("gw.atomos.yaml");
    std::fs::write(&single, "target: vm\n").expect("a configuration");
    let alone = places(Some(&image)).expect("an image alone");
    assert!(matches!(alone.as_slice(), [Place::File(file)] if *file == image));
    let refused = places(Some(&single)).map_err(|error| atomos_error::said(error.as_ref()));
    assert!(
        refused.as_ref().is_err_and(|error| error.contains("Q-271")),
        "{refused:?}"
    );
    // Beside a project, the image is still an image.
    std::fs::write(
        at.join(atomos_config::project::FILE),
        "name: x\nsites:\n  - name: here\n    timezone: UTC\n    people: 4\nmachines:\n  - name: gw\n    \
         instances: one\n",
    )
    .expect("a project");
    let beside = places(Some(&image)).expect("an image beside a project");
    assert!(matches!(beside.as_slice(), [Place::File(file)] if *file == image));
}

#[test]
fn a_file_in_another_encoding_is_refused_where_it_stops_being_text() {
    let file = tempfile::Builder::new()
        .prefix("atomos-latin1-")
        .suffix(".yaml")
        .tempfile()
        .expect("a file of the test's own");
    let path = file.path();
    std::fs::write(path, b"name: x\ndescription: caf\xe9\n").expect("written");
    let why = hand_written(path)
        .map_err(|error| atomos_error::said(error.as_ref()))
        .expect_err("Latin-1 is not UTF-8");
    assert!(
        why.starts_with(&format!("{}:2:17: not UTF-8", path.display())),
        "{why}"
    );
}

/// Berlin's and Hamburg's gateways, linked (Q-274), as a project in a
/// directory of the test's own; that directory, and the project's file.
fn linked_project(case: &str) -> (tempfile::TempDir, PathBuf) {
    let temporary = tempfile::Builder::new()
        .prefix(&format!("atomos-cli-linked-{case}-"))
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: uplink-ber\n    internet: exposed\n  - name: uplink-ham\n    internet: exposed\n  - name: \
         lan-ber\n    range: 192.168.10.0/24\n    vlan: 10\n  - name: lan-ham\n    range: \
         192.168.20.0/24\n    vlan: 20\nmachines:\n  - name: gw-berlin\n    instances: one\n  - \
         name: gw-hamburg\n    instances: one\nlinks:\n  - name: ber-ham\n    between: \
         [gw-berlin, gw-hamburg]\n",
    )
    .expect("a project");
    for (machine, lan, uplink, address) in [
        ("gw-berlin", "lan-ber", "uplink-ber", "dhcp"),
        (
            "gw-hamburg",
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    ] {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            format!(
                "networks:\n  - network: {lan}\n    role: provider\n  - network: {uplink}\n    role: \
                 consumer\n    address: {address}\ndns:\n  upstream: [9.9.9.9, \
                 149.112.112.112]\nvault:\n  unlock: passphrase\n"
            ),
        )
        .expect("a machine");
    }
    let project = at.join("atomos.project.yaml");
    atomos_config::recommended::write(&project).expect("its choices written");
    (temporary, project)
}

#[test]
fn a_link_s_other_end_is_known_by_the_public_half_written_beside_the_project() {
    let (_directory, project) = linked_project("ends");
    let keys = project.with_file_name("keys");
    let shared = project.with_file_name("shared");
    std::fs::create_dir_all(&keys).expect("a keys directory");
    std::fs::create_dir_all(&shared).expect("another");
    let file = "wireguard-ber-ham-gw-hamburg.pub";
    let linked = |keys: &[&Path]| {
        let mut config = assembled(&project, "gw-berlin");
        linking("gw-berlin", &mut config, keys, Absent::Refused)
            .map(|()| config.links[0].peer.key.clone())
    };
    // In none of the places it is looked for: the command that makes it
    // anew.
    let said = format!("{:#}", linked(&[&keys, &shared]).expect_err("not there"));
    assert!(
        said.contains(file) && said.contains("`atomos key rotate wireguard --of ber-ham`"),
        "{said}"
    );
    // For a run of the recipes alone: a key made for the run, a new one
    // each time.
    let made = || {
        let mut config = assembled(&project, "gw-berlin");
        linking(
            "gw-berlin",
            &mut config,
            &[&keys],
            Absent::MadeForTheRun(crate::recipes::NothingShipped::for_a_test()),
        )
        .expect("made");
        config.links[0].peer.key.clone().expect("bound")
    };
    let (one, other) = (made(), made());
    assert!(atomos_config::schema::wireguard::public_key(&one), "{one}");
    assert_ne!(one, other, "made for each run");
    // Something there that is no key.
    std::fs::write(shared.join(file), "not a key\n").expect("written");
    let said = format!("{:#}", linked(&[&keys, &shared]).expect_err("no key"));
    assert!(
        said.starts_with(&shared.join(file).display().to_string())
            && said.contains("`atomos key rotate wireguard --of ber-ham`"),
        "{said}"
    );
    // A key, in the second place: found there.
    let public = "BgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCU=";
    std::fs::write(shared.join(file), format!("{public}\n")).expect("written");
    assert_eq!(
        linked(&[&keys, &shared]).expect("linked"),
        Some(public.to_owned())
    );
    // And a place that cannot be read is said, not passed over.
    std::fs::create_dir(keys.join(file)).expect("a folder");
    let said = format!("{:#}", linked(&[&keys, &shared]).expect_err("unread"));
    assert!(
        said.starts_with(&format!("reading {}", keys.join(file).display())),
        "{said}"
    );
}

/// A site of two -- `keeper`, whose pool holds the backups, and `files`,
/// which it pulls (Q-454) -- in a directory of the test's own; that
/// directory, and the project's file.
fn backed_up_project() -> (tempfile::TempDir, PathBuf) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-cli-backed-up-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: 4\nnetworks:\n  \
         - name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  - name: \
         keeper\n    instances: one\n  - name: files\n    instances: one\n",
    )
    .expect("a project");
    for (machine, address, pool) in [
        ("keeper", "10.9.0.2", "    holds: [backups]\n"),
        (
            "files",
            "10.9.0.20",
            "    encrypted: true\n    datasets:\n      - name: srv\n        path: /srv\n",
        ),
    ] {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            format!(
                "networks:\n  - network: lab\n    address: {address}\nvault:\n  unlock: \
                 passphrase\npools:\n  - name: data\n    disks: 2\n{pool}"
            ),
        )
        .expect("a machine");
    }
    let project = at.join("atomos.project.yaml");
    atomos_config::recommended::write(&project).expect("its choices written");
    (temporary, project)
}

/// Verifies: REQ-UPDATE-194. Technique: state transition -- no
/// restore order, then one; then what the image declares of whom it
/// trusts and how it brakes. Oracle: roadmap M9.78 -- the configuration
/// is locked by what its build takes of it, the restore orders beside
/// its keys, which the image carries, and its declaration (M9.76)
/// included: either changed is another configuration.
#[test]
fn a_restore_order_carried_is_part_of_the_configuration_the_lock_list_holds() {
    let (_directory, project) = backed_up_project();
    let keys = project.with_file_name("files-keys");
    std::fs::create_dir_all(&keys).expect("a keys directory");
    let registry = atomos_modules::registry().expect("the registry");
    let sources = crate::program::sources_beside(&project);
    let digest = |published: bool| {
        let mut config = assembled(&project, "files");
        restoring("files", &mut config, &keys).expect("carried");
        config.published = published.then(|| atomos_config::schema::update::Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
            brake: atomos_brake::limits::Limits::default(),
            entries: atomos_brake::kept::Kept::default(),
        });
        let proofs = atomos_modulekit::proofs::Kept::new();
        let prepared = atomos_engine::build::prepare(
            &atomos_modulekit::module::Asking::new(
                &atomos_config::expectations::Claimed::from(config.clone()),
                &proofs,
            ),
            &registry,
            &sources,
            atomos_engine::material::Material::default(),
            None,
            atomos_oci::fetch::Fetcher::alone(atomos_cryptography::tls::revocation::Checked::Not(
                atomos_cryptography::tls::revocation::Unchecked::TestAuthority,
            )),
        )
        .expect("prepared");
        crate::lock::configuration(&config, &prepared).expect("digested")
    };
    let none = digest(false);
    assert_eq!(digest(false), none, "the same, read again");
    assert_ne!(digest(true), none, "declared");
    std::fs::write(
        keys.join("restore.order"),
        "restore data 20261215T103000Z 20261214T020000Z\n",
    )
    .expect("written");
    assert_ne!(digest(false), none, "a restore order carried");
}

#[test]
fn a_restore_order_beside_the_machine_s_keys_is_carried_and_one_that_cannot_be_refused() {
    let (_directory, project) = backed_up_project();
    let keys = project.with_file_name("files-keys");
    std::fs::create_dir_all(&keys).expect("a keys directory");
    let order = keys.join("restore.order");
    let restored = |name: &str| {
        let mut config = assembled(&project, name);
        restoring(name, &mut config, &keys).map(|()| config.backup)
    };
    // None written: nothing carried.
    let none = restored("files").expect("read").expect("pulled");
    assert_eq!(none.orders, []);
    std::fs::write(
        &order,
        "# Written by atomos restore.\nrestore data 20261215T103000Z 20261214T020000Z\n",
    )
    .expect("written");
    let carried = restored("files").expect("read").expect("pulled");
    assert_eq!(
        carried
            .orders
            .iter()
            .map(atomos_config::schema::backup::Order::line)
            .collect::<Vec<_>>(),
        ["restore data 20261215T103000Z 20261214T020000Z"]
    );
    for (written, said) in [
        ("restore data yesterday newest\n", "line 1 of"),
        (
            "restore tank 20261215T103000Z newest\n",
            "the pool tank, which files",
        ),
        (
            "restore data 20261215T103000Z newest\nconfirm data 20261215T103000Z\n",
            "two restore orders of the pool data",
        ),
    ] {
        std::fs::write(&order, written).expect("written");
        let said_here = format!("{:#}", restored("files").expect_err(written));
        assert!(said_here.contains(said), "{said_here}");
    }
    // A pool that holds no dataset a restore puts back, its datasets the
    // early key's alone (REQ-BACKUP-215).
    let mut early_alone = assembled(&project, "files");
    early_alone.pools[0].datasets.clear();
    assert_eq!(early_alone.restored("data"), Vec::<&str>::new());
    std::fs::write(&order, "restore data 20261215T103000Z newest\n").expect("written");
    let said = format!(
        "{:#}",
        restoring("files", &mut early_alone, &keys).expect_err("nothing to restore")
    );
    assert!(
        said.contains("the pool data, which holds no dataset a restore puts back"),
        "{said}"
    );
    // The hub: no hub backs it up, so nothing restores it.
    let said = format!("{:#}", restored("keeper").expect_err("a hub"));
    assert!(said.contains("which no hub backs up"), "{said}");
    // And a place that cannot be read is said, not passed over.
    std::fs::remove_file(&order).expect("removed");
    std::fs::create_dir(&order).expect("a folder");
    let said = format!("{:#}", restored("files").expect_err("unread"));
    assert!(said.starts_with("reading "), "{said}");
}

#[test]
fn both_ends_of_a_backup_are_configured_with_the_public_halves_written_beside_the_project() {
    let (_directory, project) = backed_up_project();
    let keys = project.with_file_name("keys");
    std::fs::create_dir_all(&keys).expect("a keys directory");
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    let backed = |name: &str| {
        let mut config = assembled(&project, name);
        backing_up(name, &mut config, &[&keys], Absent::Refused).map(|()| config.backup)
    };
    // In none of the places it is looked for: the command that makes it.
    let said = format!("{:#}", backed("files").expect_err("not there"));
    assert!(
        said.contains("backup-pull-keeper.pub")
            && said.contains("`atomos key rotate backup --of backup_pull_keeper`"),
        "{said}"
    );
    // For a run of the recipes alone: each half made for the run, as the
    // build writes one, without its comment.
    let mut config = assembled(&project, "files");
    backing_up(
        "files",
        &mut config,
        &[&keys],
        Absent::MadeForTheRun(crate::recipes::NothingShipped::for_a_test()),
    )
    .expect("made");
    let made = config
        .backup
        .expect("backed up")
        .to
        .expect("a hub")
        .key
        .expect("bound");
    let words: Vec<&str> = made.split(' ').collect();
    assert!(
        matches!(words.as_slice(), ["ssh-ed25519", key] if key.starts_with("AAAAC3NzaC1lZDI1NTE5")),
        "{made}"
    );
    // Something there that is no key: refused, naming it.
    std::fs::write(keys.join("backup-pull-keeper.pub"), "not a key\n").expect("written");
    let said = format!("{:#}", backed("files").expect_err("no key"));
    assert!(
        said.starts_with(&keys.join("backup-pull-keeper.pub").display().to_string()),
        "{said}"
    );
    // Each half as the build wrote it, its comment left behind.
    for file in [
        "backup-pull-keeper.pub",
        "backup-host-keeper.pub",
        "backup-host-files.pub",
        "backup-restore-files.pub",
        "backup-signer-files.pub",
    ] {
        std::fs::write(keys.join(file), format!("{key} {file}\n")).expect("written");
    }
    // The project's backup key, in none of the places: no command makes it
    // anew in its place, and where it is put back from is said.
    let said = format!("{:#}", backed("files").expect_err("not there"));
    assert!(
        said.contains("public half of backup_key")
            && said.contains("backup-key.pub is put back from the project's repository")
            && said.contains("(Q-397; record 0096)")
            && !said.contains("atomos key rotate"),
        "{said}"
    );
    std::fs::write(keys.join("backup-key.pub"), "not a key\n").expect("written");
    let said = format!("{:#}", backed("files").expect_err("no key"));
    assert!(
        said.contains("is not the one public SSH key the build writes: backup-key.pub is put back"),
        "{said}"
    );
    std::fs::write(keys.join("backup-key.pub"), format!("{key}\n")).expect("written");
    let sent = backed("files").expect("read").expect("pulled");
    assert_eq!(sent.signer.as_deref(), Some(key));
    assert_eq!(sent.deposit.as_deref(), Some(key));
    let hub = sent.to.expect("a hub");
    assert_eq!(
        (hub.key.as_deref(), hub.host_key.as_deref()),
        (Some(key), Some(key))
    );
    let held = backed("keeper").expect("read").expect("a hub");
    let source = &held.holding.expect("holding").sources[0];
    assert_eq!(
        (source.key.as_deref(), source.host_key.as_deref()),
        (Some(key), Some(key))
    );
    // A machine of no backup is told nothing.
    let mut config = assembled(&project, "files");
    config.backup = None;
    backing_up("files", &mut config, &[&keys], Absent::Refused).expect("nothing to read");
    // And a place that cannot be read is said, not passed over.
    std::fs::remove_file(keys.join("backup-pull-keeper.pub")).expect("removed");
    std::fs::create_dir(keys.join("backup-pull-keeper.pub")).expect("a folder");
    let said = format!("{:#}", backed("files").expect_err("unread"));
    assert!(said.starts_with("reading "), "{said}");
}

/// The files a command of `name`'s made in `at`'s `runs/<name>`, each
/// once it ran (`mktemp`, below): how often it ran.
fn ran(at: &Path, name: &str) -> usize {
    std::fs::read_dir(at.join("runs").join(name)).map_or(0, Iterator::count)
}

/// What a build's reading does with a variable's command: runs it, with
/// the build's grant -- what the tests of a reading's runs read with.
#[expect(
    clippy::disallowed_methods,
    reason = "the tests of a build's reading, which count the commands it runs (R139-7)"
)]
fn built() -> atomos_engine::variables::Commands {
    crate::build::granted(crate::build::Building::Build)
}

/// `variables` declaring `name`, whose command makes a file of its own
/// in `runs/<runs>` beside the file -- `mktemp`, which makes one each
/// time it runs and says its name: a value that moves -- that
/// directory made.
fn counted(at: &Path, name: &str, runs: &str) -> String {
    std::fs::create_dir_all(at.join("runs").join(runs)).expect("made");
    format!("variables:\n  - name: {name}\n    command: [/usr/bin/mktemp, -p, runs/{runs}]\n")
}

/// A project of `machines` in `at`, its file declaring `stamp` and each
/// machine's file `own`, both [`counted`], every machine's description
/// saying both. Answers the project's file.
fn counting(at: &Path, machines: &[&str]) -> PathBuf {
    let project = at.join("atomos.project.yaml");
    let entries = machines
        .iter()
        .map(|machine| format!("  - name: {machine}\n    instances: one\n"))
        .collect::<Vec<_>>()
        .concat();
    std::fs::write(
        &project,
        format!("name: counted\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n{entries}"),
    )
    .expect("a project");
    for machine in machines {
        std::fs::write(at.join(format!("{machine}.atomos.yaml")), "").expect("a machine");
    }
    // Their choices first: what writes them reads the files without
    // their variables' values, which a `${name}` in them needs.
    atomos_config::recommended::write(at).expect("their choices written");
    let mut text = std::fs::read_to_string(&project).expect("the project");
    text.push_str(&counted(at, "stamp", "project"));
    std::fs::write(&project, text).expect("its variable");
    for machine in machines {
        let file = at.join(format!("{machine}.atomos.yaml"));
        let mut text = std::fs::read_to_string(&file).expect("the machine");
        text.push_str(&counted(at, "own", machine));
        text.push_str("description: \"${stamp} ${own}\"\n");
        std::fs::write(&file, text).expect("its variable");
    }
    project
}

/// Verifies: REQ-BUILD-696. Technique: partition over the number of a
/// project's machines -- one, two, many -- and state transition over
/// every way a command asks of its project: found, each machine read
/// and checked on a route of its own as validate and build read it,
/// every one asked again, each by its name and one it does not have, its
/// needs in the project, its workloads, its form in a message. Oracle:
/// §14b and decision 0016, "every variable is resolved once": each
/// file's command ran once -- one file in its directory -- and every
/// machine was read with the project's one value, which is one of what
/// it made, and with the project's variable among its own; a machine it
/// does not have is refused by its name, and its form in a message names
/// its file and none of the values it filled.
#[test]
fn a_command_reads_its_project_once_whatever_it_asks_of_it() {
    for machines in [&["gw"][..], &["gw", "nas"], &["a", "b", "c", "d", "e"]] {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let file = counting(at, machines);
        let located = super::located_with(Some(&file), built())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        let project = located.project.as_ref().expect("every machine of it");
        // Nothing of a machine's is read before a machine is asked for.
        assert_eq!((ran(at, "project"), ran(at, machines[0])), (1, 0));
        crate::module::needs_met(&located.places, &atomos_modulekit::proofs::Kept::new())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
            .expect("nothing unmet");
        let output = atomos_output::Output::new(false);
        let mut stamps = std::collections::BTreeSet::new();
        for place in &located.places {
            let route = output.route("Read a machine");
            let reading = Reading::on(&route);
            let (_, read) = checked(place, &route, &reading)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
            // Read with: its description says the project's value.
            let description = read.config.description.as_ref().expect("described");
            stamps.extend(
                description
                    .value
                    .split_whitespace()
                    .next()
                    .map(str::to_owned),
            );
            let said: Vec<&str> = read
                .variables
                .iter()
                .map(|filled| filled.name.as_str())
                .collect();
            assert_eq!(said, ["stamp", "own"], "{machines:?}");
        }
        assert_eq!(stamps.len(), 1, "one value in every machine: {stamps:?}");
        for machine in machines {
            project
                .machine(machine)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        }
        let refused = project
            .machine("absent")
            .map(|_| ())
            .expect_err("no such machine");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("has no machine called \"absent\""), "{said}");
        let shown = format!("{project:?}");
        assert!(
            shown.contains("atomos.project.yaml") && !shown.contains("runs/project"),
            "{shown}"
        );
        assert_eq!(project.places().len(), machines.len());
        super::platform(project)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        assert_eq!(ran(at, "project"), 1, "{machines:?}");
        for machine in machines {
            assert_eq!(ran(at, machine), 1, "{machine} of {machines:?}");
        }
        let made: Vec<String> = std::fs::read_dir(at.join("runs/project"))
            .expect("its runs")
            .map(|made| {
                format!(
                    "runs/project/{}",
                    made.expect("an entry").file_name().to_string_lossy()
                )
            })
            .collect();
        assert_eq!(stamps.into_iter().collect::<Vec<_>>(), made, "{machines:?}");
    }
}

/// Verifies: REQ-BUILD-696. Technique: boundary -- the one file two
/// machines are described in, a router pair's members. Oracle: §14b:
/// its command ran once, and both members were read with its one value.
#[test]
fn a_router_pair_s_one_file_is_read_once_for_both_its_members() {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let file = at.join("atomos.project.yaml");
    std::fs::write(
        &file,
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    \
             range: 192.168.10.0/24\n    vlan: 10\n    subdomain: lan\n    dhcp: \
             192.168.10.100-192.168.10.200\nmachines:\n  - name: gw\n    instances: pair\n  - \
             name: files\n    instances: one\nplane: files\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("files.atomos.yaml"),
        "networks:\n  - network: lan\n",
    )
    .expect("a machine");
    let pair = at.join("gw.atomos.yaml");
    std::fs::write(
            &pair,
            "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    role: \
             consumer\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
        )
        .expect("the pair's");
    atomos_config::recommended::write(at).expect("their choices written");
    let mut text = std::fs::read_to_string(&pair).expect("the pair's");
    text.push_str(&counted(at, "own", "gw"));
    text.push_str("description: \"${own}\"\n");
    std::fs::write(&pair, text).expect("its variable");
    let project = super::resolution_with(&file, built())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
    let members: Vec<(&str, Option<&str>)> = project
        .machines()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
        .iter()
        .filter(|machine| machine.name.starts_with("gw"))
        .map(|machine| {
            (
                machine.name.as_str(),
                machine
                    .config
                    .description
                    .as_ref()
                    .map(|description| description.value.as_str()),
            )
        })
        .collect();
    assert_eq!(ran(at, "gw"), 1);
    assert_eq!(members.len(), 2, "{members:?}");
    assert_eq!(members[0].1, members[1].1, "{members:?}");
}

/// Verifies: REQ-BUILD-697. Technique: partition over why a machine's
/// file does not read -- it is not there, this user may not read it, it
/// is no file -- and over how its entry names it -- by its name, by a
/// `file` of its own, by a router pair's name. Oracle: §6 and
/// archreview-r54 R54-8 (d): the refusal's identifier, the project
/// file's line that names it, the machine or the pair as the project
/// knows it, the file, and a remedy.
#[test]
fn a_machine_s_file_that_does_not_read_is_refused_at_its_project_s_line() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let file = at.join("atomos.project.yaml");
    std::fs::write(
        &file,
        "name: office\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n  - name: gw01\n    \
             instances: one\n  - name: nas\n    instances: one\n    file: \
             machines/nas.atomos.yaml\n  - name: edge\n    instances: pair\n",
    )
    .expect("a project");
    std::fs::create_dir(at.join("machines")).expect("made");
    let refused = |entry: &str| {
        let project = super::resolution(&file)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        let error = project.machines().map(<[_]>::len).expect_err("refused");
        let config = error
            .downcast_ref::<atomos_config::error::Error>()
            .unwrap_or_else(|| panic!("{}", atomos_error::said(error.as_ref())));
        assert_eq!(config.entry().id, "value-refused", "{entry}");
        config.to_string()
    };
    let display = |name: &str| at.join(name).display().to_string();
    let shown = file.display();
    // Not there, named by its name: at the entry's name.
    assert_eq!(
        refused("gw01"),
        format!(
            "{shown}:6:11: machines.name: the machine \"gw01\" is described in no file that \
                 reads\n  expected: {gw}, a file this user can read\n  found:    nothing at \
                 {gw}\n  write the machine's file there -- a machine joins its project with a \
                 line here and a file of its own -- or name the file it is described in with \
                 the entry's `file`",
            gw = display("gw01.atomos.yaml")
        )
    );
    // Not to be read by this user.
    std::fs::write(at.join("gw01.atomos.yaml"), "").expect("written");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the file it just wrote to provoke a refusal"
    )]
    std::fs::set_permissions(
        at.join("gw01.atomos.yaml"),
        std::fs::Permissions::from_mode(0o000),
    )
    .expect("closed");
    let said = refused("gw01");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own file again"
    )]
    std::fs::set_permissions(
        at.join("gw01.atomos.yaml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .expect("opened");
    assert!(
        said.contains(&format!(
            "found:    {}, which this user may not read\n  give the user who runs atomos the \
                 right to read it",
            display("gw01.atomos.yaml")
        )),
        "{said}"
    );
    // No file, named by a `file` of its own: at its `file`.
    std::fs::create_dir(at.join("machines/nas.atomos.yaml")).expect("a directory");
    let said = refused("nas");
    assert!(
        said.starts_with(&format!(
            "{shown}:10:11: machines.file: the machine \"nas\" is described in no file that \
                 reads\n  expected: {}, a file this user can read\n  found:    {}, which did \
                 not read: ",
            display("machines/nas.atomos.yaml"),
            display("machines/nas.atomos.yaml")
        )) && said.ends_with(
            "\n  make the file readable where it is, or name another with the entry's `file`"
        ),
        "{said}"
    );
    // A router pair's one file, named by the pair's name: at its name.
    std::fs::remove_dir(at.join("machines/nas.atomos.yaml")).expect("removed");
    std::fs::write(at.join("machines/nas.atomos.yaml"), "").expect("written");
    let said = refused("edge");
    assert!(
        said.starts_with(&format!(
            "{shown}:11:11: machines.name: the router pair \"edge\" is described in no file \
                 that reads\n  expected: {edge}, a file this user can read\n  found:    nothing \
                 at {edge}\n",
            edge = display("edge.atomos.yaml")
        )),
        "{said}"
    );
}

/// Verifies: REQ-BUILD-696. Technique: state transition of a project's
/// judgement of what its machines need of each other -- not met, met,
/// asked again. Oracle: Q-464 and §14b: a judgement that is not met is
/// made again by whoever asks next, and one that is met holds for the
/// command, asked of nobody again.
#[test]
fn what_the_machines_need_is_judged_until_it_is_met_and_then_held() {
    let directory = tempfile::tempdir().expect("a directory");
    let project = super::resolution(&described(directory.path(), 2))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
    let mut judged = Vec::new();
    let mut asked = |answer: Result<(), &'static str>| {
        project
            .met(|machines| {
                judged.push(machines.len());
                Ok(answer)
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
    };
    assert_eq!(
        asked(Err("a need nobody meets")),
        Err("a need nobody meets")
    );
    assert_eq!(asked(Ok(())), Ok(()));
    assert_eq!(asked(Err("asked of nobody")), Ok(()));
    assert_eq!(judged, [2, 2]);
}

/// Verifies: REQ-BUILD-696, REQ-BUILD-774. Technique: concurrency -- the
/// machines of a project built at once, each asking on a thread of its own
/// at the same moment. Oracle: Q-464 and simpler-r34-4: what the machines
/// need is judged once for the command, however many of its threads ask,
/// and each of them is told it is met.
#[test]
fn the_machines_built_at_once_judge_what_they_need_once() {
    const THREADS: usize = 8;
    let directory = tempfile::tempdir().expect("a directory");
    let project = super::resolution(&described(directory.path(), 3))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
    let judged = std::sync::atomic::AtomicUsize::new(0);
    let together = std::sync::Barrier::new(THREADS);
    let verdicts: Vec<Result<(), &'static str>> = std::thread::scope(|scope| {
        let askers: Vec<_> = (0..THREADS)
            .map(|_| {
                scope.spawn(|| {
                    together.wait();
                    project
                        .met(|machines| {
                            judged.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            assert_eq!(machines.len(), 3, "every machine judged");
                            Ok(Ok(()))
                        })
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
                })
            })
            .collect();
        askers
            .into_iter()
            .map(|asker| asker.join().expect("an asker"))
            .collect()
    });
    assert_eq!(verdicts, vec![Ok(()); THREADS], "each told it is met");
    assert_eq!(
        judged.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "judged once for the command"
    );
}

/// A project of `count` machines, `m0` to `m<count - 1>`, each
/// described as itself, in `at`: its file.
fn described(at: &Path, count: usize) -> PathBuf {
    let project = at.join("atomos.project.yaml");
    let entries = (0..count)
        .map(|machine| format!("  - name: m{machine}\n    instances: one\n"))
        .collect::<Vec<_>>()
        .concat();
    std::fs::write(
        &project,
        format!("name: ordered\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n{entries}"),
    )
    .expect("a project");
    for machine in 0..count {
        std::fs::write(
            at.join(format!("m{machine}.atomos.yaml")),
            format!("description: machine {machine}\n"),
        )
        .expect("a machine");
    }
    atomos_config::recommended::write(at).expect("their choices written");
    project
}

/// Every machine of the project whose file is `project`, as
/// `atomos_config::project::assemble_every` assembles it from its files
/// read here: each machine's configuration as it says itself.
fn every_one_assembled(project: &Path) -> Vec<String> {
    let display = project.display().to_string();
    let empty = atomos_config::substitution::Scope {
        own: None,
        project: None,
    };
    let read = atomos_config::project::read_with(
        &display,
        &std::fs::read_to_string(project).expect("the project"),
        &empty,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let files = read
        .machines
        .iter()
        .map(|entry| {
            let file = project.with_file_name(entry.file()).display().to_string();
            let source = std::fs::read_to_string(&file).expect("the machine");
            let machine = atomos_config::project::image_with(&file, &source, &empty)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            (entry, file, machine)
        })
        .collect();
    atomos_config::project::assemble_every(&read, &display, files)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .into_iter()
        .map(|(_, _, config)| format!("{config:?}"))
        .collect()
}

proptest::proptest! {
    // Each case writes and reads a project of up to six machines twice;
    // 32 of them reach every order of three and many of six.
    #![proptest_config(atomos_testkit::properties::with_cases(32))]

    /// Verifies: REQ-BUILD-696. Technique: metamorphic property over
    /// generated projects of one to six machines and every order of
    /// asking for them by name. Oracle: assembly's own specification --
    /// each machine as `assemble_every` gives it for the same files --
    /// and the order the machines are asked in changes none of them.
    #[test]
    fn a_machine_asked_for_is_the_one_its_project_assembles_in_whatever_order(
        (count, order) in (1usize..=6).prop_flat_map(|count| {
            (
                proptest::strategy::Just(count),
                proptest::strategy::Just((0..count).collect::<Vec<_>>()).prop_shuffle(),
            )
        })
    ) {
        let directory = tempfile::tempdir().expect("a directory");
        let file = described(directory.path(), count);
        let expected = every_one_assembled(&file);
        let project = super::resolution(&file)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        for &machine in &order {
            let asked = project
                .machine(&format!("m{machine}"))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
            proptest::prop_assert_eq!(&format!("{:?}", *asked.machine.config), &expected[machine]);
        }
    }
}

/// Verifies: REQ-BUILD-734. Technique: partition -- a machine of a
/// project whose secrets no vault beside the project holds, the project
/// listing no administrator yet (one that lists an owner is the vault
/// acceptance test's). Oracle: §14b -- the project's `command:` variable
/// runs once for the reading, whose check against the vault asks the
/// project as the reading read it; what it says makes the vault is the
/// project's as read, `atomos admin init` where it lists no
/// administrator (decision 0096).
#[test]
fn what_makes_a_vault_not_there_is_the_project_s_as_the_reading_read_it() {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let runs = at.join("runs");
    std::fs::create_dir(&runs).expect("made");
    let project = at.join("atomos.project.yaml");
    std::fs::write(
        &project,
        format!(
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  \
             - name: wan\n    internet: exposed\nmachines:\n  - name: gw\n    instances: \
             one\nvariables:\n  - name: stamp\n    command: [/usr/bin/mktemp, -p, {}]\n",
            runs.display()
        ),
    )
    .expect("a project");
    let file = at.join("gw.atomos.yaml");
    std::fs::write(
        &file,
        "networks:\n  - network: wan\n    pppoe:\n      username: ISP-user\n      password: \
         vault:pppoe-isp\nvault:\n  unlock: passphrase\n",
    )
    .expect("a machine");
    // Its choices first: what writes them reads the files without their
    // variables' values, which a `${name}` in them needs.
    atomos_config::recommended::write(&project).expect("its choices written");
    let mut yaml = std::fs::read_to_string(&file).expect("the machine");
    yaml.push_str("description: \"gw ${stamp}\"\n");
    std::fs::write(&file, yaml).expect("its description");
    let place = super::machine_of(&project, "gw");
    let route = atomos_output::Output::new(false).route("Read a machine of a project");
    let reading = Reading::on(&route);
    let (_, read) = checked(&place, &route, &reading).expect("it reads");
    let ran = std::fs::read_dir(&runs).expect("its runs").count();
    assert_eq!(
        ran, 0,
        "a reading that builds no image runs no command (R139-7)"
    );
    let expected = format!(
        "{0} lists no administrator yet: `atomos admin init {0} <your name> --mail <address>` \
         admits you as its first and makes the vault",
        project.display()
    );
    assert!(
        matches!(
            &read.secrets,
            super::Secrets::NoVault { names: 1, made_by, .. } if *made_by == expected
        ),
        "one secret named, no vault, and what makes it: {expected}"
    );
}
