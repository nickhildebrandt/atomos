// SPDX-License-Identifier: Apache-2.0

//! The tests of reading a project: its files located, checked, said and
//! derived into claims, its secrets and its edits' journal -- set apart
//! from the module they test for its length alone.

#![cfg(test)]

use std::path::{Path, PathBuf};

use atomos_config::warnings::{self, Said, Warning};

use super::{
    Absent, Place, READ, Reading, assembled, backing_up, checked, hand_written, linking,
    named_by_its_file, places, project_cache, project_read, read_off, restoring, warned,
};

#[test]
fn a_matrix_a_cell_of_lacks_its_claim_is_refused_of_the_configuration_s_file() {
    // Technique: error guessing -- the one claim of a router's C1
    // firewall cell taken away. Oracle: Q-494, a required cell nothing
    // accounts for is atomos's own fault, refused naming the file and
    // the cell; with the claim, the matrix reads.
    let project = "name: home\ndomain: home.arpa\nsites:\n  - name: berlin\n    timezone: \
                       Europe/Berlin\n    people: 4\nnetworks:\n  - name: lan\n    range: \
                       10.0.1.0/24\n    vlan: 11\nmachines:\n  - name: gw\n    instances: one\n";
    let router = "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: \
                      passphrase\n";
    let config = atomos_config::recommended::machine(project, "gw", router).expect("it reads");
    let claims = atomos_config::expectations::derive(&config);
    assert!(read_off("gw.atomos.yaml", &config, &claims).is_ok());
    let lacking: Vec<_> = claims
        .into_iter()
        .filter(|claim| claim.id != "networks:peers_counted/lan")
        .collect();
    let refused = read_off("gw.atomos.yaml", &config, &lacking).expect_err("refused");
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.starts_with("gw.atomos.yaml: the protection matrix's cell C1 lan")
            && said.contains("networks:peers_counted/lan"),
        "{said}"
    );
}

/// The journal of one write, `id`, under `key`, in `directory`: the
/// project's file there given `after` where it holds `before`, its new
/// text written beside it.
fn journal_of(
    key: &atomos_config::edit::JournalKey,
    (directory, id): (&Path, &str),
    (before, after): (&str, &str),
) {
    let project = directory.join("atomos.project.yaml");
    let staged = format!(".atomos-edit.{id}.joined.atomos.project.yaml");
    std::fs::write(directory.join(&staged), after).expect("written");
    let digest = |text: &str| hex::encode(atomos_cryptography::digest::sha256(text.as_bytes()));
    let text = format!(
        "atomos-edit-journal\n{} {} {} {}\n",
        hex::encode(project.as_os_str().as_encoded_bytes()),
        hex::encode(&staged),
        digest(before),
        digest(after),
    );
    let journal = atomos_config::edit::Journal::read(Path::new("journal"), text.as_bytes())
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
    let key = atomos_config::edit::Keyring::of_user()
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
    let planted = atomos_config::edit::JournalKey::generated().expect("another key");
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
    assert_eq!(project_cache(&place).expect("no project to read"), None);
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
             b\n    instances: one\n    file: machines/b.atomos.yaml\nproprietary: \
             true\nretention:\n  security_evidence: 90d\nvariables:\n  - name: edition\n    value: one\n  - name: shared\n    value: \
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
    let assembled = super::resolution(&at.join("atomos.project.yaml"))
        .and_then(|resolution| resolution.assembled())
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
             instances: pair\nproprietary: true\nretention:\n  security_evidence: \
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
    (value, sha256): (serde_json::Value, Option<String>),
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
    let recorded = super::resolution(&project)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
        .recorded();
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
                (serde_json::json!("one"), None)
            ),
            recorded_as(
                "machines/b.atomos.yaml",
                "version",
                "the file VERSION",
                (
                    serde_json::Value::Null,
                    Some(hex::encode(atomos_cryptography::digest::sha256(b"b's own")))
                )
            ),
            recorded_as(
                "gw.atomos.yaml",
                "serial",
                &format!("/usr/bin/mktemp -p {}", runs.display()),
                (serde_json::json!(ran[0]), None)
            ),
        ]
    );
}

/// Verifies: REQ-BUILD-708. Technique: fault injection -- a reading
/// that dropped what it resolved would leave the build's check of what
/// the machines need of each other (Q-464) nothing to judge, and the
/// check meets everything without one. Oracle: §14b and Q-464 -- the
/// machine of a project, read as a build reads it, keeps the one
/// resolution of every file of its project, and it names every machine
/// of it, the one read and the other.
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
    let place = Place::Machine {
        project,
        name: "a".to_owned(),
        file: at.join("a.atomos.yaml"),
    };
    let route = atomos_output::Output::new(false).route("Read a machine of a project");
    let reading = Reading::on(&route);
    let (_, read) = checked(&place, &route, &reading)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
    let resolution = read.resolution.expect("the project's resolution kept");
    let machines: Vec<String> = resolution
        .every()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
        .into_iter()
        .map(|(name, _)| name)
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
        (serde_json::json!("one"), None),
    );
    let version = recorded_as(
        "machines/b.atomos.yaml",
        "version",
        "the file VERSION",
        (serde_json::Value::Null, Some("0a".repeat(32))),
    );
    let taken = super::Taken {
        project: project.clone(),
        variables: vec![edition.clone(), version.clone()],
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
    let machine = |project: PathBuf| Place::Machine {
        project,
        name: "gw".to_owned(),
        file: PathBuf::from("gw.atomos.yaml"),
    };
    // Its file through a link, and its name as the file says it.
    assert_eq!(
        project_cache(&machine(real.join("linked/atomos.project.yaml"))).expect("read"),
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
    assert!(project_cache(&machine(gone)).is_err());
    // And a path that is none stays as it is.
    assert_eq!(super::project_named(Path::new("")), PathBuf::new());
}

#[test]
fn each_finding_is_said_once_by_its_entry_or_as_acknowledged() {
    // Every finding a command raised is said, by its entry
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
    let machine = Place::Machine {
        project: PathBuf::from("office/atomos.project.yaml"),
        name: "gw01".to_owned(),
        file: PathBuf::from("office/gw01.atomos.yaml"),
    };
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
                (serde_json::json!("east"), None)
            ),
            recorded_as(
                "kiosk.atomos.yaml",
                "seat",
                "the file SEAT",
                (
                    serde_json::Value::Null,
                    Some(hex::encode(atomos_cryptography::digest::sha256(b"front")))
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
    // A device that holds no configuration is an image as well, beside a
    // project or not: the null device's nothing is no text.
    let device = at.join("disk");
    std::os::unix::fs::symlink("/dev/null", &device).expect("linked");
    let booted = places(Some(&device)).expect("a device beside a project");
    assert!(matches!(booted.as_slice(), [Place::File(file)] if *file == device));
    // A file of no project that is not there is said unread.
    let gone = at.join("elsewhere").join("gone.img");
    let unread = places(Some(&gone)).map_err(|error| atomos_error::said(error.as_ref()));
    assert!(
        unread
            .as_ref()
            .is_err_and(|error| error.starts_with(&format!("cannot read {}", gone.display()))),
        "{unread:?}"
    );
}

/// A directory named is a project only where it holds the
/// project's file (Q-223). Technique: boundary -- a directory with
/// nothing in it. Oracle: the refusal names the directory and the file
/// it lacks, and the command that makes one.
#[test]
fn a_directory_without_a_project_file_is_no_project() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-no-project-")
        .tempdir()
        .expect("a directory of the test's own");
    let refused = places(Some(temporary.path()))
        .map_err(|error| atomos_error::said(error.as_ref()))
        .expect_err("no project");
    assert_eq!(
        refused,
        format!(
            "{} holds no atomos.project.yaml: a project is a directory with one; `atomos \
                 init` makes one",
            temporary.path().display()
        )
    );
}

/// A machine is named by its project's entry (Q-223), and
/// atomos's own file is read alone, as a project of nothing else.
/// Technique: partition -- a name the project has no entry for; a file
/// alone that does not read. Oracle: the refusal names the project and
/// the name; the schema's refusal of a field it does not know.
#[test]
fn a_machine_the_project_does_not_name_and_a_file_alone_that_does_not_read_are_refused() {
    let (_directory, project) = linked_project("unnamed");
    let unnamed = assembled(&project, "gw-munich")
        .map(|_| ())
        .map_err(|error| atomos_error::said(error.as_ref()))
        .expect_err("no such machine");
    assert_eq!(
        unnamed,
        format!("{} has no machine called \"gw-munich\"", project.display())
    );

    let temporary = tempfile::Builder::new()
        .prefix("atomos-own-file-unread-")
        .tempdir()
        .expect("a directory of the test's own");
    let file = temporary.path().join("prober.atomos.yaml");
    std::fs::write(&file, "target: vm\nunknown: 1\n").expect("a configuration");
    let route = atomos_output::Output::new(false).route("Read atomos's own file");
    let reading = Reading::on(&route);
    let refused = checked(&Place::File(file), &route, &reading)
        .map(|_| ())
        .expect_err("a field the schema does not know");
    let said = atomos_error::said(refused.as_ref());
    assert!(said.contains("unknown field `unknown`"), "{said}");
}

/// The project's CA root a machine trusts is the one
/// certificate the build wrote, read from the first keys directory that
/// holds it (`trusting`). Technique: partition of what is at the file --
/// something that cannot be read as text, text that is no certificate,
/// one certificate -- and of the directories, the first without it.
/// Oracle: the refusals name the file; the root bound is the file's text.
#[test]
fn the_root_a_machine_trusts_is_the_one_certificate_beside_it_or_refused() {
    let (directory, project) = linked_project("trusting");
    let (mut config, _) = assembled(&project, "gw-berlin").expect("assembled");
    config.trust = Some(atomos_config::project::Trust {
        for_clocks: Vec::new(),
        for_telemetry: true,
        entered: atomos_config::error::Location { line: 1, column: 1 },
        root: None,
    });
    let (empty, keys) = (
        directory.path().join("empty"),
        directory.path().join("keys"),
    );
    std::fs::create_dir_all(&empty).expect("a directory without the root");
    let file = keys.join("ca-root.crt");
    std::fs::create_dir_all(&file).expect("a directory where the root goes");
    let said = |config: &mut atomos_config::schema::Config| {
        atomos_error::said(
            super::trusting(config, &[&empty, &keys])
                .expect_err("refused")
                .as_ref(),
        )
    };
    let unread = said(&mut config);
    assert!(
        unread.starts_with(&format!("reading {}: ", file.display())),
        "{unread}"
    );
    std::fs::remove_dir(&file).expect("removed");
    std::fs::write(&file, "no certificate\n").expect("written");
    assert_eq!(
        said(&mut config),
        format!(
            "{} is not the one certificate the build writes of the project's CA root: \
                 `atomos key rotate ca-root` makes the root anew and writes it there",
            file.display()
        )
    );
    // One block, which OpenSSL reads as no certificate: refused the same,
    // OpenSSL's word under it.
    std::fs::write(
        &file,
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    )
    .expect("written");
    let unread = said(&mut config);
    assert!(
        unread.starts_with(&format!(
            "{} is not the one certificate the build writes of the project's CA root: \
                 `atomos key rotate ca-root` makes the root anew and writes it there: ",
            file.display()
        )),
        "{unread}"
    );
    let root = atomos_pki::authority::Root::made(
        "office",
        "office.example.com",
        std::time::SystemTime::now(),
    )
    .expect("a root")
    .certificate()
    .expect("its certificate");
    std::fs::write(&file, &root).expect("written");
    // A root made now ends in ten years: nothing said of its end.
    assert_eq!(
        super::trusting(&mut config, &[&empty, &keys]).expect("one certificate"),
        []
    );
    assert_eq!(
        config
            .trust
            .as_ref()
            .and_then(|trust| trust.root.as_deref()),
        Some(root.as_str())
    );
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
        let (mut config, _) = assembled(&project, "gw-berlin").expect("assembled");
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
        let (mut config, _) = assembled(&project, "gw-berlin").expect("assembled");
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

#[test]
fn a_restore_order_beside_the_machine_s_keys_is_carried_and_one_that_cannot_be_refused() {
    let (_directory, project) = backed_up_project();
    let keys = project.with_file_name("files-keys");
    std::fs::create_dir_all(&keys).expect("a keys directory");
    let order = keys.join("restore.order");
    let restored = |name: &str| {
        let (mut config, _) = assembled(&project, name).expect("assembled");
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
    // The hub: no hub backs it up, so nothing restores it.
    std::fs::write(&order, "restore data 20261215T103000Z newest\n").expect("written");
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
        let (mut config, _) = assembled(&project, name).expect("assembled");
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
    let (mut config, _) = assembled(&project, "files").expect("assembled");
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
    let sent = backed("files").expect("read").expect("pulled");
    assert_eq!(sent.signer.as_deref(), Some(key));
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
    let (mut config, _) = assembled(&project, "files").expect("assembled");
    config.backup = None;
    backing_up("files", &mut config, &[&keys], Absent::Refused).expect("nothing to read");
    // And a place that cannot be read is said, not passed over.
    std::fs::remove_file(keys.join("backup-pull-keeper.pub")).expect("removed");
    std::fs::create_dir(keys.join("backup-pull-keeper.pub")).expect("a folder");
    let said = format!("{:#}", backed("files").expect_err("unread"));
    assert!(said.starts_with("reading "), "{said}");
}

/// Verifies: CLI-022. Technique: partition of what a scope names -- a
/// project's directory, a directory with none, the project's file, a
/// machine's file. Oracle: specification (the one resolver every
/// command that takes a project as scope reads it by).
#[test]
fn a_scope_names_a_project_by_its_directory_or_file_and_hands_back_anything_else() {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let project = at.join("atomos.project.yaml");
    std::fs::write(&project, "name: p\n").expect("written");
    let machine = at.join("gw.atomos.yaml");
    std::fs::write(&machine, "keyboard: us\n").expect("written");
    let empty = at.join("empty");
    std::fs::create_dir(&empty).expect("made");
    assert_eq!(
        super::scoped(Some(at)).expect("read").ok(),
        Some(project.clone())
    );
    assert_eq!(
        super::scoped(Some(&project)).expect("read").ok(),
        Some(project)
    );
    assert_eq!(
        super::scoped(Some(&machine)).expect("read").err(),
        Some(machine.as_path())
    );
    let said = format!("{:#}", super::scoped(Some(&empty)).expect_err("none there"));
    assert!(said.ends_with("holds no atomos.project.yaml: a project is a directory with one; `atomos init` makes one"), "{said}");
}
