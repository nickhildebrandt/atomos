// SPDX-License-Identifier: Apache-2.0

//! `atomos publish` as a person runs it (decision 0098): what it holds a
//! publication to before it reaches any machine. What it does with a
//! machine is the command's own tests' (`publish::tests`, a machine in
//! memory) and stage 3's (`qemu/pushed.rs`, a machine in QEMU).

#[expect(
    dead_code,
    reason = "a project and its administrator alone: this target builds nothing"
)]
mod common;

use common::{Workspace, run};

const PHRASE: &str = "a passphrase for a test";

/// A project of `machines`, each with nothing to build, whose first
/// administrator is ada, by `atomos admin init`.
fn administered_by_ada(name: &str, machines: &[&str]) -> Workspace {
    let at = Workspace::new(&format!("publish-{name}"));
    let mut listed = String::new();
    for machine in machines {
        listed.push_str("  - name: ");
        listed.push_str(machine);
        listed.push_str("\n    instances: one\n");
    }
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!(
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n\
             {listed}"
        ),
    )
    .expect("a project");
    for machine in machines {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            format!("# {machine}, with nothing to build\n"),
        )
        .expect("a machine");
    }
    // The record a build of gw wrote beside gw.efi, which the tests name as
    // the version built already: its project is read with the values that
    // build had, here none (R139-7, the coordinator's ruling 1 of
    // 2026-12-31 on the review's decision 2).
    std::fs::write(
        at.join("gw.manifest.json"),
        "{\"built\": \"2026-12-31T12:00:00Z\", \"variables\": []}\n",
    )
    .expect("the record of gw's build");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    at
}

#[test]
fn a_publication_is_held_to_the_db_certificate_before_the_machine_is_reached() {
    // The key asked for and admitted, and then the keys named: without the
    // certificate the machine's firmware enrols, no UKI is signed for it,
    // and nothing is asked of the machine -- port 9 of the loopback, where
    // nothing answers, is never tried.
    let at = administered_by_ada("held", &["gw"]);
    // A machine whose vault opens at boot, on a network nobody of the
    // project runs, named for its receiver, and the public half of the key
    // its project made for its receiver, which it is accepted by (decision
    // 0098).
    let project = at.join("atomos.project.yaml");
    let text = std::fs::read_to_string(&project).expect("the project");
    std::fs::write(
        &project,
        text.replacen(
            "machines:\n",
            "networks:\n  - name: lan\n    internet: none\nmachines:\n",
            1,
        ),
    )
    .expect("a network");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: lan\nvault:\n  unlock: passphrase\nupdates:\n  \
         reachable_from: [lan]\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(&at).expect("its choices written");
    std::fs::create_dir_all(at.join("atomos.project.keys")).expect("the project's keys");
    let (_, public) = atomos_cryptography::tls::Identity::generated().expect("a key");
    std::fs::write(at.join("atomos.project.keys/receiver-gw.pem"), public)
        .expect("its receiver's key");
    let (ok, said) = run(
        &at,
        &[
            "publish",
            "gw.atomos.yaml",
            "--image",
            "gw.efi",
            "--at",
            "127.0.0.1",
            "--port",
            "9",
            "--keys",
            "keys",
        ],
        &[PHRASE],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains(
            "atomos.project.keys/secure-boot-db.crt is not there, and a version is held to the db"
        ),
        "{said}"
    );
    assert!(!said.contains("not reached"), "{said}");
}

/// Verifies: REQ-CONFIG-712. Technique: scenario. Oracle: specification.
///
/// Three machines, the file of one refused, the publication of one told
/// nothing of it (R82-12): the reading goes on and says the refusal whole,
/// and the publication is held where it would be with every file sound --
/// at the db certificate -- never at the other machine's file.
#[test]
fn a_publication_of_a_machine_told_nothing_of_a_refused_file_goes_on_and_says_it() {
    let at = administered_by_ada("beside", &["gw", "nas", "desk"]);
    let project = at.join("atomos.project.yaml");
    let text = std::fs::read_to_string(&project).expect("the project");
    std::fs::write(
        &project,
        text.replacen(
            "machines:\n",
            "networks:\n  - name: lan\n    internet: none\nmachines:\n",
            1,
        ),
    )
    .expect("a network");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: lan\nvault:\n  unlock: passphrase\nupdates:\n  \
         reachable_from: [lan]\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(&at).expect("its choices written");
    let nas = at.join("nas.atomos.yaml");
    let text = std::fs::read_to_string(&nas).expect("the nas");
    std::fs::write(&nas, format!("{text}colour: blue\n")).expect("a key no machine has");
    std::fs::create_dir_all(at.join("atomos.project.keys")).expect("the project's keys");
    let (_, public) = atomos_cryptography::tls::Identity::generated().expect("a key");
    std::fs::write(at.join("atomos.project.keys/receiver-gw.pem"), public)
        .expect("its receiver's key");
    let (ok, said) = run(
        &at,
        &[
            "publish",
            "gw.atomos.yaml",
            "--image",
            "gw.efi",
            "--at",
            "127.0.0.1",
            "--port",
            "9",
            "--keys",
            "keys",
        ],
        &[PHRASE],
    );
    assert!(!ok, "{said}");
    let warned: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("warning[another-machine-refused]"))
        .collect();
    // Once, though the publication reads gw twice: for the key it is taken
    // by, and as it pushes.
    assert_eq!(warned.len(), 2, "{said}");
    assert!(
        warned[0].contains("the file of nas is refused, and gw is told nothing it says"),
        "{said}"
    );
    assert!(
        warned[1].contains("the file of nas beyond what it tells the others"),
        "{said}"
    );
    assert!(said.contains("colour"), "{said}");
    assert!(
        said.contains("keys/secure-boot-db.crt is not there, and a version is held to the db"),
        "{said}"
    );
}

/// Verifies: REQ-CONFIG-713. Technique: scenario. Oracle: specification.
///
/// Three machines, the file of one on a network the published machine
/// provides refused (R82-12, R89-5): the publication stops before anything
/// is asked of the machine, naming the fact it is told -- the machines on
/// its network -- and whose file says it, and saying the refusal.
#[test]
fn a_publication_of_a_machine_told_a_fact_of_a_refused_file_stops_naming_it() {
    let at = administered_by_ada("told", &["gw", "nas", "desk"]);
    let project = at.join("atomos.project.yaml");
    let text = std::fs::read_to_string(&project).expect("the project");
    std::fs::write(
        &project,
        text.replacen(
            "machines:\n",
            "networks:\n  - name: lan\n    range: 10.7.0.0/24\n    internet: none\nmachines:\n",
            1,
        ),
    )
    .expect("a network");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n\
         updates:\n  reachable_from: [lan]\n",
    )
    .expect("a provider");
    std::fs::write(at.join("nas.atomos.yaml"), "networks:\n  - network: lan\n")
        .expect("a machine on its network");
    atomos_config::recommended::write(&at).expect("its choices written");
    let nas = at.join("nas.atomos.yaml");
    let text = std::fs::read_to_string(&nas).expect("the nas");
    std::fs::write(&nas, format!("{text}colour: blue\n")).expect("a key no machine has");
    let (ok, said) = run(
        &at,
        &[
            "publish",
            "gw.atomos.yaml",
            "--image",
            "gw.efi",
            "--at",
            "127.0.0.1",
            "--port",
            "9",
            "--keys",
            "keys",
        ],
        &[PHRASE],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains(
            "gw is told the machines on the network \"lan\" it provides -- their names, \
             addresses and openings there, which nas's file says, and nas's file is refused"
        ),
        "{said}"
    );
    assert!(said.contains("colour"), "{said}");
    assert!(!said.contains("warning[another-machine-refused]"), "{said}");
    assert!(!said.contains("secure-boot-db.crt"), "{said}");
}

#[test]
fn a_publication_is_of_one_machine_and_names_how_many_it_was_given() {
    // A project's directory names each of its machines: a version is
    // pushed to one, and nothing is asked before it says so.
    let at = administered_by_ada("many", &["gw", "nas"]);
    let (ok, said) = run(
        &at,
        &["publish", ".", "--image", "gw.efi", "--at", "gw"],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("a version is published to one machine, and this names 2: name the machine"),
        "{said}"
    );
}

#[test]
fn a_publication_is_of_a_machine_of_a_project_and_never_of_an_image_alone() {
    // An image built already names no machine to push it to, given as one
    // or to be built here.
    let at = administered_by_ada("image", &["gw"]);
    std::fs::create_dir(at.join("images")).expect("a directory");
    std::fs::write(
        at.join("images/gw.img"),
        [0u8, 0xff, 0x51, 0x46, 0x49, 0xfb],
    )
    .expect("an image");
    let (ok, said) = run(
        &at,
        &[
            "publish",
            "images/gw.img",
            "--image",
            "gw.efi",
            "--at",
            "gw",
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("a version is published to a machine of a project: name the machine's file"),
        "{said}"
    );
    // And to be built here, with its settings: the same refusal.
    let (ok, said) = run(
        &at,
        &[
            "publish",
            "images/gw.img",
            "--settings",
            "gw.settings.yaml",
            "--at",
            "gw",
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("a version is published to a machine of a project: name the machine's file"),
        "built here: {said}"
    );
}
