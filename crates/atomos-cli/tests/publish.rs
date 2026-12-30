// SPDX-License-Identifier: Apache-2.0

//! `atomos publish` as a person runs it (decision 0098): what it holds a
//! publication to before it reaches any machine. What it does with a
//! machine is the command's own tests' (`publish::tests`, a machine in
//! memory) and stage 3's (`qemu/pushed.rs`, a machine in QEMU). And
//! `atomos machine forfeit`, which asks the same receiver as its owner
//! (decision 0033 as amended 2026-12-28), as far as the machine.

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
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    at
}

/// The machine `gw` of the project at `at` given a receiver: its vault
/// opens at boot, on a network nobody of the project runs, named for its
/// receiver, and the public half of the key its project made for its
/// receiver, which it is accepted by (decision 0098).
fn with_a_receiver(at: &Workspace) {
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
    atomos_config::recommended::write(at).expect("its choices written");
    std::fs::create_dir_all(at.join("atomos.project.keys")).expect("the project's keys");
    let (_, public) = atomos_cryptography::tls::Identity::generated().expect("a key");
    std::fs::write(at.join("atomos.project.keys/receiver-gw.pem"), public)
        .expect("its receiver's key");
}

#[test]
fn a_publication_is_held_to_the_db_certificate_before_the_machine_is_reached() {
    // The key asked for and admitted, and then the keys named: without the
    // certificate the machine's firmware enrols, no UKI is signed for it,
    // and nothing is asked of the machine -- port 9 of the loopback, where
    // nothing answers, is never tried.
    let at = administered_by_ada("held", &["gw"]);
    with_a_receiver(&at);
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

/// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-348.
/// Technique: state transition over the act up to the machine: the
/// project read, the administrator's key asked for and held to `full`, the
/// machine's receiver taken by the key its project made for it, and a
/// machine that takes the connection and closes it before it answers.
/// Oracle: specification: the act asks the machine through its receiver,
/// for the device vault's principal, before anything is confirmed, and a
/// machine that does not answer is said by its name, the principal and the
/// place it was reached at.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_device_vault_is_forfeited_through_its_machine_s_receiver_which_must_answer() {
    let at = administered_by_ada("forfeit", &["gw"]);
    with_a_receiver(&at);
    // A machine on the loopback that takes the connection and ends it.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bound");
    let port = listener.local_addr().expect("its address").port();
    let machine = std::thread::spawn(move || drop(listener.accept()));
    let (ok, said) = run(
        &at,
        &[
            "machine",
            "forfeit",
            "gw",
            "--at",
            "127.0.0.1",
            "--port",
            &port.to_string(),
        ],
        &[PHRASE],
    );
    machine.join().expect("the machine");
    assert!(!ok, "{said}");
    assert!(
        said.contains(&format!(
            "gw took the connection for vault:gw at 127.0.0.1, port {port}, and closed it \
             before it answered"
        )),
        "{said}"
    );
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
    // An image built already names no machine to push it to.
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
}
