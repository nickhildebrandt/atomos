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

use common::run;

const PHRASE: &str = "a passphrase for a test";

/// A project of `machines`, each with nothing to build, whose first
/// administrator is ada, by `atomos admin init`.
fn administered_by_ada(machines: &[&str]) -> atomos_syscall_process::temporary::TemporaryDirectory {
    let at = atomos_testkit::directory!();
    let mut listed = String::new();
    for machine in machines {
        listed.push_str("  - name: ");
        listed.push_str(machine);
        listed.push_str("\n    instances: one\n");
    }
    std::fs::write(
        at.path().join("atomos.project.yaml"),
        format!(
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n\
             {listed}"
        ),
    )
    .expect("a project");
    for machine in machines {
        std::fs::write(
            at.path().join(format!("{machine}.atomos.yaml")),
            format!("# {machine}, with nothing to build\n"),
        )
        .expect("a machine");
    }
    let (ok, said) = run(
        at.path(),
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
    let at = administered_by_ada(&["gw"]);
    // A machine whose vault opens at boot, on a network nobody of the
    // project runs, named for its receiver, and the public half of the key
    // its project made for its receiver, which it is accepted by (decision
    // 0098).
    let project = at.path().join("atomos.project.yaml");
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
        at.path().join("gw.atomos.yaml"),
        "networks:\n  - network: lan\nvault:\n  unlock: passphrase\nupdates:\n  \
         reachable_from: [lan]\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(at.path()).expect("its choices written");
    std::fs::create_dir_all(at.path().join("atomos.project.keys")).expect("the project's keys");
    let (_, public) = atomos_cryptography::tls::Identity::generated().expect("a key");
    std::fs::write(
        at.path().join("atomos.project.keys/receiver-gw.pem"),
        public,
    )
    .expect("its receiver's key");
    let (ok, said) = run(
        at.path(),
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
        said.contains("keys/secure-boot-db.crt is not there, and a version is held to the db"),
        "{said}"
    );
    assert!(!said.contains("not reached"), "{said}");
}

#[test]
fn a_publication_is_of_one_machine_and_names_how_many_it_was_given() {
    // A project's directory names each of its machines: a version is
    // pushed to one, and nothing is asked before it says so.
    let at = administered_by_ada(&["gw", "nas"]);
    let (ok, said) = run(
        at.path(),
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
    let at = administered_by_ada(&["gw"]);
    std::fs::create_dir(at.path().join("images")).expect("a directory");
    std::fs::write(
        at.path().join("images/gw.img"),
        [0u8, 0xff, 0x51, 0x46, 0x49, 0xfb],
    )
    .expect("an image");
    let (ok, said) = run(
        at.path(),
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
