// SPDX-License-Identifier: Apache-2.0

//! A machine's vault kept in the project's one vault (Q-489), from the
//! outside: the same on every computer, its compartment and witness, and a
//! build stopped before it writes anything where either is lost. Apart from
//! the rest of `atomos admin`'s tests so that each file stays within
//! CONTRIBUTING.md 5d rule 10's 3,000 lines.

use std::path::Path;

use atomos_secret::SecretBox;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_vault::project::Vault;

use crate::common::founding::founded;
use crate::common::{self, PHRASE, opened, run};
use crate::{built_to_its_init, built_to_its_init_as, vaulted_gw};

/// The identity of the machine gw's vault the project's vault in `at`
/// keeps in its compartment, opened with the administrator's key there.
fn kept_identity(at: &Path) -> atomos_vault::Identity {
    let key = opened(&common::administrator_key(at));
    let written = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    let body = Vault::open(&written, &key)
        .expect("it opens")
        .compartment(&atomos_vault::compartment::Compartment::machine("gw").expect("gw's"))
        .expect("gw's compartment");
    let text = |entry: &str| {
        std::str::from_utf8(body.get(entry).expect("held").expose_secret())
            .expect("text")
            .to_owned()
    };
    atomos_vault::Vault::open(
        &text("vault"),
        &SecretBox::new(Box::from(text("passphrase").as_str())),
    )
    .and_then(|vault| vault.identity())
    .expect("an identity")
}

/// [`built_to_its_init_as`] in `at` with the administrator key at `key`,
/// stopped before anything is written: before it reached the init program,
/// and the project's vault and gw's keys directory as they were. What it
/// said.
fn stopped_before_anything_is_written(at: &Path, key: &Path) -> String {
    let (vault, keys) = (
        at.join("atomos.project.vault"),
        at.join("atomos.project.keys/gw"),
    );
    let before = (std::fs::read(&vault).expect("the vault"), files_in(&keys));
    let said = built_to_its_init_as(at, key);
    assert!(!said.contains("atomos-init is not in"), "{said}");
    assert_eq!(
        (std::fs::read(&vault).expect("the vault"), files_in(&keys)),
        before,
        "nothing written: {said}"
    );
    said
}

/// The files in the directory `at`, by name, each with its bytes: what a
/// step that writes nothing leaves as it was.
fn files_in(at: &Path) -> Vec<(std::ffi::OsString, Vec<u8>)> {
    let mut files: Vec<_> = std::fs::read_dir(at)
        .expect("a directory")
        .map(|entry| {
            let entry = entry.expect("an entry");
            (
                entry.file_name(),
                std::fs::read(entry.path()).unwrap_or_default(),
            )
        })
        .collect();
    files.sort();
    files
}

#[test]
fn a_machine_s_vault_is_the_project_s_on_every_computer_and_a_lost_one_stops_the_build() {
    // Technique: state transition over the machine's compartment and its
    // witness (Q-489). Oracle: effectrepro's finding -- a machine is never
    // given a vault made anew in silence, which it would open neither its
    // pools nor its backups with.
    // Made: the first build keeps the machine's vault in the project's
    // vault, compartment machines/gw, and its witness beside the machine's
    // keys.
    let at = vaulted_gw("compartment-lost");
    founded(&at);
    let vault = at.join("atomos.project.vault");
    let said = built_to_its_init(&at);
    let keys = at.join("atomos.project.keys/gw");
    let witnessed = format!("machines/gw {}\n", kept_identity(&at));
    assert_eq!(
        std::fs::read_to_string(keys.join("vault.kept")).expect("its witness"),
        witnessed,
        "{said}"
    );
    let (ok, listed) = run(&at, &["vault", "list"], &[]);
    assert!(ok && listed.contains("machines/gw"), "{listed}");
    let kept = std::fs::read(&vault).expect("the project's vault");

    // Another computer, whose keys directory holds nothing of the machine's:
    // the same vault, from the project's -- nothing to bring, and the
    // project's vault not written.
    let elsewhere = at.join("elsewhere");
    moved(Name::path(&keys), Name::path(&elsewhere), Existing::Refused).expect("taken away");
    let said = built_to_its_init(&at);
    assert!(
        said.contains("atomos-init is not in") && !said.contains("keeps no compartment"),
        "{said}"
    );
    assert_eq!(
        std::fs::read(&vault).expect("the project's vault"),
        kept,
        "the machine's vault as the first build kept it: {said}"
    );
    assert_eq!(
        std::fs::read_to_string(keys.join("vault.kept")).expect("its witness"),
        witnessed,
        "witnessed there too, the same vault: {said}"
    );

    // A witness of another vault than the one the project's vault keeps --
    // a merge that kept another computer's: stopped before anything is
    // written.
    std::fs::write(
        keys.join("vault.kept"),
        format!("machines/gw {}\n", "0".repeat(64)),
    )
    .expect("another's");
    let said = stopped_before_anything_is_written(&at, &common::administrator_key(&at));
    assert!(
        said.contains(
            "the build stops before it writes anything: ./atomos.project.vault keeps in \
             machines/gw the vault whose identity is"
        ) && said.contains("says a build here kept another"),
        "{said}"
    );
    std::fs::write(keys.join("vault.kept"), &witnessed).expect("its own again");

    // The project's vault without the compartment -- as one put back to
    // before it, or a merge that lost it, would be -- while the witness says
    // a build kept it: stopped before anything is written -- the project's
    // vault and the machine's keys directory as they were -- and an
    // automatic build without an administrator's key as well, held by the
    // vault's names alone.
    let key = opened(&common::administrator_key(&at));
    let mut lost = Vault::open(&String::from_utf8(kept).expect("text"), &key).expect("it opens");
    lost.keep(
        &atomos_vault::compartment::Compartment::machine("gw").expect("a machine's"),
        &atomos_vault::compartment::Body::default(),
    )
    .expect("taken out");
    std::fs::write(&vault, lost.written().expect("written")).expect("lost");
    // Said by the paths as the build names them, from the project's
    // directory.
    let refused = "the build stops before it writes anything: ./atomos.project.vault keeps no \
                   compartment machines/gw, and ./atomos.project.keys/gw/vault.kept says a build \
                   here kept the machine's vault in it";
    for key in [
        common::administrator_key(&at),
        at.join("no-administrator-key"),
    ] {
        let said = stopped_before_anything_is_written(&at, &key);
        assert!(said.contains(refused), "{said}");
    }

    // Its way out, for a machine installed anew: the compartment and its
    // witness deleted, confirmed by the machine's name alone -- typed on a
    // terminal, which a run with its input piped has none of, or given to
    // `--yes` -- then the next build makes the machine's vault anew.
    for (arguments, refused) in [
        (
            &["vault", "delete", "machines/gw"][..],
            "deleting machines/gw is confirmed by typing gw on a terminal, or with --yes=gw",
        ),
        (
            &["--yes", "vault", "delete", "machines/gw"],
            "is confirmed by the machine's name, under --yes as well: --yes=gw",
        ),
        (
            &["--yes=fw", "vault", "delete", "machines/gw"],
            "--yes=fw names another machine than gw",
        ),
    ] {
        let (ok, said) = run(&at, arguments, &[PHRASE]);
        assert!(!ok && said.contains(refused), "{arguments:?}: {said}");
        assert!(keys.join("vault.kept").is_file(), "{said}");
    }
    let (ok, said) = run(
        &at,
        &["--yes=gw", "vault", "delete", "machines/gw"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    assert!(!keys.join("vault.kept").exists(), "{said}");
    let said = built_to_its_init(&at);
    assert!(said.contains("atomos-init is not in"), "{said}");
    assert!(keys.join("vault.kept").is_file(), "{said}");

    // A machine's vault left beside its keys, where an atomos before kept
    // it: refused before anything is written, never read (decision 0082).
    std::fs::write(keys.join("vault"), "atomos vault\n").expect("left");
    let said = stopped_before_anything_is_written(&at, &common::administrator_key(&at));
    assert!(
        said.contains(
            "./atomos.project.keys/gw/vault is the machine's own vault as an atomos before kept it"
        ),
        "{said}"
    );
}
