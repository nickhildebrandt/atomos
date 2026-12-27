// SPDX-License-Identifier: Apache-2.0

//! `atomos journal verify` through the binary: journald seals nothing and
//! atomos's own sealer is not built (roadmap M4.123), so the command says
//! of a machine that keeps its journal on a pool that it is not
//! tamper-evident, as the catalogue's `unbuilt-journal-sealing` says it, of
//! one that keeps it in memory that it lasts one boot, of a project that
//! keeps no project ledger yet that it has none to verify (decision 0349),
//! and exits with 3 -- no verdict either way (decision 0075).

#[expect(
    dead_code,
    reason = "a run and what it said: nothing else of the shared helpers"
)]
mod common;

use common::{Workspace, administrator_key, exited_as, says_whole};

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_machine_s_journal_is_said_not_tamper_evident_with_no_verdict() {
    let at = Workspace::new("journal-verify");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: 4\nnetworks:\n  \
         - name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  - name: gw\n    \
         instances: one\n  - name: db\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "target: vm\nnetworks:\n  - network: lab\n    address: 10.9.0.2\npools:\n  - name: \
         data\n    disks: 1\n    capacity: 8GiB\n    datasets:\n      - \
         name: srv\n        path: /srv\n",
    )
    .expect("a machine");
    std::fs::write(
        at.join("db.atomos.yaml"),
        "networks:\n  - network: lab\n    address: 10.9.0.3\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(&at).expect("its choices written");
    let key = administrator_key(&at);
    let (code, said) = exited_as(&at, &key, &["journal", "verify", "gw.atomos.yaml"], &[]);
    // What it says of a machine whose journal nothing seals yet.
    eprintln!("atomos journal verify gw.atomos.yaml, exited with {code:?}:\n{said}");
    assert_eq!(code, Some(3), "{said}");
    for shown in [
        "warning[unbuilt-journal-sealing]:",
        "the journal's seal is not built yet: journald seals nothing, and atomos's own sealer \
         is not built (M4.123)",
        "not tamper-evident: whoever becomes root on the machine can change or remove an entry \
         without a trace, and no copy of it is kept anywhere else",
        "keeps no project ledger yet, so nothing of it can be verified",
    ] {
        assert!(says_whole(&said, shown), "{shown} is not said:\n{said}");
    }
    // A machine by its file, and by its name in the project's directory,
    // as `atomos build` takes it.
    for db in ["db.atomos.yaml", "db"] {
        let (code, said) = exited_as(&at, &key, &["journal", "verify", db], &[]);
        eprintln!("atomos journal verify {db}, exited with {code:?}:\n{said}");
        assert_eq!(code, Some(3), "{db}: {said}");
        assert!(
            says_whole(
                &said,
                "the journal of db is kept in memory and lasts one boot: it is not sealed, so \
                 nothing about it can be verified"
            ),
            "{db}: {said}"
        );
    }
}
