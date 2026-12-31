// SPDX-License-Identifier: Apache-2.0

//! Every command a claim asks the machine to run is a program the machine
//! has, by the name it has it under: one the daemon cannot start is a claim
//! that fails on every machine, its own fault and not the machine's -- or,
//! asked to fail, one that passes for the wrong reason.

mod common;

use std::collections::BTreeSet;

use atomos_config::expectations::{Check, derive};

use common::configurations;

/// The programs a claim may run, each with the Debian package that installs
/// it where every atomos image or the module that asks it has it. A list that
/// names only what is asked: one nothing asks any more comes off it.
const PROGRAMS: &[(&str, &str)] = &[
    // The test daemon, by its path: its `manager-out-of-reach`, what
    // `hardening:manager_out_of_reach` runs (decision 0327). No package of
    // Debian's: every image a claim is asked of carries it in atomos's test
    // layer.
    (atomos_config::expectations::reading::TESTD, "atomos-testd"),
    // The pools' program, by its path: a pool's reservations and properties
    // read back through ZFS's library (`storage:reserved`,
    // `storage:properties`). No package of Debian's: every image with a
    // pool carries it.
    (atomos_config::schema::storage::CHECKER, "atomos-pools"),
    // The keyring, by its path: its `shut`, whether the TPM refuses the
    // vault's seal once the moment is over (`vault:seal_shut/tpm`, roadmap
    // M4.60). No package of Debian's: every image whose vault opens at boot
    // carries it, as the keyring module installs it.
    (atomos_config::schema::vault::PROGRAM, "atomos-keyring"),
    // The trust claims, by its path as the instance's root's are: Debian's
    // `ca-certificates`, which the trust module installs, depends on it.
    ("/usr/bin/openssl", "openssl"),
    // The updater, by its path: its `held-back`, what `updates:unheld` runs
    // (decision 0067 as amended 2026-12-30). Every machine the claim is
    // made of takes its updates, and carries it.
    (atomos_config::schema::update::PROGRAM, "atomos-update"),
    // The root's claims (decision 0061): Debian's essential shell, whose
    // `printf '%b'` writes a salt's bytes, NUL among them.
    ("bash", "bash"),
    ("busctl", "systemd"),
    ("cat", "coreutils"),
    // The command line's formats in run0's session, each its own program
    // (`system:locale/command_line/dates` and `/numbers`, and `/messages`
    // by `ls`).
    ("date", "coreutils"),
    ("dig", "bind9-dnsutils"),
    ("env", "coreutils"),
    ("find", "findutils"),
    ("findmnt", "util-linux"),
    ("getent", "libc-bin"),
    ("grep", "grep"),
    ("hostnamectl", "systemd"),
    ("iw", "iw"),
    ("journalctl", "systemd"),
    ("locale", "libc-bin"),
    ("ls", "coreutils"),
    ("man", "man-db"),
    ("nft", "nftables"),
    ("nmcli", "network-manager"),
    ("ping", "iputils-ping"),
    // PipeWire's configuration, every drop-in merged as the server merges
    // them (`media:sound/clock/*`): Debian's `pipewire` depends on it.
    ("pw-config", "pipewire-bin"),
    ("printf", "coreutils"),
    // A command run in run0's session, as root asks for it: the command
    // line's locale (`system:locale/command_line/*`, decision 0413 point 6).
    ("run0", "systemd"),
    // A command run as another, to be refused as that other is.
    ("setpriv", "util-linux"),
    ("runuser", "util-linux"),
    ("sh", "dash"),
    // A binary held to the release it was built from (decision 0148), and
    // the firmware's record (`base:firmware`, roadmap M24.15), checked file
    // by file as `sha256sum` wrote it.
    ("sha256sum", "coreutils"),
    ("systemctl", "systemd"),
    // A helper laid under the walls a manifest compiles to, in a unit of its
    // own (`hardening:confined_helpers/*`).
    ("systemd-run", "systemd"),
    ("test", "coreutils"),
    ("timeout", "coreutils"),
    ("udevadm", "udev"),
    // Unbound's configuration, as the resolver itself reads it.
    ("unbound-checkconf", "unbound"),
    ("unshare", "util-linux"),
    // systemd's own Varlink client, which calls a service on its socket as
    // any other client does (`power:answers`).
    ("varlinkctl", "systemd"),
    // A pool's layout, asked of OpenZFS's vdev properties. No package of
    // Debian's: every image with a pool carries the OpenZFS the `zfs`
    // module builds (decision 0054).
    ("zpool", "openzfs"),
];

#[test]
fn every_command_a_claim_asks_names_a_program_the_machine_has() {
    let known: BTreeSet<&str> = PROGRAMS.iter().map(|(program, _)| *program).collect();
    let mut asked = BTreeSet::new();
    let mut strangers = BTreeSet::new();
    for (from, config) in configurations() {
        for claim in derive(&config) {
            // The claim a wait for a unit's start holds back is asked all
            // the same, once the wait is over.
            let mut check = &claim.check;
            while let Check::OnceStarted { claim: inside, .. } = check {
                check = inside;
            }
            let (Check::CommandOutputContains { argv, .. }
            | Check::CommandOutputExcludes { argv, .. }
            | Check::CommandSucceeds { argv }
            | Check::CommandRefused { argv, .. }) = check
            else {
                continue;
            };
            let program = argv.first().map_or("", String::as_str);
            // And what `timeout` bounds, which is a program as much -- one of
            // the claims' own, by its name; an operator's test runs its own
            // by its path (Q-254) -- the word after its duration, past the
            // options before it, which the claims write as `--option=value`.
            let bounded = (program == "timeout")
                .then(|| {
                    argv.iter()
                        .skip(1)
                        .map(String::as_str)
                        .skip_while(|word| word.starts_with('-'))
                        .nth(1)
                })
                .flatten()
                .filter(|bounded| !bounded.starts_with('/'));
            // And what `setpriv` runs as another, or `run0` in its session,
            // the first word after its options, which the claims write as
            // `--option=value` -- none at all a program no machine has.
            let as_another = (program == "setpriv" || program == "run0").then(|| {
                argv.iter()
                    .skip(1)
                    .map(String::as_str)
                    .find(|word| !word.starts_with('-'))
                    .unwrap_or_default()
            });
            for program in std::iter::once(program).chain(bounded).chain(as_another) {
                if known.contains(program) {
                    asked.insert(program.to_owned());
                } else {
                    strangers.insert(format!("{} runs {program:?}, as {from} makes it", claim.id));
                }
            }
            // A script is a script: `sh -c` or `bash -c` and something for
            // it to run.
            if program == "sh" || program == "bash" {
                assert!(
                    argv.len() >= 3 && argv[1] == "-c" && !argv[2].trim().is_empty(),
                    "{} in {from}: {argv:?}",
                    claim.id
                );
            }
        }
    }
    assert!(
        strangers.is_empty(),
        "{} command(s) of a program no claim is known to run:\n{}",
        strangers.len(),
        strangers.into_iter().collect::<Vec<_>>().join("\n")
    );
    let unasked: Vec<&&str> = known
        .iter()
        .filter(|program| !asked.contains(**program))
        .collect();
    assert!(
        unasked.is_empty(),
        "nothing asks these any more: {unasked:?}"
    );
}
