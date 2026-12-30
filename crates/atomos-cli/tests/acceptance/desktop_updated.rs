// SPDX-License-Identifier: Apache-2.0

//! A machine with a desktop session for `ada`, built twice and laid on a
//! disk for a push of the second build (M9.63): what the desktop's restart
//! claims run on, each run on a copy of its own, reached over SSH as well.

use std::path::Path;

use atomos_config::schema::update::RECEIVE_PORT;
use atomos_image::sector::Size;
use atomos_qemu::machine::{self, Forward, Network};
use atomos_testkit::listening::{self, Transport};
use atomos_testkit::qemu::{Machine, booted_from, credential};

use super::building::{enrolled_firmware, on_what_it_needs, staged_unlock_key};
use super::desktop::its_hardware;
use super::slots::{
    AFTER, Started, Updated, its_vault_s_passphrase, laid, one_project, publishable,
    version_built_of, versions,
};
use super::slotted::{DESKTOP, Fitted};
use crate::common::copied;
use crate::common::fixtures;

/// Two builds of a machine with a desktop session for `ada` in `at`, as
/// `slots::updated` makes them, each of [`DESKTOP`] with her lines
/// ([`fixtures::its_person`]): `ada`'s key made in `at` as `key`, root's
/// made by the first build in `first/keys/ssh-root`.
pub(crate) fn a_desktop_updated(at: &Path) -> Updated {
    let key = at.join("key");
    let made = atomos_testkit::run::command("ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "restarted@test",
            "-f",
        ])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made");
    let public = std::fs::read_to_string(at.join("key.pub")).expect("its public half");
    let person = fixtures::its_person(public.trim());
    let (first, second) = (at.join("first"), at.join("second"));
    let [_, earlier, later] = versions();
    let fitted = Fitted {
        pushed: true,
        breaking: false,
        sealed: false,
        laid_over: &[],
    };
    let (installed, before) = version_built_of((&DESKTOP, &first), &person, (fitted, &earlier));
    one_project(&first, &second);
    let (tested, after) = version_built_of(
        (&DESKTOP, &second),
        &format!("{person}{AFTER}"),
        (fitted, &later),
    );
    assert_eq!(
        (before.as_str(), after.as_str()),
        (earlier.as_str(), later.as_str()),
        "the versions asked for"
    );
    let disk = laid(at, &first, &installed, Size::Bytes512);
    let image = publishable(&second, &tested, false);
    Updated {
        disk,
        second,
        image,
        before,
        after,
        sector: Size::Bytes512,
        installed,
        slotted: DESKTOP,
    }
}

impl Updated {
    /// The machine and its version to push again, for a run of its own in
    /// `run`: its disk as it was laid, copied; and the project the version
    /// is published from, without the builds' files -- its file, its
    /// machine's, its vault and keys, and the machine's keys, which hold
    /// what `atomos publish` keeps -- so that each run's publication is a
    /// first one, signed at its own moment. The finished build the same.
    pub(crate) fn for_a_run_in(&self, run: &Path) -> Self {
        let second = run.join("second");
        std::fs::create_dir_all(&second).expect("a directory for the run's project");
        for entry in std::fs::read_dir(&self.second).expect("the project") {
            let entry = entry.expect("an entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            let (from, to) = (entry.path(), second.join(&name));
            let project = name.starts_with("atomos.project.");
            if entry.file_type().expect("its type").is_dir() {
                if project || name == "keys" {
                    copied(&from, &to);
                }
            } else if project || name.ends_with(".atomos.yaml") {
                std::fs::copy(&from, &to).unwrap_or_else(|why| panic!("{name}: {why}"));
            }
        }
        let disk = run.join("disk.qcow2");
        std::fs::copy(&self.disk, &disk).expect("the disk, as it was laid");
        Self {
            disk,
            second,
            image: self.image.clone(),
            before: self.before.clone(),
            after: self.after.clone(),
            sector: self.sector,
            installed: self.installed.clone(),
            slotted: self.slotted,
        }
    }

    /// [`Updated::started`] in the workspace `run`, of the project's keys
    /// and vault in `at`, on a desktop's hardware ([`its_hardware`]) and on
    /// what its version needs, with a port of the loopback forwarded to its
    /// SSH besides: the machine, the port of its receiver, and the port of
    /// its SSH -- each QEMU's own once its socket listens on it. Beside its
    /// passphrase, the image's key the stand-in for atomos Setup installs
    /// its vault with at the first start (D-20261224-0120), written in
    /// `run`, as each run starts a copy of the disk for the first time.
    pub(crate) fn started_reachable(&self, at: &Path, run: &Path) -> (Started, u16) {
        let own = its_vault_s_passphrase(at, &self.slotted);
        let first = at.join("first");
        let firmware = enrolled_firmware(&first.join("keys"), run);
        let setup = staged_unlock_key(&run.join("setup.credential"), &first.join("keys"), &own);
        let ((machine, ssh), port) = listening::started(
            Transport::Tcp,
            |port| {
                listening::started(
                    Transport::Tcp,
                    |ssh| {
                        let network = Network::User {
                            forwards: vec![
                                Forward {
                                    host: port,
                                    guest: RECEIVE_PORT,
                                },
                                Forward {
                                    host: ssh,
                                    guest: 22,
                                },
                            ],
                            address: None,
                        };
                        Ok(Machine::start(
                            &firmware,
                            run,
                            &on_what_it_needs(
                                &first,
                                machine::Machine {
                                    disks: vec![machine::Disk {
                                        block: self.sector.block(),
                                        ..booted_from(&self.disk)
                                    }],
                                    credentials: vec![
                                        credential("atomos.vault", &own),
                                        setup.clone(),
                                    ],
                                    // Its desktop's hardware, whose services
                                    // fail without it, and a version on trial
                                    // with them.
                                    ..its_hardware(run, network)
                                },
                            ),
                        ))
                    },
                    Machine::pid,
                )
                .map_err(std::io::Error::other)
            },
            |(machine, _)| machine.pid(),
        )
        .expect("QEMU forwards ports of its own to the machine's receiver and its sshd");
        (Started { machine, port }, ssh)
    }
}
