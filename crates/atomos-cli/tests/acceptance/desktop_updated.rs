// SPDX-License-Identifier: Apache-2.0

//! A machine with a desktop session for `ada`, built twice and laid on a
//! disk for a push of the second build (M9.63): what the desktop's restart
//! claims run on, each run on a copy of its own, reached over SSH as well.

use std::path::Path;

use atomos_config::schema::update::RECEIVE_PORT;
use atomos_image::sector::Size;
use atomos_qemu::machine::{self, Forward, Network};
use atomos_testkit::listening::{self, Transport};
use atomos_testkit::qemu::{Machine, booted_from, card, credential, described};

use super::building::{enrolled_firmware, output, shipped, signed_as_built};
use super::slots::{
    AFTER, SLOTTED, Started, Updated, built_proven, its_vault_s_passphrase, laid, one_project,
    publishable, versions,
};
use super::vaulted::{PASSPHRASE, admitted};
use super::vm::changed_in_its_project;
use crate::common::copied;
use crate::common::fixtures;

/// `slots::version_built` of a machine with a desktop session for `ada`, whose
/// key is `key` ([`fixtures::flipped_desktop`]), with `added` after it --
/// built as the version `version` with the atomos Manual and the atomos
/// Desktop, as [`super::building::built_with_its_desktop`] builds one. Of
/// the first build's project, where [`one_project`] handed it to `at`;
/// otherwise of one wired, whose machines look up their location with
/// nobody ([`fixtures::flipped_project_of_a_desktop`]), admitting the
/// acceptance tests' administrator, and whose versions run within
/// [`fixtures::RESTART_WITHIN`] of their publication
/// ([`fixtures::restarting_soon`]); root's SSH acknowledged
/// ([`fixtures::ROOT_READS_THE_DESKTOP`]). Signed with the build's db key, and the
/// version its record names.
fn desktop_version_built(
    at: &Path,
    (key, added): (&str, &str),
    version: &str,
) -> (Vec<u8>, String) {
    let file = at.join(atomos_config::project::FILE);
    let handed = std::fs::read_to_string(&file).ok();
    let project = changed_in_its_project(at, SLOTTED, |fixture| {
        format!("{}{added}", fixtures::flipped_desktop(&fixture, key))
    });
    if let Some(declared) = handed {
        std::fs::write(&file, declared).expect("the project handed over");
    } else {
        let declared = std::fs::read_to_string(&file).expect("the project");
        std::fs::write(&file, fixtures::flipped_project_of_a_desktop(&declared))
            .expect("the project, wired");
        admitted(at.as_os_str());
        let declared = std::fs::read_to_string(&file).expect("the project admitted");
        std::fs::write(&file, fixtures::restarting_soon(&declared))
            .expect("the project's deadline");
    }
    crate::common::administrator::acknowledging(
        at,
        "flipped.atomos.yaml",
        fixtures::ROOT_READS_THE_DESKTOP,
    );
    let release = atomos_testkit::measured::programs();
    let (manual, desktop) = (release.join("manual"), release.join("desktop"));
    let configuration = project.display().to_string();
    let build = super::building::atomos_build(at, &configuration, None)
        .env("ATOMOS_BUILD_VERSION", version)
        .args([
            "--manual".as_ref(),
            manual.as_os_str(),
            "--desktop".as_ref(),
            desktop.as_os_str(),
        ]);
    super::building::built_by(build, (at, &configuration), false, &[PASSPHRASE]);
    let image = signed_as_built(
        at,
        &atomos_engine::deliver::tested_pushed_to(
            &std::fs::read(output(at, "efi")).expect("the UKI"),
            &atomos_engine::deliver::Daemon::alone(
                &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
            ),
            atomos_engine::deliver::TestParts::default(),
        )
        .unwrap_or_else(|why| panic!("the image made from it for a test: {why}")),
    );
    let record = std::fs::read_to_string(output(at, "manifest.json")).expect("the record");
    let version = atomos_engine::manifest::version(&record)
        .unwrap_or_else(|| panic!("a record that names its version: {record}"));
    built_proven(at, &version);
    (image, version)
}

/// Two builds of one machine with a desktop session for `ada` in `at`, as
/// `slots::updated` makes them ([`desktop_version_built`]): `ada`'s key made in
/// `at` as `key`, root's made by the first build in `first/keys/ssh-root`.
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
    let key = public.trim();
    let (first, second) = (at.join("first"), at.join("second"));
    let [_, earlier, later] = versions();
    let (fitted, before) = desktop_version_built(&first, (key, ""), &earlier);
    one_project(&first, &second);
    let (tested, after) = desktop_version_built(&second, (key, AFTER), &later);
    assert_eq!(
        (before.as_str(), after.as_str()),
        (earlier.as_str(), later.as_str()),
        "the versions asked for"
    );
    let disk = laid(at, &first, (&fitted, &before), Size::Bytes512);
    let image = publishable(&second, &tested, None);
    Updated {
        disk,
        second,
        image,
        before,
        after,
        sector: Size::Bytes512,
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
        }
    }

    /// [`Updated::started`] in the workspace `run`, of the project's keys and
    /// vault in `at`, on a desktop's hardware, with a port of the loopback
    /// forwarded to its SSH besides: the machine, the port of its receiver, and the port of its
    /// SSH -- each QEMU's own once its socket listens on it.
    pub(crate) fn started_reachable(&self, at: &Path, run: &Path) -> (Started, u16) {
        let own = its_vault_s_passphrase(at);
        let firmware = enrolled_firmware(&at.join("first/keys"), run);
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
                        };
                        Ok(Machine::start(
                            &firmware,
                            run,
                            &machine::Machine {
                                disks: vec![machine::Disk {
                                    block: self.sector.block(),
                                    ..booted_from(&self.disk)
                                }],
                                cards: vec![card("52:54:00:00:06:01", Some(0x10), network)],
                                credentials: vec![credential("atomos.vault", &own)],
                                // Its desktop's hardware: processors for the
                                // software rasteriser, a screen for the
                                // compositor, a card for the sound server
                                // ([`super::desktop::its_hardware`]) -- whose
                                // services fail without them, and a version on
                                // trial with them.
                                processors: std::num::NonZeroU32::new(2).expect("two"),
                                display: machine::Display::Vga,
                                sound: machine::Sound::Hda,
                                ..described(run)
                            },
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
