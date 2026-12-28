// SPDX-License-Identifier: Apache-2.0

//! The two slots of a machine on a disk, stage 3 (decisions 0061, 0067 and
//! 0098): a system in its slot with bits of it flipped; a version an
//! administrator pushes with `atomos publish` written into the other slot,
//! started and marked good -- or, where it never starts, the version before
//! started again, and the publication says so; a machine a generation
//! behind pushed each barrier in turn, once in one run and once in a run
//! cut off and run again; a publication for another machine refused by the
//! administrator's client on the key the machine's receiver answers with,
//! and -- the client's pin taken away -- by the machine's own receiver; a
//! machine installed beside another system, whose partitions stay as they
//! were (its disk and install in `beside.rs`); a version of a day before
//! the minimum version the machine's TPM holds, refused though it is newer
//! than the version that runs; and an older UKI renamed on the ESP to a newer
//! version's name, on trial or started uncounted under a name systemd-boot
//! does not count, held to the version its own image says, below the
//! minimum (decision 0078, amended 2026-12-23); and two checks of the
//! boot's assessment judged on their first start (decision 0078, amended
//! 2026-12-23): a version whose TPM's device comes late, its minimum's read
//! waiting for it and marked good, and one whose ruleset does not load,
//! falling back at the first failure.
//!
//! What a test boots is built here: builds of one machine of one project
//! that admits an administrator, the acceptance tests' own, each build
//! stamping its version and the digest of its declaration into its image's
//! `os-release` and so into its UKI's signed `.osrel`, each carrying the
//! vault its hypervisor opens and the receiver's key the project made,
//! which `atomos publish` accepts the machine by. The first is on a disk
//! with its system in slot A, its UKI the one the test's daemon was fitted
//! into; each later one is published from a copy of the build whose UKI is
//! the test's (`atomos_test_image::fitting::Fitting::UpdatesSaid`), its
//! record holding it, by `atomos publish` run here, reaching the machine's
//! receiver over mutual TLS through a port of the loopback QEMU forwards. A
//! start of a version is told by what `atomos-init` says of the system it
//! reads, the root hash of its UKI's signed command line ([`verified`]).

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_config::schema::update::RECEIVE_PORT;
use atomos_image::gpt::{self, Kind};
use atomos_image::sector::Size;
use atomos_journal::message::test_setup::{TEST_SETUP_FAILED, TEST_SETUP_INDICES_DEFINED};
use atomos_qemu::machine::{self, Forward, Network};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::listening::{self, Transport};
use atomos_testkit::qemu::{
    self, Machine, booted_from, card, credential, described, plain, user_network,
};
use atomos_testkit::timeout::Timeout;

use super::booted::{reported, tail};
use super::building::{
    Starting, around, around_in, built_as, enrolled_firmware, its_disk, its_vault_opens, listed_on,
    on_what_it_needs, output, plane_written, setup_credential, shipped, signed_as_built,
    the_keys_of,
};
use super::kept::vault_secret;
use super::slotted::{FLIPPED, Fitted, Slotted};
use super::vaulted::{ADMINISTRATOR_KEY, PASSPHRASE, admitted, atomos_typed};
use super::vm::changed_in_its_project;
use crate::common::administrator::atomos_typed_as;
use crate::common::copied;
use crate::common::fixtures;

/// What the second build adds, so that its system is another, with another
/// root hash and other partitions.
pub(crate) const AFTER: &str = "description: the version after\n";

/// What the third build adds instead: another system again.
pub(crate) const AFTER_THAT: &str = "description: the version after that\n";

/// A sector, as the medium's table counts them.
pub(crate) const SECTOR: u64 = 512;

/// Where a medium's partition and the other system's start: a mebibyte in.
pub(crate) const FIRST: u64 = 2048;

/// A machine `boot` starts on the user network it is handed -- one whose
/// port of the loopback the hypervisor forwards to the machine's receiver
/// -- and that port, once QEMU's own socket listens on it: a port found
/// free can be another's by the time QEMU binds it, and QEMU then ends and
/// is started again on another.
pub(crate) fn with_the_receiver_forwarded(boot: impl Fn(Network) -> Machine) -> (Machine, u16) {
    listening::started(
        Transport::Tcp,
        |port| {
            Ok(boot(Network::User {
                forwards: vec![Forward {
                    host: port,
                    guest: RECEIVE_PORT,
                }],
                address: None,
            }))
        },
        Machine::pid,
    )
    .expect("QEMU forwards a port of its own to the machine's receiver")
}

/// A machine on a disk, and a version of it to push.
pub(crate) struct Updated {
    /// The disk, its system in slot A.
    pub(crate) disk: PathBuf,
    /// The build the version is published from: its project, its machine's
    /// file and its keys.
    pub(crate) second: PathBuf,
    /// The finished build `atomos publish` is handed: the second build,
    /// its UKI the test's.
    pub(crate) image: PathBuf,
    /// The version on the disk.
    pub(crate) before: String,
    /// The version pushed.
    pub(crate) after: String,
    /// The logical sector the disk is laid out in, and presented in.
    pub(crate) sector: Size,
    /// The UKI the disk starts: the first build's, the test's daemon fitted
    /// in, signed with the build's db key.
    pub(crate) installed: Vec<u8>,
    /// The machine, as its version on the disk is built.
    pub(crate) slotted: Slotted,
}

/// What `atomos-init` says on every start of the system the UKI `uki`
/// names, before systemd: that it reads it through dm-verity against the
/// root hash of the UKI's signed command line -- what one start of a
/// version is told from another's by, whatever name the UKI is given.
pub(crate) fn verified(uki: &[u8]) -> String {
    let root_hash = atomos_update::release::root_hash(uki)
        .expect("the UKI's signed command line names its root hash");
    format!("through dm-verity, root hash {}", hex::encode(root_hash))
}

/// A machine started, and the port of the loopback QEMU forwards to its
/// receiver.
pub(crate) struct Started {
    /// The machine.
    pub(crate) machine: Machine,
    /// The port.
    pub(crate) port: u16,
}

impl Updated {
    /// What `atomos-init` says on every start of the version on the disk
    /// ([`verified`]).
    pub(crate) fn verified_before(&self) -> String {
        verified(&self.installed)
    }

    /// What `atomos-init` says on every start of the version pushed
    /// ([`verified`]).
    pub(crate) fn verified_after(&self) -> String {
        verified(&std::fs::read(&self.image).expect("the UKI pushed"))
    }

    /// The machine started from its disk in `at`, its one card on QEMU's
    /// network with a port of the loopback forwarded to its receiver, in
    /// the slot its network names, by firmware that enrols the project's db
    /// key.
    pub(crate) fn started(&self, at: &Path) -> Started {
        self.started_failing(at, &[])
    }

    /// [`Updated::started`], its daemon told that `failing` fail where it
    /// boots -- claims a TPM the test gave a state of its own breaks.
    pub(crate) fn started_failing(&self, at: &Path, failing: &[&str]) -> Started {
        self.started_as(at, failing, (None, None))
    }

    /// [`Updated::started`], the boot loader's entry `entry` chosen for this
    /// start, as a person chooses one at its menu: systemd-boot's variable
    /// `LoaderEntryOneShot`, which the menu sets for a choice of one start,
    /// and which systemd-boot takes away as it starts it.
    pub(crate) fn started_choosing(&self, at: &Path, entry: &str) -> Started {
        self.started_as(at, &[], (None, Some(entry)))
    }

    /// [`Updated::started`], its daemon told that `failing` fail where it
    /// boots, its real-time clock starting at `clock`, where one is given,
    /// and at the host's moment otherwise.
    fn started_as(
        &self,
        at: &Path,
        failing: &[&str],
        (clock, chosen): (Option<&machine::Moment>, Option<&str>),
    ) -> Started {
        let own = its_vault_s_passphrase(at, &self.slotted);
        let firmware = enrolled_firmware(&at.join("first/keys"), at);
        let firmware = match chosen {
            Some(entry) => firmware.changed(at, "chosen.vars.fd", |store| {
                let named: Vec<u8> = entry
                    .encode_utf16()
                    .chain([0])
                    .flat_map(u16::to_le_bytes)
                    .collect();
                store
                    .set(
                        "LoaderEntryOneShot",
                        LOADER_VARIABLE,
                        atomos_qemu::variables::BOOT,
                        &named,
                    )
                    .expect("room for the choice");
            }),
            None => firmware,
        };
        let (machine, port) = with_the_receiver_forwarded(|network| {
            Machine::start(
                &firmware,
                at,
                // On the floor of the version laid: a plane's, where its
                // project is managed.
                &on_what_it_needs(
                    &at.join("first"),
                    machine::Machine {
                        // As much as the pooled machine starts with, where
                        // OpenZFS runs.
                        memory: if self.slotted.pooled {
                            atomos_qemu::machine::mebibytes(2048)
                        } else {
                            described(at).memory
                        },
                        clock: clock.cloned(),
                        disks: vec![machine::Disk {
                            block: self.sector.block(),
                            ..booted_from(&self.disk)
                        }],
                        cards: vec![card("52:54:00:00:06:01", Some(0x10), network)],
                        // Beside its passphrase, the image's key the
                        // stand-in for atomos Setup installs its vault with
                        // at the first start (D-20261224-0120).
                        credentials: [
                            credential("atomos.vault", &own),
                            setup_credential(&at.join("first"), &own),
                        ]
                        .into_iter()
                        .chain(qemu::failing(failing))
                        .collect(),
                        ..described(at)
                    },
                ),
            )
        });
        Started { machine, port }
    }

    /// `atomos publish` of [`Updated::image`] to the machine behind `port`,
    /// run beside it: what it ended with, once it ends.
    pub(crate) fn publishing(&self, port: u16) -> Publishing {
        Publishing::of(
            &self.second.join(self.slotted.file_name()),
            &self.image,
            port,
        )
    }

    /// [`Updated::publishing`] from a copy of the project's directory, its
    /// store of what it published its own: a second publication beside the
    /// first, which waits for no lock of the first's on this computer, as a
    /// second administrator's from a computer of their own.
    pub(crate) fn publishing_beside(&self, port: u16) -> Publishing {
        let mut name = self.second.file_name().expect("its name").to_owned();
        name.push("-beside");
        let beside = self.second.with_file_name(name);
        copied_with_links(&self.second, &beside);
        Publishing::of(&beside.join(self.slotted.file_name()), &self.image, port)
    }

    /// `atomos publish` of [`Updated::image`] as a version of another
    /// machine of the project -- `elsewhere`, declared beside it as its
    /// copy, its receiver's key made by the project as a build of it makes
    /// it --
    /// to the machine behind `port`, which is not that machine.
    pub(crate) fn publishing_elsewhere(&self, port: u16) -> Publishing {
        let file = self.second.join(atomos_config::project::FILE);
        let declared = std::fs::read_to_string(&file).expect("the project");
        let one = format!(
            "machines:\n  - name: {}\n    instances: one\n",
            self.slotted.machine()
        );
        let both = format!("{one}  - name: elsewhere\n    instances: one\n");
        std::fs::write(&file, fixtures::edited(&declared, &one, &both)).expect("the project");
        let elsewhere = self.second.join("elsewhere.atomos.yaml");
        std::fs::copy(self.second.join(self.slotted.file_name()), &elsewhere)
            .expect("the other machine's file");
        atomos_typed(
            &[
                "--yes".as_ref(),
                "key".as_ref(),
                "rotate".as_ref(),
                "receiver".as_ref(),
                "--project".as_ref(),
                self.second.as_os_str(),
                "--of".as_ref(),
                "elsewhere".as_ref(),
            ],
            &[PASSPHRASE],
        );
        Publishing::of(&elsewhere, &self.image, port)
    }

    /// [`Updated::publishing_elsewhere`] again, the administrator's client
    /// made to accept this machine's receiver's key for `elsewhere` -- its pin
    /// taken away, as a project whose files were mixed up would -- so that
    /// what is asked is the machine's own receiver.
    pub(crate) fn publishing_elsewhere_unpinned(&self, port: u16) -> Publishing {
        let keys = self.second.join("atomos.project.keys");
        std::fs::copy(
            keys.join(format!("receiver-{}.pem", self.slotted.machine())),
            keys.join("receiver-elsewhere.pem"),
        )
        .expect("this machine's receiver's key, as the other's");
        Publishing::of(
            &self.second.join("elsewhere.atomos.yaml"),
            &self.image,
            port,
        )
    }

    /// What `started` -- of [`below_the_minimum`] -- said once its boot was
    /// reported and the version pushed: yesterday's version refused for the
    /// TPM's minimum, nothing written, nothing restarted, the publication
    /// said refused; and the version that runs, built two days before the
    /// minimum, said to be below it, a unit failed.
    pub(crate) fn refused_below_the_minimum(&self, started: &Started) -> String {
        let machine = &started.machine;
        // A scenario's time, a bound said as such: the minimum's claims fail
        // for a count this machine's version never reaches, and its daemon,
        // told so (`started_failing`), says its summary once they are
        // answered -- twenty seconds after it started (measured 2026-12-23),
        // where it waited a minute more for them before.
        let said = plain(&machine.waiting_for(
            "TESTD summary",
            Timeout::Scenario.duration(),
            |said| plain(said).contains("TESTD summary"),
        ));
        assert!(
            has_entry(&said, "version-below-minimum", &[&self.before]),
            "{}",
            tail(&said)
        );
        let (published, publication) = self.publishing(started.port).ended(Timeout::Scenario);
        assert!(!published, "{publication}");
        assert!(
            publication.contains(&format!(
                "{} refused {}: ",
                self.slotted.machine(),
                self.after
            )) && publication.contains("built before"),
            "{publication}"
        );
        let refused =
            plain(&machine.until(&["[update-below-minimum] "], Timeout::Answer.duration()));
        assert!(
            has_entry(&refused, "update-below-minimum", &[&self.after]),
            "{}",
            tail(&refused)
        );
        assert_eq!(writes_said(&refused), 0, "written below the minimum");
        // The writer's refusal ends it in success, which starts the reboot:
        // left no reason, it is skipped by its condition once more than
        // the claims' writers had it skipped, and the machine stays up
        // (decisions 0067 and 0098, as amended 2026-12-23).
        let before = said.matches(REBOOT_SKIPPED).count();
        let stayed = plain(&machine.waiting_for(
            &format!("{REBOOT_SKIPPED:?} again"),
            Timeout::Answer.duration(),
            |now| plain(now).matches(REBOOT_SKIPPED).count() > before,
        ));
        assert!(
            stayed.matches(REBOOT_SKIPPED).count() > before,
            "{}",
            tail(&stayed)
        );
        assert_eq!(stayed.matches(&self.verified_before()).count(), 1);
        stayed
    }

    /// What the machine behind `port` -- started from this disk -- says of
    /// itself to an administrator who asks, read as `atomos publish` reads
    /// it (decision 0098): over mutual TLS with its receiver, the machine
    /// taken by the key its project made for it, and the acceptance tests'
    /// administrator shown by a certificate their key issued for the
    /// machine's report alone. What answers is `atomos-update report`, in
    /// its own unit's sandbox, behind the receiver.
    pub(crate) fn report(&self, port: u16) -> atomos_update::report::Report {
        use std::io::Read as _;
        let machine = self.slotted.machine();
        let pin = atomos_cryptography::tls::Pin::read(
            &std::fs::read_to_string(
                self.second
                    .join("atomos.project.keys")
                    .join(atomos_config::schema::vault::receiver_public_file(machine)),
            )
            .expect("the public half of the receiver's key the project made"),
        )
        .expect("a pin");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|since| i64::try_from(since.as_secs()).ok())
            .expect("a moment after 1970");
        let principal = atomos_update::push::report_principal(machine);
        let credential = atomos_vault::administrator::admission::issued(
            &administrator_key(),
            &atomos_cryptography::tls::admission::Asked {
                administrator: "tester",
                principal: &principal,
                // Five minutes back and ten ahead, as `atomos publish` asks.
                from: now - 300,
                until: now + 600,
            },
        )
        .expect("a certificate for the machine's report");
        let client = atomos_cryptography::tls::Pinned::new(&pin, &credential).expect("a client");
        let within = Timeout::Answer.duration();
        let stream = std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            within,
        )
        .expect("the receiver reached through the port QEMU forwards");
        let mut stream = atomos_cryptography::tls::Uninterrupted::new(stream, within);
        stream.set_deadline(Some(std::time::Instant::now() + within));
        let mut tls = client
            .connect(machine, stream)
            .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
        let mut said = Vec::new();
        (&mut tls)
            .take(atomos_update::report::LARGEST + 1)
            .read_to_end(&mut said)
            .expect("the report read to its end");
        tls.close();
        atomos_update::report::read(&said).unwrap_or_else(|why| {
            panic!(
                "{}: {}",
                atomos_error::said(&why),
                String::from_utf8_lossy(&said)
            )
        })
    }
}

/// The directory `from` copied into `to` as it is: each directory made,
/// each file copied, each symbolic link made again to where it points --
/// the links a build leaves into its outputs among them; nothing else
/// (a socket) is a project's.
fn copied_with_links(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("a directory for the copy");
    for entry in std::fs::read_dir(from).expect("the directory") {
        let entry = entry.expect("an entry");
        let (path, into) = (entry.path(), to.join(entry.file_name()));
        let kind = entry.file_type().expect("its type");
        if kind.is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(&path).expect("its target"), &into)
                .expect("the link");
        } else if kind.is_dir() {
            copied_with_links(&path, &into);
        } else if kind.is_file() {
            std::fs::copy(&path, &into).expect("the file");
        }
    }
}

/// A run of `atomos publish`, beside the machine it publishes to: ended at
/// the latest when this is dropped, so that no run outlives its test.
pub(crate) struct Publishing {
    /// The run.
    child: std::process::Child,
    /// Where it says what it does.
    said: PathBuf,
}

impl Publishing {
    /// `atomos publish` of the machine whose file is `machine`, of the
    /// finished build at `image`, to the machine behind `port` of the
    /// loopback, with the keys beside the machine's file: the
    /// administrator's passphrase typed.
    pub(crate) fn of(machine: &Path, image: &Path, port: u16) -> Self {
        Self::of_asking(machine, image, (port, &[]))
    }

    /// [`Publishing::of`], with the machine's keys in `keys` rather than
    /// beside its file: a machine of a project whose builds each keep their
    /// own keys directory.
    pub(crate) fn of_keyed(machine: &Path, keys: &Path, image: &Path, port: u16) -> Self {
        Self::of_keys_asking((machine, keys), image, (port, &[]))
    }

    /// [`Publishing::of`], `atomos publish` asked `asked` beside.
    fn of_asking(machine: &Path, image: &Path, (port, asked): (u16, &[&str])) -> Self {
        let beside = machine.parent().expect("the project's directory");
        Self::of_keys_asking((machine, &beside.join("keys")), image, (port, asked))
    }

    /// [`Publishing::of_keyed`], `atomos publish` asked `asked` beside: what
    /// it says written beside the keys.
    fn of_keys_asking(
        (machine, keys): (&Path, &Path),
        image: &Path,
        (port, asked): (u16, &[&str]),
    ) -> Self {
        use std::io::Write as _;
        let beside = keys.parent().expect("the keys' directory");
        let said = beside.join(format!(
            "publish-{}.said",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("after 1970")
                .as_nanos()
        ));
        let out = std::fs::File::create(&said).expect("where it says what it does");
        let mut child = atomos_testkit::run::command(crate::common::released::alone())
            .env("XDG_STATE_HOME", crate::common::state())
            .env("ATOMOS_ADMIN_KEY", ADMINISTRATOR_KEY)
            .arg("publish")
            .arg(machine)
            .args(crate::common::released::programs())
            .arg("--image")
            .arg(image)
            .args(["--at", "127.0.0.1", "--port", &port.to_string()])
            .arg("--keys")
            .arg(keys)
            .args(asked)
            .stdin(std::process::Stdio::piped())
            .stdout(out.try_clone().expect("the file again"))
            .stderr(out)
            .spawn()
            .expect("atomos runs");
        let mut input = child.stdin.take().expect("a pipe");
        writeln!(input, "{PASSPHRASE}").expect("it is still listening");
        drop(input);
        Self { child, said }
    }

    /// What it said so far.
    pub(crate) fn said(&self) -> String {
        std::fs::read_to_string(&self.said).unwrap_or_default()
    }

    /// Whether it ended well, and what it said, once it ends within
    /// `within` of its own time ([`atomos_testkit::run::ended`]) -- ended then
    /// otherwise, and said so.
    pub(crate) fn ended(mut self, within: Timeout) -> (bool, String) {
        let ended = atomos_testkit::run::ended(&self.child, within).expect("it is waited for");
        let status = self.child.wait().expect("it is asked");
        if !ended {
            return (
                false,
                format!(
                    "{}\n(cut off after {:?} of its own time)",
                    self.said(),
                    within.duration()
                ),
            );
        }
        (status.success(), self.said())
    }

    /// Ended now, as an administrator's interrupt ends it.
    pub(crate) fn cut_off(mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.said()
    }
}

impl Drop for Publishing {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What `machine` said once it said `marker`, within `patience`: that it
/// did is asserted.
pub(crate) fn until_said(machine: &Machine, marker: &str, patience: Duration) -> String {
    let said = plain(
        &machine.waiting_for(&format!("{marker:?}"), patience, |said| {
            plain(said).contains(marker)
        }),
    );
    assert!(
        said.contains(marker),
        "never said {marker:?}:\n{}",
        tail(&said)
    );
    said
}

/// How many times the console says a version tester pushed was written.
pub(crate) fn writes_said(said: &str) -> usize {
    entries(said, "update-written")
        .filter(|entry| entry.contains("tester"))
        .count()
}

/// The lines of `said` -- what a machine's console said -- that are entries
/// of the catalogue's message named `message`: journald forwards an entry
/// of a program that keeps its stream, as the updater does, as
/// `atomos-update[<pid>]: [<message>] <text>`. The updater's entries are
/// found by their message, never by their prose (decision 0256).
pub(crate) fn entries<'a>(said: &'a str, message: &str) -> impl Iterator<Item = &'a str> {
    let marker = format!("[{message}] ");
    said.lines().filter(move |line| line.contains(&marker))
}

/// Whether `said` holds an entry of the message named `message` that
/// names each of `data` -- a version, a signer -- as [`entries`] finds it.
pub(crate) fn has_entry(said: &str, message: &str, data: &[&str]) -> bool {
    entries(said, message).any(|entry| data.iter().all(|datum| entry.contains(datum)))
}

/// What an update is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Update {
    /// As it was built.
    AsBuilt,
    /// Its system spoiled past its parity, its record holding the spoiled
    /// one: what an administrator publishes and never starts.
    Spoiled,
    /// Its test image laying these files over it, each a path and its
    /// text: a fault no configuration says -- a device that comes late, a
    /// file broken -- which a check of the boot's assessment meets on trial
    /// (decision 0078, amended 2026-12-23).
    LaidOver(&'static [(&'static str, &'static str)]),
    /// As it was built, the version before it laying these files over
    /// itself, each a path and its text: a fault of that version's own --
    /// a dataset its stop destroys -- which the version after meets on
    /// trial.
    BeforeLaying(&'static [(&'static str, &'static str)]),
}

/// What the hypervisor hands `slotted`, of the project in `at`'s `first`,
/// to open its vault: its own passphrase, which the project's vault keeps.
pub(crate) fn its_vault_s_passphrase(at: &Path, slotted: &Slotted) -> String {
    vault_secret(
        &at.join("first"),
        &format!("passphrase_{}", slotted.machine()),
    )
}

/// The project of the build in `first` handed to the build in `later`, as
/// one project is built again: its file -- wired, its administrator
/// admitted -- its vault, the public halves beside its keys, and the keys
/// directory the first build kept ([`the_keys_of`]): the keys it signed with
/// and the machine's vault. Two builds of one machine carry one receiver's
/// key and open by one passphrase.
pub(crate) fn one_project(first: &Path, later: &Path) {
    the_keys_of(first, later);
    for file in [atomos_config::project::FILE, "atomos.project.vault"] {
        std::fs::copy(first.join(file), later.join(file))
            .unwrap_or_else(|why| panic!("the project's {file}: {why}"));
    }
    copied(
        &first.join("atomos.project.keys"),
        &later.join("atomos.project.keys"),
    );
}

/// The test image of [`FLIPPED`] with `added` after it, built into `at`
/// -- on its network, with its vault and receiver
/// ([`fixtures::flipped_pushed`]), of a project that admits an
/// administrator, where `fitted` says so: the first build's project, where
/// [`one_project`] handed it to `at` -- signed with the build's db key, and
/// the version its record names.
pub(crate) fn version_built(
    at: &Path,
    added: &str,
    fitted: Fitted,
    version: &str,
) -> (Vec<u8>, String) {
    version_built_braked(
        (&FLIPPED, at),
        added,
        (fitted, version),
        &Braking::default(),
    )
}

/// [`version_built`] of `slotted`, its project saying what `braking` says
/// before it is built (decision 0097): its `brake` block and the co-signer,
/// where it is not handed over -- the first build's -- and the
/// administrators it grants more and the entries it takes out either way.
/// The image carries them, and the digest of what it declares is in its
/// `os-release` and its UKI's signed `.osrel`.
fn version_built_braked(
    (slotted, at): (&Slotted, &Path),
    added: &str,
    (fitted, version): (Fitted, &str),
    braking: &Braking<'_>,
) -> (Vec<u8>, String) {
    let file = at.join(atomos_config::project::FILE);
    let handed = std::fs::read_to_string(&file).ok();
    let project = changed_in_its_project(at, slotted.file, |fixture| {
        format!("{}{added}", (slotted.carried)(fixture, fitted))
    });
    if fitted.pushed {
        if let Some(declared) = handed {
            std::fs::write(
                &file,
                fixtures::member_taking_out(&declared, braking.taken_out),
            )
            .expect("the project handed over");
            admitting(
                at,
                &Braking {
                    co_signer: None,
                    ..*braking
                },
            );
            // The machine's file is the fixture's again: its plane's
            // machine, handed over with the project, sleeps no more.
            if braking.co_signer.is_some() {
                plane_written(at, slotted.machine());
            }
        } else {
            let declared = std::fs::read_to_string(&file).expect("the project");
            std::fs::write(
                &file,
                format!("{}{}", (slotted.wired)(&declared), braking.brake),
            )
            .expect("the project, wired and braked");
            admitted(at.as_os_str());
            admitting(at, braking);
            // With the co-signer, the project has two administrators: it is
            // managed, and its plane runs on its one machine.
            if braking.co_signer.is_some() {
                plane_written(at, slotted.machine());
            }
        }
    }
    if fitted.sealed {
        let named = project.file_name().and_then(|name| name.to_str());
        crate::common::administrator::acknowledging(
            at,
            named.expect("the machine's file's name"),
            fixtures::SEALED_ACKNOWLEDGES,
        );
    }
    // What its form raises, which its test builds anyway.
    let named = project.file_name().and_then(|name| name.to_str());
    crate::common::administrator::acknowledging(
        at,
        named.expect("the machine's file's name"),
        slotted.acknowledges,
    );
    built_as(at, &project.display().to_string(), false, version);
    let daemon = std::fs::read(shipped("atomos-testd")).expect("the daemon");
    // What the test lays over the version besides, each file `0644`.
    let laid: Vec<atomos_test_image::fitting::Laid> = fitted
        .laid_over
        .iter()
        .map(|(path, text)| {
            atomos_test_image::fitting::Laid::file(path, 0o644, text.as_bytes().to_vec())
                .unwrap_or_else(|why| panic!("{path}, laid over the version: {why}"))
        })
        .collect();
    // atomos Setup's installation of the device's vault, stood in for at
    // the first start by the program a release lays beside atomos (decision
    // 0258 as amended 2026-12-23), on the way the machine's file opens it:
    // every device's vault opens with its own key, which the installation
    // makes -- sealed to the TPM, or wrapped under the image's key its
    // hypervisor's passphrase gives (D-20261224-0120).
    let stand_in = std::fs::read(shipped("atomos-test-setup")).expect("the stand-in");
    let way = its_vault_opens(&project)
        .filter(|way| atomos_test_image::fitting::stands_in_for_setup(Some(*way)));
    // And atomos's NV indices, which Setup defines as it installs a
    // machine that takes updates -- as its claims say, decided as `atomos
    // test` decides it -- the minimum counted to the version's day
    // (decision 0094 as amended 2026-12-26).
    let uki = std::fs::read(output(at, "efi")).expect("the UKI");
    let installed = crate::acceptance::building::installed_count(version);
    let fitting = atomos_test_image::fitting::TestFitting {
        breaking: fitted.breaking,
        setup: way.map(|way| (stand_in.as_slice(), way)),
        provisioning: crate::acceptance::building::takes_updates(&uki)
            .then_some((stand_in.as_slice(), installed)),
        updates_said: fitted.pushed,
        laid: &laid,
        ..atomos_test_image::fitting::TestFitting::alone(&daemon)
    };
    let image = signed_as_built(
        at,
        &atomos_test_image::tested(&uki, &fitting)
            .unwrap_or_else(|why| panic!("the image made from it for a test: {why}")),
    );
    let record = std::fs::read_to_string(output(at, "manifest.json")).expect("the record");
    let version = atomos_engine::manifest::version(&record)
        .unwrap_or_else(|| panic!("a record that names its version: {record}"));
    (image, version)
}

/// Three versions, the earliest first, each asked of its build rather than
/// taken from the build's minute: two builds that land in one minute are
/// one version otherwise, and an update of it is no update. The minutes
/// before this one, so that none is later than the clock the machine
/// keeps.
pub(crate) fn versions() -> [String; 3] {
    let minutes_ago = |back: u64| {
        atomos_engine::moment::versioned(
            std::time::SystemTime::now() - std::time::Duration::from_secs(60 * back),
        )
    };
    [minutes_ago(3), minutes_ago(2), minutes_ago(1)]
}

/// The test image of [`FLIPPED`], built into `at`, and a disk around it
/// whose slot A holds the system as built. The disk.
pub(crate) fn in_its_slot(at: &Path) -> PathBuf {
    let unpushed = Fitted {
        pushed: false,
        breaking: false,
        sealed: false,
        laid_over: &[],
    };
    let (fitted, _) = version_built(at, "", unpushed, &versions()[0]);
    let disk = at.join("disk.qcow2");
    around(&disk, &fitted, b"", Starting::Built(&output(at, "efi")));
    disk
}

/// The test image of [`FLIPPED`], built into `at`, and a disk around it
/// whose slot A holds the system with `spoiled` done to it: the UKI's
/// command line, signed as it shipped, names the system as built.
pub(crate) fn with_its_system_spoiled(at: &Path, spoiled: impl Fn(&mut [u8])) -> PathBuf {
    let unpushed = Fitted {
        pushed: false,
        breaking: false,
        sealed: false,
        laid_over: &[],
    };
    let (fitted, _) = version_built(at, "", unpushed, &versions()[0]);
    let beside = at.join("spoiled");
    std::fs::create_dir_all(&beside).expect("a directory for the spoiled system");
    let uki = beside.join("image.efi");
    std::fs::copy(output(at, "efi"), &uki).expect("the UKI");
    for ending in ["root-verity.raw", "loader.efi", "manifest.json"] {
        std::fs::copy(output(at, ending), uki.with_extension(ending))
            .unwrap_or_else(|why| panic!("the {ending}: {why}"));
    }
    let mut system = std::fs::read(output(at, "root.raw")).expect("the system");
    spoiled(&mut system);
    std::fs::write(uki.with_extension("root.raw"), &system).expect("the spoiled system");
    let disk = at.join("spoiled.qcow2");
    around(&disk, &fitted, b"", Starting::Built(&uki));
    disk
}

/// Two builds of one machine in `at`, by one project's keys -- the first's,
/// in `first/keys`, whose db key the firmware enrols: the first on a disk,
/// its system in slot A; the second ready to publish, as `update` says.
pub(crate) fn updated(at: &Path, update: Update) -> Updated {
    updated_breaking(at, update, [false, false])
}

/// [`updated`], the first version's daemon and the second's breaking each
/// claim once it asked them all, as `breaking` says of each.
pub(crate) fn updated_breaking(at: &Path, update: Update, breaking: [bool; 2]) -> Updated {
    updated_from(
        at,
        (update, breaking),
        (&versions()[1], Size::Bytes512, Laying::ByTheTest),
        [&FLIPPED, &FLIPPED],
    )
}

/// Who lays out the disk the first version is on.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Laying {
    /// The test, around the test image, as `atomos test` lays a disk out
    /// ([`laid`]).
    ByTheTest,
    /// The installer: the virtual machine's disk `atomos installer write`
    /// writes from the build (decision 0141), the test image on its ESP in
    /// place of the build's UKI ([`installed`]).
    ByTheInstaller,
}

/// [`updated`], on a disk of `sector` sectors, laid out in them as the
/// installer lays such a disk out (decision 0133) -- by the installer
/// itself, where `laying` says so -- and presented in them.
pub(crate) fn updated_on(at: &Path, update: Update, (sector, laying): (Size, Laying)) -> Updated {
    updated_from(
        at,
        (update, [false, false]),
        (&versions()[1], sector, laying),
        [&FLIPPED, &FLIPPED],
    )
}

/// [`updated_breaking`], the version on the disk `earlier`: a build of that
/// moment, on a disk of `sector` sectors laid out as `laying` says, each
/// version of the machine as `slotted` says -- the one before, the one
/// after.
fn updated_from(
    at: &Path,
    (update, breaking): (Update, [bool; 2]),
    (earlier, sector, laying): (&str, Size, Laying),
    [slotted, slotted_after]: [&Slotted; 2],
) -> Updated {
    let (first, second) = (at.join("first"), at.join("second"));
    let [_, _, later] = versions();
    let none: &'static [(&'static str, &'static str)] = &[];
    let (laid_before, laid_over) = match update {
        Update::LaidOver(files) => (none, files),
        Update::BeforeLaying(files) => (files, none),
        Update::AsBuilt | Update::Spoiled => (none, none),
    };
    let fitted_as = |breaking, laid_over| Fitted {
        pushed: true,
        breaking,
        sealed: false,
        laid_over,
    };
    let (fitted, before) = version_built_braked(
        (slotted, &first),
        "",
        (fitted_as(breaking[0], laid_before), earlier),
        &Braking::default(),
    );
    one_project(&first, &second);
    let (tested, after) = version_built_braked(
        (slotted_after, &second),
        AFTER,
        (fitted_as(breaking[1], laid_over), &later),
        &Braking::default(),
    );
    assert_eq!(
        (before.as_str(), after.as_str()),
        (earlier, later.as_str()),
        "the versions asked for"
    );
    let disk = laid_by(laying, (at, (slotted, &first)), (&fitted, &before), sector);
    let image = publishable(&second, &tested, false);
    if update == Update::Spoiled {
        spoiled_past_its_parity(&image);
    }
    Updated {
        disk,
        second,
        image,
        before,
        after,
        sector,
        installed: fitted,
        slotted: *slotted,
    }
}

/// Two builds of one machine in `at` as [`updated`] makes them, the update
/// as `update` says, each version as `slotted` says -- the one before, the
/// one after -- on a disk the installer lays out: the one disk a pool their
/// forms declare is made on at the first start.
pub(crate) fn updated_on_a_pool(at: &Path, update: Update, slotted: [&Slotted; 2]) -> Updated {
    updated_from(
        at,
        (update, [false, false]),
        (&versions()[1], Size::Bytes512, Laying::ByTheInstaller),
        slotted,
    )
}

/// The version published from `image` spoiled past its parity, its record
/// holding the spoiled system: what an administrator publishes and never
/// starts ([`Update::Spoiled`]).
pub(crate) fn spoiled_past_its_parity(image: &Path) {
    let system_at = image.with_extension("root.raw");
    let mut system = std::fs::read(&system_at).expect("the system");
    for byte in &mut system {
        *byte ^= 0xff;
    }
    std::fs::write(&system_at, &system).expect("the system spoiled");
    held_by_its_record(image, "root", &system);
}

/// A machine of `at` a generation behind: on a disk, the first version;
/// the second built and kept where `atomos publish` keeps the versions it
/// published -- as a publication to another machine of the project left
/// it, the first of its generation -- and the third, of the generation
/// after it, ready to publish, its daemon breaking each claim once it asked
/// them all. Its record says the generation: atomos builds one Debian
/// release, and the next is its record's `base-files` alone here, the
/// package atomos's release is read from while images are laid from Debian.
pub(crate) fn a_generation_behind(at: &Path) -> (Updated, String) {
    let (first, second, third) = (at.join("first"), at.join("second"), at.join("third"));
    let [earliest, earlier, later] = versions();
    let quiet = Fitted {
        pushed: true,
        breaking: false,
        sealed: false,
        laid_over: &[],
    };
    let (fitted, before) = version_built(&first, "", quiet, &earliest);
    one_project(&first, &second);
    one_project(&first, &third);
    let (barrier_image, barrier) = version_built(&second, AFTER, quiet, &earlier);
    let breaking = Fitted {
        breaking: true,
        ..quiet
    };
    let (tested, after) = version_built(&third, AFTER_THAT, breaking, &later);
    assert_eq!(
        [&before, &barrier, &after],
        [&earliest, &earlier, &later],
        "the versions asked for"
    );
    let disk = laid(at, &first, &fitted, Size::Bytes512);
    let barrier_at = publishable(&second, &barrier_image, false);
    kept_as_published(&third.join("keys"), &barrier_at, &barrier);
    let image = publishable(&third, &tested, true);
    (
        Updated {
            disk,
            second: third,
            image,
            before,
            after,
            sector: Size::Bytes512,
            installed: fitted,
            slotted: FLIPPED,
        },
        barrier,
    )
}

/// The build of `at` copied into its `published` directory, its UKI
/// `tested` -- the build's own with the claims' daemon in it, signed with
/// the build's db key -- and its record holding it, and, where `next`,
/// carrying `base-files` at the next major: of the generation after the
/// build's own, as atomos's release is read while images are laid from
/// Debian (`atomos_modules::updates::RELEASE_CARRIER`). The finished build
/// `atomos publish` is handed.
pub(crate) fn publishable(at: &Path, tested: &[u8], next: bool) -> PathBuf {
    let copy = at.join("published");
    std::fs::create_dir_all(&copy).expect("a directory for the copy");
    for ending in ["root.raw", "root-verity.raw", "loader.efi", "manifest.json"] {
        std::fs::copy(output(at, ending), copy.join(format!("image.{ending}")))
            .unwrap_or_else(|why| panic!("the {ending}: {why}"));
    }
    let image = copy.join("image.efi");
    std::fs::write(&image, tested).expect("the tested UKI");
    held_by_its_record(&image, "uki", tested);
    if next {
        let record_at = image.with_extension("manifest.json");
        let mut record: atomos_json::Value =
            atomos_json::from_str(&std::fs::read_to_string(&record_at).expect("the record"))
                .expect("a record");
        let carrier = record["packages"]
            .as_array_mut()
            .expect("its packages")
            .iter_mut()
            .find(|package| package["name"] == "base-files")
            .expect("the record names base-files");
        let major: u32 = carrier["version"]
            .as_str()
            .and_then(|version| version.split('.').next())
            .and_then(|major| major.parse().ok())
            .expect("base-files at a release's number");
        carrier["version"] = atomos_json::Value::String(format!("{}.1", major + 1));
        std::fs::write(&record_at, record.to_string()).expect("the record");
    }
    image
}

/// The record beside the finished build at `image` made to hold `bytes` as
/// its output of `format`.
fn held_by_its_record(image: &Path, format: &str, bytes: &[u8]) {
    let record_at = image.with_extension("manifest.json");
    let mut record: atomos_json::Value =
        atomos_json::from_str(&std::fs::read_to_string(&record_at).expect("the record"))
            .expect("a record");
    let outputs = record["outputs"].as_array_mut().expect("its outputs");
    let output = outputs
        .iter_mut()
        .find(|output| output["format"] == format)
        .unwrap_or_else(|| panic!("the record names its {format}"));
    output["sha256"] =
        atomos_json::Value::String(hex::encode(atomos_cryptography::digest::content(bytes)));
    output["bytes"] = atomos_json::Value::from(bytes.len());
    std::fs::write(&record_at, record.to_string()).expect("the record");
}

/// The finished build at `image`, of `version`, kept under the machine's
/// keys `keys` as `atomos publish` keeps a version it published: its three
/// files under the names a machine asks for, and its record.
fn kept_as_published(keys: &Path, image: &Path, version: &str) {
    let kept = keys.join("published").join(version);
    std::fs::create_dir_all(&kept).expect("a directory for the version");
    for (from, to) in [
        (
            image.with_extension("root.raw"),
            format!("{version}.root.raw"),
        ),
        (
            image.with_extension("root-verity.raw"),
            format!("{version}.root-verity.raw"),
        ),
        (image.to_path_buf(), format!("{version}.efi")),
        (
            image.with_extension("manifest.json"),
            "record.json".to_owned(),
        ),
    ] {
        std::fs::copy(&from, kept.join(to))
            .unwrap_or_else(|why| panic!("{}: {why}", from.display()));
    }
}

/// The acceptance tests' administrator's key, opened.
fn administrator_key() -> atomos_vault::administrator::PrivateKey {
    atomos_vault::administrator::PrivateKey::read(
        &std::fs::read_to_string(ADMINISTRATOR_KEY).expect("the administrator's key"),
        &atomos_secret::SecretBox::new(Box::from(PASSPHRASE)),
    )
    .expect("opened")
}

/// A manifest of the version the build in `at` of `slotted` made, as `atomos publish`
/// signs one for a version it pushes -- its parts held as built, its root
/// hash its UKI's command line's, and what it declares of whom its machine
/// trusts and how it brakes the project's, as the build stamped its digest
/// into the UKI's signed `.osrel` -- signed by the acceptance tests'
/// administrator and kept beside the build: what an approval of the
/// velocity brake names to count a publication's acts against, for a
/// version laid on a disk rather than published (decision 0097).
fn as_published((slotted, at): (&Slotted, &Path)) -> PathBuf {
    use atomos_update::manifest::{Held, Manifest};
    let held_of = |ending: &str| {
        let mut file = std::fs::File::open(output(at, ending)).expect("the part");
        let mut hasher = atomos_cryptography::digest::Hashing::content();
        let bytes = hasher.update_from(&mut file).expect("read");
        Held {
            bytes,
            sha256: hasher.finish(),
        }
    };
    let text = std::fs::read_to_string(output(at, "manifest.json")).expect("the record");
    let record: atomos_json::Value = atomos_json::from_str(&text).expect("a record");
    let uki = std::fs::read(output(at, "efi")).expect("the UKI");
    let declared = declared_by_the_project((slotted, at));
    assert_eq!(
        atomos_update::release::Stated::of_uki(&uki).and_then(|stated| stated.declaration),
        Some(declared.declaration().digest()),
        "the declaration the build stamped into its UKI's .osrel"
    );
    let (project, machine) = slotted.named;
    let manifest = Manifest {
        project: project.to_owned(),
        machine: machine.to_owned(),
        version: atomos_engine::manifest::version(&text).expect("a record that names its version"),
        requires: None,
        root_hash: atomos_update::release::root_hash(&uki)
            .expect("the UKI's command line names its root hash"),
        system: held_of("root.raw"),
        verity: held_of("root-verity.raw"),
        uki: held_of("efi"),
        requirements: atomos_json::from_value(record["requirements"].clone())
            .expect("the record says what the image needs"),
        expires: atomos_vault::administrator::Day::today()
            .days_later(atomos_update::manifest::VALID_DAYS),
        declared,
    };
    let kept = at.join("as-published.manifest");
    std::fs::write(
        &kept,
        manifest.signed(&administrator_key()).expect("signed"),
    )
    .expect("the manifest kept");
    kept
}

/// What the project in `at` declares of whom `slotted` trusts and how it
/// brakes, assembled as `atomos build` and `atomos publish` assemble it
/// (decision 0097): its owners, its recovery key and its brake's limits.
fn declared_by_the_project((slotted, at): (&Slotted, &Path)) -> atomos_update::manifest::Declared {
    use atomos_config::project;
    let file = at.join(project::FILE);
    let shown = file.display().to_string();
    let source = std::fs::read_to_string(&file).expect("the project's file");
    let read = project::read(&shown, &source)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let machines = read
        .machines
        .iter()
        .map(|entry| {
            let path = at.join(entry.file());
            let display = path.display().to_string();
            let source = std::fs::read_to_string(&path).expect("the machine's file");
            let machine = project::image(&display, &source)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            (entry, display, machine)
        })
        .collect();
    let (published, recovery) = project::assemble_every(&read, &shown, machines)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .into_iter()
        .find(|(entry, _, _)| entry.file() == slotted.file_name())
        .and_then(|(_, _, config)| Some((config.published?, config.recovery)))
        .expect("a project that admits an administrator");
    atomos_update::manifest::Declared {
        administrators: published.administrators,
        recovery: recovery.map(|recovery| recovery.key),
        limits: published.brake,
        entries: published.entries,
    }
}

/// The version of noon on the day `days` before the one `version` was
/// built on.
pub(crate) fn days_before(version: &str, days: i64) -> String {
    let day = atomos_update::floor::day_of(version)
        .unwrap_or_else(|| panic!("{version} is of a day"))
        .days_later(-days);
    format!("{}t1200z", day.to_string().replace('-', ""))
}

/// What `machine` -- of [`updated`], its update [`Update::Spoiled`] --
/// said once it fell back: each of three starts of the update failed, said
/// in one sentence with its cause and the version before as what comes next
/// (D-20261224-1352), and PID 1 started the machine again itself after a
/// minute, nobody typing; then the version before, kept and marked good, the
/// update never written again.
pub(crate) fn fell_back_after_three_tries(update: &Updated, machine: &Machine) {
    let stopped = "This version of atomos cannot start: ";
    let next = "the machine starts again in a minute and, once this version's tries are used up, \
                starts the version before.";
    for tries in 1..=3 {
        let said = plain(&machine.waiting_for(
            &format!("{stopped:?} {tries} times, then a restart"),
            Timeout::Scenario.duration(),
            |said| {
                let said = plain(said);
                said.matches(stopped).count() >= tries
                    && after_the_last(&said, stopped).contains("reboot: Restarting system")
            },
        ));
        let sentence = said
            .lines()
            .filter(|line| line.starts_with(stopped))
            .nth(tries - 1)
            .unwrap_or_default();
        assert!(
            said.contains("is corrupted")
                && sentence.starts_with(&format!("{stopped}mounting the root filesystem failed ("))
                && sentence.ends_with(next),
            "{}",
            tail(&said)
        );
    }
    let said = machine.waiting_for(
        &format!("TESTD summary after the last {stopped:?}"),
        Timeout::Boot.duration(),
        |said| after_the_last(&plain(said), stopped).contains("TESTD summary"),
    );
    let booted = after_the_last(&plain(&said), stopped).to_owned();
    assert!(
        booted.contains(&update.verified_before()),
        "the version before did not start again:\n{}",
        tail(&booted)
    );
    held(&booted, &["updates:blessed"]);
    assert_eq!(
        writes_said(&plain(&said)),
        1,
        "written again after its tries"
    );
}

/// QA's gap, as decision 0078 closes it (M9.19): a machine of `at` whose
/// TPM's minimum, in `at`'s `tpm`, was raised to today before it starts --
/// as a version marked good today raised it -- and which runs a version two
/// days older, as an older UKI put back on the ESP is; and ready to
/// publish, a version of yesterday, an administrator's own: newer than the
/// version that runs, and older than the minimum.
pub(crate) fn below_the_minimum(at: &Path) -> Updated {
    let second = at.join("second");
    let [_, _, today] = versions();
    let (yesterday, lowered) = (days_before(&today, 1), days_before(&today, 2));
    let (disk, installed) = on_a_disk_as(at, &lowered);
    let pushed = Fitted {
        pushed: true,
        breaking: false,
        sealed: false,
        laid_over: &[],
    };
    let (tested, after) = version_built(&second, AFTER, pushed, &yesterday);
    assert_eq!(after, yesterday, "the version asked for");
    minimum_kept(at, &today);
    let image = publishable(&second, &tested, false);
    Updated {
        disk,
        second,
        image,
        before: lowered,
        after,
        sector: Size::Bytes512,
        installed,
        slotted: FLIPPED,
    }
}

/// A machine of `at` built as the version `version` -- an older release --
/// on a disk ([`laid`]); the second build's keys the first's. The disk,
/// and the UKI it starts.
fn on_a_disk_as(at: &Path, version: &str) -> (PathBuf, Vec<u8>) {
    let (first, second) = (at.join("first"), at.join("second"));
    let pushed = Fitted {
        pushed: true,
        breaking: false,
        sealed: false,
        laid_over: &[],
    };
    let (fitted, built) = version_built(&first, "", pushed, version);
    assert_eq!(built, version, "the version asked for");
    one_project(&first, &second);
    (laid(at, &first, &fitted, Size::Bytes512), fitted)
}

/// The disk of `at` the build in `first` of `slotted` is started from, its
/// UKI `fitted`, of `version`, laid out in `sector` sectors as `laying`
/// says: by the test ([`laid`]) or by the installer ([`installed`]).
fn laid_by(
    laying: Laying,
    (at, (slotted, first)): (&Path, (&Slotted, &Path)),
    (fitted, version): (&[u8], &str),
    sector: Size,
) -> PathBuf {
    match laying {
        Laying::ByTheTest => laid(at, first, fitted, sector),
        Laying::ByTheInstaller => installed(at, (slotted, first), (fitted, version), sector),
    }
}

/// The disk of `at` the build in `first` is started from, its UKI `fitted`
/// -- the build's, the test's daemon fitted in -- its system in slot A, as
/// `atomos test` lays a disk out. The disk.
pub(crate) fn laid(at: &Path, first: &Path, fitted: &[u8], sector: Size) -> PathBuf {
    let disk = at.join("disk.qcow2");
    around_in(
        (&disk, sector),
        fitted,
        b"",
        Starting::Built(&output(first, "efi")),
    );
    disk
}

/// The disk of the build in `first` of `slotted`, of `version`, as `atomos
/// installer write` writes the virtual machine's into `at/installed.img`
/// -- or, where its vault opens at boot, which the installer refuses, as
/// the test lays it out ([`its_disk`]) -- a partition for each of its pools
/// after its slots -- laid out in
/// `sector` sectors (decision 0141), and over it, as `atomos test` starts a
/// disk, its ESP again with the test image `fitted` in place of the build's
/// UKI: what a machine there starts from, as one disk.
fn installed(
    at: &Path,
    (slotted, first): (&Slotted, &Path),
    (fitted, version): (&[u8], &str),
    sector: Size,
) -> PathBuf {
    let written = at.join("installed.img");
    // A machine whose vault opens at boot, which the installer refuses, is
    // laid out by the test as `atomos test` lays it ([`its_disk`]).
    if let Some(said) = its_disk(
        first,
        (&first.join(slotted.file_name()), slotted.machine()),
        (&written, sector),
        fitted,
    ) {
        assert!(
            said.contains(&format!("{} {version}", slotted.machine())),
            "{said}"
        );
    }
    assert_eq!(
        atomos_image::read::esp(&written)
            .expect("the ESP of the disk written")
            .sector,
        sector,
        "the sectors the disk is laid out in"
    );
    let disk = at.join("disk.qcow2");
    // The partitions it may create its pools on, as the installer listed
    // them on the ESP the overlay holds again (Q-370).
    around(
        &disk,
        fitted,
        &listed_on(&written),
        Starting::Disk(&written),
    );
    disk
}

/// How many days before today a test builds the version it lowers a
/// machine to where nothing but its own moment could admit it -- the record
/// of the last version marked good lost, the minimum ahead of the clock
/// (decision 0094, amended 2026-12-23): a day past the
/// [`atomos_update::floor::RECENT`] days, so that it is older whatever hour
/// of today the machine's clock is at.
const OLDER: i64 = atomos_update::floor::RECENT + 1;

/// How many days before today a test builds a version its own moment
/// admits there: a day within the [`atomos_update::floor::RECENT`] days, so
/// that a machine whose clock passed midnight since the test began still
/// admits it.
const RECENT: i64 = atomos_update::floor::RECENT - 1;

/// The first words of what the check of the boot's assessment says of a
/// record the TPM holds none of: never laid by atomos Setup, or taken away
/// since ([`atomos_update::floor::Lost::Absent`]).
const NONE_HELD: &str = "the TPM holds none at its index, which atomos Setup lays as it installs \
                         the machine and nothing at run time does";

/// What the check of the boot's assessment says, in one line, of the
/// minimum's counter the TPM holds none of: nothing at run time defines it,
/// and the way to lay it named (`atomos_tpm::Error::Missing`).
const MINIMUM_MISSING: [&str; 2] = [
    "the TPM holds no NV index at the handle of the minimum version's counter, 0x01a70001: \
     atomos Setup defines it as it installs the machine, and nothing defines it again at run \
     time",
    "installing the machine with atomos Setup lays it",
];

/// What a start says where no record could be written once its version is
/// marked good -- none at the record's handle, nothing at run time defining
/// one (decision 0094 as amended 2026-12-26) -- of `version`.
fn unrecorded(version: &str) -> [String; 2] {
    [
        "is recorded by nothing on the machine: atomos Setup lays the record as it installs it"
            .to_owned(),
        format!("{version} is not recorded as the last version marked good"),
    ]
}

/// A machine started from a version older than what it is held to: the
/// machine, the version its own image says it is, and what `atomos-init`
/// says on every start of it ([`verified`]).
pub(crate) struct Lowered {
    /// The machine.
    pub(crate) machine: Machine,
    /// The version its image says.
    pub(crate) version: String,
    /// What `atomos-init` says on each of its starts.
    pub(crate) verified: String,
}

/// A machine of `at` on trial below its TPM's minimum (decision 0078): built
/// as a version of two days before, its TPM's minimum today's, its UKI on
/// the ESP with three tries -- as an older image put in place to be started
/// on trial is -- started, on QEMU's network alone, its daemon told the
/// claims the trial breaks.
pub(crate) fn on_trial_below_the_minimum(at: &Path) -> Lowered {
    let [_, _, today] = versions();
    let lowered = days_before(&today, 2);
    started_on_trial(at, &lowered, &[(&lowered, "+3")])
}

/// [`on_trial_below_the_minimum`], and beside it on the ESP, counting no
/// boots, the same UKI's copy under the name of a version of three days
/// before -- as the writer leaves the version before, never renamed, here
/// one whose image says the same older version and so fails the check too.
/// systemd-boot starts it after the three tries: of one version, the later
/// name first, and one with no tries left last.
fn on_trial_below_the_minimum_and_the_version_before(at: &Path) -> Lowered {
    let [_, _, today] = versions();
    let (lowered, before) = (days_before(&today, 2), days_before(&today, 3));
    started_on_trial(at, &lowered, &[(&lowered, "+3"), (&before, "")])
}

/// What the TPM of a machine of [`below_the_last_proven`] holds beside its
/// counter, ahead of the clock (decision 0094).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recorded {
    /// Today's version, the last marked good, as atomos Setup records it
    /// as it installs the machine with that version: under the Secure Boot
    /// state the machine's start measures ([`recorded_by_its_installation`]).
    Today,
    /// Nothing: the record taken away beside the counted counter, by a
    /// system that holds the owner's empty authorization.
    TakenAway,
    /// Nothing, and no counter of atomos's: after the installation, both
    /// taken away and another counter pumped ahead, by a system that holds
    /// the owner's empty authorization -- where a start once defined the
    /// counter again, ahead of the clock, and made the record as none, and
    /// none let any version pass (decision 0094). Nothing at run time
    /// defines either now (decision 0094 as amended 2026-12-26): the
    /// minimum is said missing, and the check fails closed.
    TakenAwayWithTheCounter,
    /// An index of the record's attributes, written under another Secure
    /// Boot state than the machine's: by the host, which measured none --
    /// as another system the firmware starts writes one.
    ElsewhereWritten,
}

/// How the version below the record is started: on trial, as the writer
/// puts a version in place, or chosen from the boot menu, uncounted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Chosen {
    /// Its UKI named with three tries.
    OnTrial,
    /// Its UKI named as built, counting nothing: what a start chosen by
    /// hand from the boot menu is.
    FromTheMenu,
}

/// The rollback the record exists for (decision 0094): a machine of `at`
/// built as an older version -- a release as old, its signatures valid: of
/// two days before where today's version is recorded, and, where the record
/// is lost, of [`OLDER`] days before, older than its own moment admits it
/// by -- started as `chosen` says, whose TPM's counter ran thirty-one days
/// ahead of the clock, as the residual risk of decision 0078 leaves it, so
/// that the minimum is not enforced; beside it the record as `recorded`
/// says. Started on QEMU's network alone, its daemon told the claims the
/// start breaks.
pub(crate) fn below_the_last_proven(at: &Path, (recorded, chosen): (Recorded, Chosen)) -> Lowered {
    let [_, _, today] = versions();
    let days = if recorded == Recorded::Today {
        2
    } else {
        OLDER
    };
    let lowered = days_before(&today, days);
    let ahead = days_before(&today, -31);
    let (named, failing): (&[(&str, &str)], &[&str]) = match chosen {
        Chosen::OnTrial => (&[(&lowered, "+3")], &UNPROVEN),
        Chosen::FromTheMenu => (&[(&lowered, "")], &BELOW_THE_RECORD),
    };
    started_on_trial_held(at, (&lowered, named), failing, || match recorded {
        Recorded::Today => {
            recorded_by_its_installation(at, &today);
            minimum_counted_to(at, &ahead);
        }
        Recorded::TakenAway => {
            minimum_kept(at, &ahead);
            record_written_elsewhere(at, &lowered);
            record_taken_away(at);
        }
        Recorded::TakenAwayWithTheCounter => {
            minimum_kept(at, &today);
            minimum_taken_away(at);
            counter_ran_ahead(at, &ahead);
        }
        Recorded::ElsewhereWritten => {
            minimum_kept(at, &ahead);
            record_written_elsewhere(at, &lowered);
        }
    })
}

/// What `started` -- [`below_the_last_proven`] on trial -- said on trial and
/// on the start after it: the minimum ahead of the clock not enforced, and
/// the version held in its place to the record -- below today's version
/// recorded, or, where the record was taken away or written under another
/// Secure Boot state, older than its own moment admits it by; or, the
/// counter taken away, the minimum said missing and the check failed
/// closed, with no record held to -- never marked good, and started again
/// at once, a try counted off ([`FELL_BACK`]).
pub(crate) fn fell_back_below_the_last_proven(started: &Lowered, recorded: Recorded) -> String {
    let Lowered {
        machine,
        version,
        verified,
    } = started;
    let two_boots = Timeout::Boot.duration() * 2;
    let said = plain(
        &machine.waiting_for(&format!("{verified:?} twice"), two_boots, |said| {
            plain(said).matches(verified.as_str()).count() >= 2
        }),
    );
    let first = &said[..said.rfind(verified.as_str()).unwrap_or(said.len())];
    // The minimum's own entry says what a version on trial is held to; a
    // minimum missing says only how to lay it.
    let held = if recorded == Recorded::TakenAwayWithTheCounter {
        MINIMUM_MISSING.iter().all(|told| first.contains(told))
    } else {
        has_entry(
            first,
            "version-below-last-marked-good",
            &[version.as_str(), held_below(recorded)],
        )
    };
    assert!(held && has_entry(first, FELL_BACK, &[]), "{}", tail(first));
    assert!(
        first.contains("reboot: Restarting system")
            && !reported(first)
                .iter()
                .any(|line| line.starts_with("TESTD ok updates:blessed ")),
        "a version marked good below the last one recorded:\n{}",
        tail(first)
    );
    said
}

/// What the check of the boot's assessment names, in its entry of a
/// version below what `recorded` leaves: the record of today's version --
/// held first, whatever the minimum -- or, ahead of the clock, with no
/// record to hold it to, the cause the TPM gave.
fn held_below(recorded: Recorded) -> &'static str {
    match recorded {
        Recorded::Today => "as the day of the last version this machine ran and marked good",
        Recorded::TakenAway | Recorded::TakenAwayWithTheCounter => NONE_HELD,
        Recorded::ElsewhereWritten => {
            "the index there was written under another Secure Boot state than this start's"
        }
    }
}

/// What `started` -- [`below_the_last_proven`] chosen from the boot menu,
/// today's version recorded -- said once its boot was reported, and what
/// its TPM holds once it is shut down: the start below the record said at
/// the critical priority and not started again -- nothing falls back from a
/// start chosen by hand (decision 0078) -- no minimum raised and nothing
/// recorded, and the record still today's version's day.
pub(crate) fn said_below_the_last_proven(started: Lowered, at: &Path) -> String {
    let Lowered {
        mut machine,
        version,
        verified,
    } = started;
    let [_, _, today] = versions();
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after the last {verified:?}"),
        Timeout::Scenario.duration(),
        |said| after_the_last(&plain(said), &verified).contains("TESTD summary"),
    ));
    let booted = after_the_last(&said, &verified);
    crate::acceptance::booted::failed_as_told(booted, &BELOW_THE_RECORD);
    assert!(
        has_entry(
            booted,
            "version-below-last-marked-good",
            &[version.as_str(), held_below(Recorded::Today)]
        ),
        "{}",
        tail(booted)
    );
    assert_eq!(
        said.matches(&verified).count(),
        1,
        "started again:\n{}",
        tail(&said)
    );
    let raise = atomos_config::schema::update::RAISE;
    assert!(
        booted.contains(&format!("Dependency failed for {raise}"))
            && !booted.contains(&format!("Finished {raise}"))
            && entries(booted, "marked-good-recorded").next().is_none(),
        "raised from a start below the record:\n{}",
        tail(booted)
    );
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the machine shut down");
    let day = atomos_update::floor::day_of(&today).expect("a day");
    assert_eq!(
        record_in(at),
        Some(
            atomos_image::floor::count(day.number())
                .to_be_bytes()
                .to_vec()
        ),
        "the record moved"
    );
    said
}

/// The breaker of the refusal of [`below_the_last_proven`] where the record
/// is lost (decision 0094, amended 2026-12-23): a machine of `at` on trial,
/// built as a version of [`RECENT`] days before -- within the days its own
/// moment, signed in its image, admits it by -- whose TPM's counter ran
/// thirty-one days ahead of the clock and whose record of the last version
/// marked good was taken away beside it, as [`Recorded::TakenAway`] leaves it.
/// Started on QEMU's network alone, its daemon told the claims a start
/// below the minimum breaks.
pub(crate) fn recent_with_the_record_taken_away(at: &Path) -> Lowered {
    let [_, _, today] = versions();
    let recent = days_before(&today, RECENT);
    let ahead = days_before(&today, -31);
    started_on_trial_held(at, (&recent, &[(&recent, "+3")]), &UNPROVEN, || {
        minimum_kept(at, &ahead);
        record_written_elsewhere(at, &recent);
        record_taken_away(at);
    })
}

/// What `started` -- [`recent_with_the_record_taken_away`] -- said once its
/// boot was reported: the minimum said ahead of the clock and not enforced,
/// the record said lost and the version passed by its own signed moment, a
/// warning; marked good and started once -- no machine locked out by a
/// record taken away -- and the record said written by nothing, as nothing
/// at run time defines it again (decision 0094 as amended 2026-12-26): its
/// claim failing, as told.
pub(crate) fn passed_by_its_own_moment(started: &Lowered) -> String {
    let Lowered {
        machine,
        version,
        verified,
    } = started;
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after the last {verified:?}"),
        Timeout::Scenario.duration(),
        |said| after_the_last(&plain(said), verified).contains("TESTD summary"),
    ));
    let booted = after_the_last(&said, verified);
    for (message, data) in [
        ("minimum-ahead-of-clock", vec![]),
        ("admitted-by-its-moment", vec![version.as_str(), NONE_HELD]),
    ] {
        assert!(
            has_entry(booted, message, &data),
            "{message}:\n{}",
            tail(booted)
        );
    }
    // Nothing at run time records the version: atomos Setup does, as it
    // installs the machine (decision 0094 as amended 2026-12-26).
    for told in unrecorded(version) {
        assert!(booted.contains(&told), "{told}:\n{}", tail(booted));
    }
    held(booted, &["updates:blessed", "updates:slot"]);
    crate::acceptance::booted::failed_as_told(booted, &["updates:recorded"]);
    assert!(
        !booted.contains("reboot: Restarting system"),
        "{}",
        tail(booted)
    );
    assert_eq!(
        said.matches(verified.as_str()).count(),
        1,
        "started again:\n{}",
        tail(&said)
    );
    said
}

/// What fails where the version that runs is below the record of the last
/// version proven -- chosen from the boot menu, or with the record taken
/// away -- as its daemon is told: its minimum and its record, and nothing
/// of its slot or blessing, which hold (measured 2026-12-23).
pub(crate) const BELOW_THE_RECORD: [&str; 2] = ["updates:floor", "updates:recorded"];

/// What fails where a version runs that is no version proven for the
/// machine -- one started under a name no version has, or one on trial
/// below what the machine's TPM holds -- as its daemon is told: neither its
/// slot nor its record, its blessing nor its minimum holds.
const UNPROVEN: [&str; 4] = [
    "updates:floor",
    "updates:recorded",
    "updates:blessed",
    "updates:slot",
];

/// The breaker of the name nothing signs (decision 0078, amended
/// 2026-12-23): a machine of `at` on trial, built as a version of two days
/// before -- an older release, its signatures valid -- whose UKI was renamed
/// on the ESP to today's version, newer than the TPM's minimum, with three
/// tries, as an older image put in place under a newer name to be started
/// on trial is; started as [`on_trial_below_the_minimum`] is. What it is
/// held to is the version its own image says.
pub(crate) fn on_trial_renamed_newer(at: &Path) -> Lowered {
    let [_, _, today] = versions();
    let lowered = days_before(&today, 2);
    started_on_trial(at, &lowered, &[(&today, "+3")])
}

/// Review 3's breaker of the name a check reads past (decision 0078,
/// amended 2026-12-23): a machine of `at`, built as a version of two days
/// before, its TPM's minimum today's, whose UKI was written on the ESP as
/// `atomos_<today>+x.efi` -- today's version's name with a suffix
/// systemd-boot does not count -- and made `loader.conf`'s `default`:
/// started uncounted under a newer version's name. Started on QEMU's
/// network alone. What it is held to is the version its own image says.
pub(crate) fn uncounted_under_an_irregular_name(at: &Path) -> Lowered {
    let [_, _, today] = versions();
    let lowered = days_before(&today, 2);
    let first = at.join("first");
    let (disk, installed) = on_a_disk_as(at, &lowered);
    let conf = at.join("loader.conf");
    std::fs::write(&conf, "default atomos_*+x.efi\n").expect("loader.conf");
    on_the_esp(
        &disk,
        &[
            (
                "/usr/bin/mren",
                vec![
                    format!("::/{}", atomos_image::disk::boot_image(&lowered)),
                    format!(
                        "::/{}/atomos_{today}+x.efi",
                        atomos_image::disk::BOOT_IMAGES
                    ),
                ],
            ),
            ("/usr/bin/mmd", vec!["::/loader".to_owned()]),
            (
                "/usr/bin/mcopy",
                vec![
                    conf.display().to_string(),
                    "::/loader/loader.conf".to_owned(),
                ],
            ),
        ],
    );
    std::fs::remove_file(&conf).expect("the copy removed");
    minimum_kept(at, &today);
    let own = its_vault_s_passphrase(at, &FLIPPED);
    let machine = Machine::start(
        &enrolled_firmware(&first.join("keys"), at),
        at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            cards: vec![card("52:54:00:00:06:01", Some(0x10), user_network())],
            // Beside its passphrase, the image's key the stand-in for atomos
            // Setup installs its vault with at the first start
            // (D-20261224-0120).
            credentials: [
                credential("atomos.vault", &own),
                setup_credential(&first, &own),
            ]
            .into_iter()
            .chain(qemu::failing(&UNPROVEN))
            .collect(),
            ..described(at)
        },
    );
    Lowered {
        machine,
        version: lowered,
        verified: verified(&installed),
    }
}

/// What `started` -- [`uncounted_under_an_irregular_name`] -- said once its
/// boot was reported: the version its own image says, below the minimum,
/// the check of the boot's assessment failed for it, nothing raised, and
/// the machine started once -- nothing falls back from a start that counts
/// nothing (decision 0078).
pub(crate) fn refused_under_an_irregular_name(started: &Lowered) -> String {
    let Lowered {
        machine,
        version,
        verified,
    } = started;
    let said = plain(
        &machine.waiting_for("TESTD summary", Timeout::Scenario.duration(), |said| {
            plain(said).contains("TESTD summary")
        }),
    );
    crate::acceptance::booted::failed_as_told(&said, &UNPROVEN);
    assert!(
        has_entry(&said, "version-below-minimum", &[version.as_str()]),
        "{}",
        tail(&said)
    );
    assert!(
        entries(&said, "minimum-raised").next().is_none(),
        "raised:\n{}",
        tail(&said)
    );
    assert!(
        !reported(&said)
            .iter()
            .any(|line| line.starts_with("TESTD ok updates:floor ")),
        "the minimum's check held:\n{}",
        tail(&said)
    );
    assert!(
        !said.contains("reboot: Restarting system"),
        "{}",
        tail(&said)
    );
    assert_eq!(
        said.matches(verified.as_str()).count(),
        1,
        "{}",
        tail(&said)
    );
    said
}

/// A machine of `at` built as the version `built`, its UKI then named on
/// the ESP as `named` says ([`counted`]), its TPM's minimum today's,
/// started on QEMU's network alone, its daemon told the claims a trial
/// below the minimum breaks.
fn started_on_trial(at: &Path, built: &str, named: &[(&str, &str)]) -> Lowered {
    let [_, _, today] = versions();
    started_on_trial_held(at, (built, named), &UNPROVEN, || minimum_kept(at, &today))
}

/// [`started_on_trial`], its TPM given what `held` gives it in place of
/// today's minimum.
fn started_on_trial_held(
    at: &Path,
    (built, named): (&str, &[(&str, &str)]),
    failing: &[&str],
    held: impl FnOnce(),
) -> Lowered {
    let (disk, installed) = on_a_disk_as(at, built);
    counted(&disk, built, named);
    held();
    let own = its_vault_s_passphrase(at, &FLIPPED);
    let machine = Machine::start(
        &enrolled_firmware(&at.join("first/keys"), at),
        at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            cards: vec![card("52:54:00:00:06:01", Some(0x10), user_network())],
            // Beside its passphrase, the image's key the stand-in for atomos
            // Setup installs its vault with at the first start
            // (D-20261224-0120).
            credentials: [
                credential("atomos.vault", &own),
                setup_credential(&at.join("first"), &own),
            ]
            .into_iter()
            .chain(qemu::failing(failing))
            .collect(),
            ..described(at)
        },
    );
    Lowered {
        machine,
        version: built.to_owned(),
        verified: verified(&installed),
    }
}

/// The UKI of `version` on `disk`'s ESP -- the test's, with its parts --
/// named as `named` says, each a version and its count: `+3`, as
/// `atomos-update` names a version it wrote, whose starts systemd-boot
/// counts; or none, as it leaves the version before, and as built, the
/// start counted by nothing. The first by renaming it, where its name
/// changes, each after by a copy of it. Renamed in place, as the writer
/// puts a UKI in place: atomos's FAT writer dates every entry, as the
/// firmware's driver asks of one systemd-boot renames to count a try. A slot keeps the
/// version's own name: a partition's carries no count.
pub(crate) fn counted(disk: &Path, version: &str, named: &[(&str, &str)]) {
    let image = |(version, count): (&str, &str)| {
        format!(
            "::/{}/atomos_{version}{count}.efi",
            atomos_image::disk::BOOT_IMAGES
        )
    };
    let (first, copies) = named.split_first().expect("a name at least");
    let mut steps = Vec::new();
    if *first != (version, "") {
        steps.push((
            "/usr/bin/mren",
            vec![
                format!("::/{}", atomos_image::disk::boot_image(version)),
                image(*first),
            ],
        ));
    }
    for copy in copies {
        steps.push(("/usr/bin/mcopy", vec![image(*first), image(*copy)]));
    }
    on_the_esp(disk, &steps);
}

/// Each of `steps` -- an mtools program and its arguments -- done inside
/// `disk`'s ESP, where the partition table says it lies; the qcow2 disk
/// read out raw for them with `qemu-img` and written back.
pub(crate) fn on_the_esp(disk: &Path, steps: &[(&str, Vec<String>)]) {
    use std::io::Read as _;
    let raw = disk.with_extension("raw");
    let converted = |from: &Path, (format, to): (&str, &Path)| {
        let out = atomos_testkit::run::command("/usr/bin/qemu-img")
            .args(["convert", "-O", format])
            .args([from, to])
            .output()
            .expect("qemu-img runs");
        assert!(
            out.status.success(),
            "{} as {format}: {out:?}",
            from.display()
        );
    };
    converted(disk, ("raw", &raw));
    // In the sectors the disk is laid out in, 512 bytes or 4096.
    let sector = atomos_image::read::sector(&raw).expect("a disk laid out in its sectors");
    let mut front = vec![0; gpt::front_bytes(sector)];
    std::fs::File::open(&raw)
        .and_then(|mut file| file.read_exact(&mut front))
        .expect("the disk's table");
    let esp = gpt::read(&front, sector)
        .expect("a partition table")
        .held()
        .into_iter()
        .find(|partition| partition.kind == Kind::EfiSystem.guid())
        .expect("an ESP");
    let esp = format!("{}@@{}", raw.display(), esp.extent.first() * sector.bytes());
    for (tool, arguments) in steps {
        let out = atomos_testkit::run::command(tool)
            .arg("-i")
            .arg(&esp)
            .args(arguments)
            .output()
            .expect("mtools run");
        assert!(out.status.success(), "{tool} {arguments:?}: {out:?}");
    }
    converted(&raw, ("qcow2", disk));
    std::fs::remove_file(&raw).expect("the copy removed");
}

/// What systemd says where the reboot a writer's success or the
/// fallback's starts finds no reason left in
/// `atomos_config::schema::update::RESTART`: skipped by its condition, the
/// machine not started again. systemd 257 says it as `<unit> -
/// <description> skipped, unmet condition check <condition>`; the
/// reboot's is the one unit with this condition, so its end names it.
const REBOOT_SKIPPED: &str =
    "skipped, unmet condition check ConditionDirectoryNotEmpty=/run/atomos-update-restart";

/// The message `atomos-update trial` says as it leaves its reason to start
/// the machine again: a version on trial whose boot did not complete.
const FELL_BACK: &str = "trial-fall-back";

/// What `started` -- [`on_trial_below_the_minimum`], or
/// [`on_trial_renamed_newer`], whatever name its UKI was given -- said on
/// trial, and on the start after it: the check of the boot's assessment
/// failed for the minimum, the version its own image says below it, the
/// version never marked good, and the machine started again at once, a try
/// counted off -- two boots within less than the trial window, which a boot
/// that hangs alone waits out (decision 0078).
pub(crate) fn fell_back_below_the_minimum(started: &Lowered) -> String {
    let Lowered {
        machine,
        version,
        verified,
    } = started;
    // The trial window, a quarter of an hour as a scenario is.
    assert_eq!(atomos_config::schema::update::TRIAL_WINDOW, "15min");
    let two_boots = Timeout::Boot.duration() * 2;
    assert!(two_boots < Timeout::Scenario.duration(), "{two_boots:?}");
    let said = plain(
        &machine.waiting_for(&format!("{verified:?} twice"), two_boots, |said| {
            plain(said).matches(verified.as_str()).count() >= 2
        }),
    );
    assert!(
        said.matches(verified.as_str()).count() >= 2,
        "not started again within {two_boots:?}, less than the trial window:\n{}",
        tail(&said)
    );
    let first = &said[..said.rfind(verified.as_str()).unwrap_or(said.len())];
    assert!(
        has_entry(first, "version-below-minimum", &[version.as_str()]),
        "{}",
        tail(first)
    );
    assert!(
        first.contains("reboot: Restarting system"),
        "{}",
        tail(first)
    );
    // Decided by the fallback, confined, which left its reason for the
    // reboot (decision 0067, as amended 2026-12-23).
    assert!(has_entry(first, FELL_BACK, &[]), "{}", tail(first));
    assert!(
        !reported(first)
            .iter()
            .any(|line| line.starts_with("TESTD ok updates:blessed ")),
        "marked good below the minimum:\n{}",
        tail(first)
    );
    said
}

/// Decision 0067, stage 3: a machine of `at` on trial, the check of the
/// boot's assessment failing on the version on trial and on the version
/// before -- each below the TPM's minimum, as a fault of the machine's own
/// fails both ([`on_trial_below_the_minimum_and_the_version_before`]) --
/// and what it said: the image started four times, the version on trial's
/// three tries, each ended by the check, and then the version before, which
/// counts no boots -- the update never renamed it (roadmap M9.84) -- its
/// check failing too, which `atomos-update`'s fallback says once at the
/// highest priority, the versions named and what a person can do (decision
/// 0067, amended 2026-12-27); and there the machine stays, its boot no trial
/// that anything starts it again for, and starts no more within a minute
/// after: a stable state, never a loop of restarts (decision 0067).
pub(crate) fn stayed_once_both_versions_failed(at: &Path) {
    let Lowered {
        machine,
        version,
        verified,
    } = on_trial_below_the_minimum_and_the_version_before(at);
    let below = format!("{version} runs, and this machine's TPM holds a minimum version of");
    // Said by the fallback the failed read of the minimum starts, as the
    // journal puts it on the console: under the program's name and process,
    // never the program's own line on its standard error alone.
    let who =
        format!("{version} runs, its boot counted by nothing, and a check of the boot failed");
    let stays = format!("{version} ran out of its tries here: no version on the ESP completes");
    let said = plain(&machine.waiting_for(
        &format!("{verified:?} four times, {below:?} and {stays:?} after the last"),
        Timeout::Scenario.duration(),
        |said| {
            let said = plain(said);
            let last = after_the_last(&said, &verified);
            said.matches(&verified).count() >= 4 && last.contains(&below) && last.contains(&stays)
        },
    ));
    assert_eq!(said.matches(&verified).count(), 4, "{}", tail(&said));
    // Each start held below the minimum: the three on trial, and the last,
    // under the version before's name, as its own image says it.
    let starts = said.match_indices(&verified).map(|(at, _)| at).skip(1);
    let mut from = 0;
    for to in starts.chain([said.len()]) {
        assert!(
            has_entry(
                &said[from..to],
                "version-below-minimum",
                &[version.as_str()]
            ),
            "{}",
            tail(&said[from..to])
        );
        from = to;
    }
    // Said on the last start alone, and once, by the fallback.
    assert_eq!(said.matches(&stays).count(), 1, "{}", tail(&said));
    let last = after_the_last(&said, &verified);
    assert!(last.contains(&who), "{who}:\n{}", tail(last));
    // As the catalogue's message of it (decision 0256).
    assert!(has_entry(last, "trial-stayed", &[]), "{}", tail(last));
    // Started no more.
    let after = plain(
        &machine
            .try_waiting_for(Timeout::Start.duration(), |said| {
                plain(said).matches(&verified).count() > 4
            })
            .unwrap_or_else(|unheard| unheard.said),
    );
    let restarted = after_the_last(&after, &stays);
    assert!(
        after.matches(&verified).count() == 4
            && after.matches(&stays).count() == 1
            && !restarted.contains("reboot: Restarting system"),
        "started again after the version before's start, or said again:\n{}",
        tail(&after)
    );
}

/// A machine of `at` an administrator pushes a version to, as [`updated`]
/// makes it, whose TPM holds an owner authorization another system set
/// before the machine was installed: neither systemd makes the storage key
/// nor atomos Setup -- stood in for at the first start -- lays atomos's
/// indices.
pub(crate) fn with_the_tpm_s_owner_elsewhere(at: &Path) -> Updated {
    let update = updated(at, Update::AsBuilt);
    seeded(at, &[("tpm2_changeauth", &["-c", "o", "another-system-s"])]);
    update
}

/// What `started` -- [`with_the_tpm_s_owner_elsewhere`] -- said once its
/// boot was reported and the version pushed: the cause named, by Setup's
/// act and by the unit that reads the minimum, the publication cut short
/// with the writer never started, and nothing written.
pub(crate) fn said_the_owner_is_elsewhere(update: &Updated, started: &Started) -> String {
    let machine = &started.machine;
    let cause = "the TPM's owner hierarchy has an authorization nothing on this machine was \
                 given -- another system set it";
    until_said(machine, "TESTD summary", Timeout::Scenario.duration());
    let (published, publication) = update.publishing(started.port).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    // The writer never starts: the unit it needs first, which keeps the
    // brake's anchor, fails for the same cause -- so the receiver ends the
    // connection with nothing written, and the administrator is pointed at
    // the machine's journal.
    assert!(
        publication.contains(&format!(
            "{} ended the connection for",
            update.slotted.machine()
        )) && publication.contains("nothing it said is taken; its journal says why"),
        "{publication}"
    );
    until_said(
        machine,
        "ended before the writer said what it did",
        Timeout::Answer.duration(),
    );
    let said = plain(&machine.waiting_for(
        &format!("{cause:?} twice"),
        Timeout::Answer.duration(),
        |said| plain(said).matches(cause).count() >= 2,
    ));
    // Setup's act -- its stand-in's own line, by its message's name --
    // refused for that cause, and nothing at run time lays what it could
    // not (decision 0094 as amended 2026-12-26).
    let failed = format!("[{}] ", TEST_SETUP_FAILED.name);
    assert!(
        said.lines()
            .any(|line| line.contains(&failed) && line.contains(cause)),
        "the stand-in for Setup never said {cause:?}:\n{}",
        tail(&said)
    );
    assert!(
        said.contains("atomos Setup lays none of atomos's NV indices, until the TPM is cleared"),
        "{}",
        tail(&said)
    );
    assert_eq!(writes_said(&said), 0, "written without the minimum");
    assert_eq!(said.matches(&update.verified_before()).count(), 1);
    said
}

/// A machine of `at` an administrator pushes a version to, as [`updated`]
/// makes it, whose TPM had a counter of another program's counted thirty
/// days past tomorrow and taken away: atomos Setup, stood in for at the
/// first start, defines atomos's above it, ahead of the clock (decision
/// 0078, "The residual risk").
pub(crate) fn with_a_counter_ahead(at: &Path) -> Updated {
    let update = updated(at, Update::AsBuilt);
    counter_ran_ahead(at, &days_before(&update.before, -31));
    update
}

/// The TPM of the machine started in `at` ([`seeded`]) given a counter of
/// another program's, counted to the day of `version` and taken away: the
/// counter atomos defines after it starts above it (decision 0078, "The
/// residual risk").
fn counter_ran_ahead(at: &Path, version: &str) {
    let ahead = atomos_update::floor::day_of(version).expect("a day");
    let other = "0x1800200";
    let attributes = format!("{:#x}", atomos_tpm_model::NvIndex::Minimum.attributes());
    let define = [other, "-C", "o", "-s", "8", "-a", attributes.as_str()];
    let (increment, undefine) = (["-C", other, other], [other, "-C", "o"]);
    let mut seed: Vec<(&str, &[&str])> = vec![("tpm2_nvdefine", &define)];
    for _ in 0..atomos_image::floor::count(ahead.number()) {
        seed.push(("tpm2_nvincrement", &increment));
    }
    seed.push(("tpm2_nvundefine", &undefine));
    seeded(at, &seed);
}

/// What `started` -- [`with_a_counter_ahead`] -- said once the version
/// pushed to it started: the version on the disk recorded by atomos Setup
/// as it installed the machine -- the record beside the counter of its
/// day, as a machine installed on a TPM whose counters ran ahead has it
/// (decision 0094 as amended 2026-12-26) -- the minimum said ahead of the
/// clock and not enforced, the version written all the same, started and
/// marked good -- of the same day as the version before it, so the record
/// held, and nothing to record again -- and the publication done.
pub(crate) fn taken_with_the_minimum_ahead(update: &Updated, started: &Started) -> String {
    let machine = &started.machine;
    until_said(machine, "TESTD summary", Timeout::Scenario.duration());
    let publishing = update.publishing(started.port);
    let running = update.verified_after();
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after the last {running:?}"),
        Timeout::Scenario.duration(),
        |said| after_the_last(&plain(said), &running).contains("TESTD summary"),
    ));
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    assert!(
        has_entry(&said, "minimum-ahead-of-clock", &[]),
        "{}",
        tail(&said)
    );
    // Recorded by Setup beside the counter as the last version marked
    // good, which a version is held to in the minimum's place (decision
    // 0094): the version installed, on its stand-in's line, by its
    // message's name.
    let day = atomos_update::floor::day_of(&update.before).expect("a day");
    let recorded = format!(
        "the record of the last version marked good at {}",
        atomos_image::floor::count(day.number())
    );
    let defined = format!("[{}] ", TEST_SETUP_INDICES_DEFINED.name);
    assert!(
        said.lines()
            .any(|line| line.contains(&defined) && line.contains(&recorded)),
        "{recorded}:\n{}",
        tail(&said)
    );
    assert!(
        has_entry(&said, "update-written", &[&update.after, "tester"]),
        "{}",
        tail(&said)
    );
    let booted = after_the_last(&said, &running).to_owned();
    held(
        &booted,
        &["updates:blessed", "updates:slot", "updates:recorded"],
    );
    assert_eq!(writes_said(&said), 1);
    booted
}

/// The TPM of the machine started in `at` -- swtpm, its state in `at`'s
/// `tpm`, manufactured as the test kit manufactures a machine's -- given
/// `seed` before the machine first starts: each a tool of `tpm2-tools` and
/// its arguments, each to succeed.
fn seeded(at: &Path, seed: &[(&str, &[&str])]) {
    let tpm = atomos_testkit::qemu::manufactured(at);
    let served = atomos_testkit::qemu::Served::of(&tpm);
    for (tool, arguments) in seed {
        let out = served
            .tool(tool)
            .args(*arguments)
            .output()
            .expect("the tool runs");
        assert!(out.status.success(), "{tool}: {out:?}");
    }
}

/// The TPM of the machine started in `at` ([`seeded`]) as atomos Setup
/// leaves it, its minimum version counted to the day of `version`, before
/// the machine first starts: the minimum's counter and the brake's anchor
/// and the record of its begin defined, each of the attributes atomos
/// defines it with, and the counter counted to the day. The record of the
/// last version marked good, whose write policy holds the Secure Boot
/// state the machine measures -- which the host's emulator, measuring
/// none, never has -- is left out: with an index of atomos's already there,
/// the stand-in for Setup lays nothing at the first start, and nothing at
/// run time defines the record.
fn minimum_kept(at: &Path, version: &str) {
    use atomos_tpm_model::{NvIndex, SIZE};
    let day = atomos_update::floor::day_of(version).expect("a day");
    let target = atomos_image::floor::count(day.number());
    let words: Vec<[String; 7]> = [
        NvIndex::Minimum,
        NvIndex::LedgerAnchor,
        NvIndex::AnchorBegun,
    ]
    .into_iter()
    .map(|index| {
        [
            format!("{:#x}", index.handle()),
            "-C".to_owned(),
            "o".to_owned(),
            "-s".to_owned(),
            SIZE.to_string(),
            "-a".to_owned(),
            format!("{:#x}", index.attributes()),
        ]
    })
    .collect();
    let defines: Vec<Vec<&str>> = words
        .iter()
        .map(|words| words.iter().map(String::as_str).collect())
        .collect();
    let minimum = format!("{:#x}", NvIndex::Minimum.handle());
    let increment = ["-C", minimum.as_str(), minimum.as_str()];
    let mut seed: Vec<(&str, &[&str])> = defines
        .iter()
        .map(|words| ("tpm2_nvdefine", words.as_slice()))
        .collect();
    for _ in 0..target {
        seed.push(("tpm2_nvincrement", &increment));
    }
    seeded(at, &seed);
    assert_eq!(minimum_in(at), target, "the minimum seeded");
}

/// The count the minimum's counter of the TPM of the machine in `at`
/// ([`seeded`]) holds, read on the host by its own empty authorization.
fn minimum_in(at: &Path) -> u64 {
    use atomos_tpm_model::{NvIndex, SIZE};
    let read = at.join("minimum-read");
    let minimum = format!("{:#x}", NvIndex::Minimum.handle());
    let into = read.display().to_string();
    let size = SIZE.to_string();
    seeded(
        at,
        &[(
            "tpm2_nvread",
            &["-C", &minimum, "-s", &size, "-o", &into, &minimum],
        )],
    );
    let count = std::fs::read(&read).expect("read");
    let _ = std::fs::remove_file(&read);
    u64::from_be_bytes(count.try_into().expect("a count of eight bytes"))
}

/// The minimum's counter of the TPM of the machine in `at` ([`seeded`]),
/// as atomos Setup laid it, counted on to the day of `version`, as a
/// process that may open the TPM counts it ahead of the clock (decision
/// 0078, "The residual risk").
fn minimum_counted_to(at: &Path, version: &str) {
    let day = atomos_update::floor::day_of(version).expect("a day");
    let target = atomos_image::floor::count(day.number());
    let minimum = format!("{:#x}", atomos_tpm_model::NvIndex::Minimum.handle());
    let increment = ["-C", minimum.as_str(), minimum.as_str()];
    let seed: Vec<(&str, &[&str])> = (minimum_in(at)..target)
        .map(|_| ("tpm2_nvincrement", &increment[..]))
        .collect();
    seeded(at, &seed);
    assert_eq!(minimum_in(at), target, "the minimum counted on");
}

/// The minimum's counter of the TPM of the machine in `at` ([`seeded`])
/// taken away, as a system that holds the owner's empty authorization
/// takes it.
fn minimum_taken_away(at: &Path) {
    let index = format!("{:#x}", atomos_tpm_model::NvIndex::Minimum.handle());
    seeded(at, &[("tpm2_nvundefine", &[index.as_str(), "-C", "o"])]);
}

/// The TPM of the machine started in `at` as atomos Setup leaves it once it
/// installed `version`: every index of atomos's laid, the minimum counted to
/// its day and the record of the last version marked good written with it,
/// under the Secure Boot state the machine's start measures, which the
/// host's emulator, measuring none, never has (decision 0094 as amended
/// 2026-12-26). A build of `version`, by the first build's keys, on a disk
/// of its own in `at`'s `recording`, started by the same firmware, on
/// QEMU's network alone, Setup stood in for at its first start
/// (`atomos-test-setup nv`), and shut down. The record read back on the
/// host is `version`'s day.
fn recorded_by_its_installation(at: &Path, version: &str) {
    use atomos_image::floor::count;
    let recording = at.join("recording");
    let build = recording.join("first");
    one_project(&at.join("first"), &build);
    let quiet = Fitted {
        pushed: true,
        breaking: false,
        sealed: false,
        laid_over: &[],
    };
    let (fitted, made) = version_built(&build, "", quiet, version);
    assert_eq!(made, version, "the version asked for");
    let disk = laid(&recording, &build, &fitted, Size::Bytes512);
    let own = its_vault_s_passphrase(at, &FLIPPED);
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("first/keys"), at),
        at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            cards: vec![card("52:54:00:00:06:01", Some(0x10), user_network())],
            // Beside its passphrase, the image's key the stand-in for atomos
            // Setup installs its vault with at the first start
            // (D-20261224-0120): of the vault the build in `recording`
            // carries.
            credentials: vec![
                credential("atomos.vault", &own),
                setup_credential(&build, &own),
            ],
            ..described(at)
        },
    );
    let day = atomos_update::floor::day_of(version).expect("a day");
    let recorded = format!(
        "[{}] atomos's NV indices are defined as Setup defines them: the minimum counted to {}, \
         the record of the last version marked good at {}",
        TEST_SETUP_INDICES_DEFINED.name,
        count(day.number()),
        count(day.number())
    );
    let said = plain(&machine.waiting_for(
        &format!("{recorded:?}"),
        Timeout::Scenario.duration(),
        |said| plain(said).contains(&recorded),
    ));
    assert!(said.contains(&recorded), "{}", tail(&said));
    // Laid before `sysinit.target`, where no one yet hears the power
    // button: shut down once the start is done.
    until_said(&machine, "TESTD summary", Timeout::Scenario.duration());
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the recording machine shut down");
    std::fs::remove_file(&disk).expect("the recording disk removed");
    assert_eq!(
        record_in(at),
        Some(count(day.number()).to_be_bytes().to_vec()),
        "the record Setup wrote; read, the TPM said: {}",
        why_no_record(at)
    );
}

/// The record of the last version marked good of the TPM of the machine in `at`
/// ([`seeded`]) taken away, as a system that holds the owner's empty
/// authorization takes it.
fn record_taken_away(at: &Path) {
    let index = format!("{:#x}", atomos_tpm_model::NvIndex::Proven.handle());
    seeded(at, &[("tpm2_nvundefine", &[index.as_str(), "-C", "o"])]);
    assert_eq!(record_in(at), None, "the record taken away");
}

/// The TPM of the machine started in `at` ([`seeded`]) given a record of
/// the last version marked good of the day of `version`, defined and
/// written on the host under `TPM2_PolicyPCR` of the host emulator's PCR 7
/// -- another Secure Boot state than the machine's, as another system the
/// firmware starts writes one (decision 0094).
fn record_written_elsewhere(at: &Path, version: &str) {
    use atomos_tpm_model::{NvIndex, SIZE};
    let left = at.join("seeded");
    std::fs::create_dir_all(&left).expect("a directory");
    let day = atomos_update::floor::day_of(version).expect("a day");
    let written = atomos_image::floor::count(day.number()).to_be_bytes();
    let value = left.join("record");
    std::fs::write(&value, written).expect("left to be written");
    let policy = left.join("record-policy");
    let index = format!("{:#x}", NvIndex::Proven.handle());
    let commands = format!(
        "/usr/bin/tpm2_createpolicy --policy-pcr -l sha256:7 -L {policy} >/dev/null && \
         /usr/bin/tpm2_nvdefine {index} -C o -s {SIZE} -a {attributes:#x} -L {policy} \
         >/dev/null && /usr/bin/tpm2_nvwrite -C {index} -P pcr:sha256:7 -i {value} {index}",
        policy = policy.display(),
        attributes = NvIndex::Proven.attributes(),
        value = value.display(),
    );
    seeded(at, &[("sh", &["-c", &commands])]);
    assert_eq!(record_in(at), Some(written.to_vec()), "written elsewhere");
}

/// The file beside a TPM's workspace that holds what the last read of its
/// record said on its standard error.
const NO_RECORD: &str = "record-read.errors";

/// What the last read of the record in `at` said on its standard error.
fn why_no_record(at: &Path) -> String {
    std::fs::read_to_string(at.join(NO_RECORD)).unwrap_or_default()
}

/// What the record of the last version marked good of the TPM of the machine in
/// `at` ([`seeded`]) holds, read on the host by its own empty
/// authorization: none where the TPM holds no index there.
fn record_in(at: &Path) -> Option<Vec<u8>> {
    let read = at.join("record-read");
    let _ = std::fs::remove_file(&read);
    let index = format!("{:#x}", atomos_tpm_model::NvIndex::Proven.handle());
    // What tpm2_nvread says where it reads nothing is kept beside, for a
    // test that expected a record to say why there was none
    // ([`why_no_record`]).
    let command = format!(
        "/usr/bin/tpm2_nvread -C {index} -s {} -o {} {index} 2>{} || :",
        atomos_tpm_model::SIZE,
        read.display(),
        at.join(NO_RECORD).display()
    );
    seeded(at, &[("sh", &["-c", &command])]);
    let held = std::fs::read(&read).ok();
    let _ = std::fs::remove_file(&read);
    held
}

/// The F2 breaker of the review of 2026-12-16 (decision 0094, amended
/// 2026-12-23): a machine of `at` taking an update, as [`updated_from`]
/// makes it from a version of [`OLDER`] days before on its disk, whose
/// TPM's counter is counted thirty-one days past today -- ahead of the
/// clock -- with the record beside it taken away. The version on the disk,
/// older than its own moment admits it by, is held closed; the update, a
/// version of today, is not locked out.
pub(crate) fn with_the_record_taken_away(at: &Path) -> Updated {
    let [today, ..] = versions();
    let update = updated_from(
        at,
        (Update::AsBuilt, [false, false]),
        (
            &days_before(&today, OLDER),
            Size::Bytes512,
            Laying::ByTheTest,
        ),
        [&FLIPPED, &FLIPPED],
    );
    // Counted from today, not from the version on the disk: thirty-one
    // days past one `OLDER` days old is today, which the clock does not
    // run behind, and the minimum would be enforced.
    minimum_kept(at, &days_before(&today, -31));
    record_written_elsewhere(at, &update.before);
    record_taken_away(at);
    update
}

/// What `started` -- [`with_the_record_taken_away`] -- said once the
/// version pushed to it started, and what its TPM holds once it is shut
/// down: the version on the disk held closed for the record taken away,
/// the version pushed written all the same, started on trial, passed as a
/// version of the last thirty days by its own signed moment, said as a
/// warning that names the record lost, marked good, and the publication
/// done -- no lock-out -- while the record stays missing: said written by
/// nothing, its claim failing as told, and none read on the host, as
/// nothing at run time defines it again (decision 0094 as amended
/// 2026-12-26).
pub(crate) fn taken_with_the_record_missing(
    update: &Updated,
    started: Started,
    at: &Path,
) -> String {
    let Started { mut machine, port } = started;
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let started = update.verified_after();
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after the last {started:?}"),
        Timeout::Scenario.duration(),
        |said| after_the_last(&plain(said), &started).contains("TESTD summary"),
    ));
    let first = &said[..said.find(&started).unwrap_or(said.len())];
    crate::acceptance::booted::failed_as_told(first, &BELOW_THE_RECORD);
    assert!(
        has_entry(
            first,
            "version-below-last-marked-good",
            &[update.before.as_str(), held_below(Recorded::TakenAway)]
        ) && has_entry(first, "update-written", &[&update.after, "tester"]),
        "{}",
        tail(first)
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    let booted = after_the_last(&said, &started).to_owned();
    assert!(
        has_entry(
            &booted,
            "admitted-by-its-moment",
            &[&update.after, NONE_HELD]
        ),
        "{}",
        tail(&booted)
    );
    for told in unrecorded(&update.after) {
        assert!(booted.contains(&told), "{told}:\n{}", tail(&booted));
    }
    // The minimum ahead of the clock is not enforced, so its claim fails on
    // the update's start too (measured 2026-12-23); the record's, as the
    // version on the disk fails it, as nothing writes it.
    held(&booted, &["updates:blessed", "updates:slot"]);
    crate::acceptance::booted::failed_as_told(&booted, &BELOW_THE_RECORD);
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the machine shut down");
    assert_eq!(record_in(at), None, "a record defined at run time");
    booted
}

/// The updater's claims held, as what the machine `said` reports -- its
/// writer's confinement, that the writer reaches no manager and may ask the
/// kernel whether the clock is set, the receiver's confinement, as its unit
/// says it and as its sandbox finds it, and that the sockets it hands a
/// connection on to are its alone -- and each of `claims` besides.
pub(crate) fn held_with_the_updater(said: &str, claims: &[&str]) {
    held(
        said,
        &[
            "updates:writer",
            "updates:writer_unreached",
            "updates:writer_alone",
            "updates:writer_dev_read_only",
            "updates:writer_clock",
            "updates:receiver",
            "updates:receiver_powerless",
            "updates:receiver_unnetworked",
            "updates:receiver_unix_alone",
            "updates:receiver_sees_its_sockets",
            "updates:receive_reached",
            "updates:units",
            // The ledger's anchor read from the indices atomos Setup
            // defined, each held to its Name (decision 0094).
            "updates:anchor_indices",
            // The hardware the machine has, recorded at every start for
            // the writer, which holds each version to it (decision 0099).
            "updates:hardware",
            "updates:hardware_secure_boot",
            "updates:hardware_disks",
            "updates:hardware_memory",
            "updates:hardware_confined",
        ],
    );
    held(said, claims);
}

/// Each of `claims` held, as what the machine `said` reports.
pub(crate) fn held(said: &str, claims: &[&str]) {
    for claim in claims {
        assert!(
            reported(said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} did not hold:\n{}",
            tail(said)
        );
    }
}

/// What a machine said after the last time it said `marker`: what one boot
/// said, of a machine started more than once.
pub(crate) fn after_the_last<'a>(said: &'a str, marker: &str) -> &'a str {
    said.rfind(marker).map_or("", |at| &said[at..])
}

/// What a project of a test of the velocity brake (decision 0097) says
/// beside the fixture's: the administrators it admits more than the
/// acceptance tests' own, its `brake` block, and the entries the version
/// pushed takes out.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Braking<'a> {
    /// How many administrators more, each of a key nobody holds: what a
    /// publish of the version built grants.
    pub(crate) granted: usize,
    /// A second administrator whose key the test holds ([`co_signer`]),
    /// there from the version installed on: four eyes on the machine.
    pub(crate) co_signer: Option<&'a Path>,
    /// The project's `brake` block, where it sets one.
    pub(crate) brake: &'a str,
    /// How many of the entries [`super::slotted::MEMBER`]'s version installed keeps its
    /// workloads' data in -- its buckets, the first of them -- the version
    /// pushed takes out ([`fixtures::member_taking_out`]): each a deletion a
    /// publish of it makes. None of another machine's.
    pub(crate) taken_out: usize,
}

/// The administrators `braking` names admitted to the project in `at` by
/// the acceptance tests' administrator as owners: the
/// co-signer, whose key the test holds, and `granted` more, each of a key
/// of its own nobody keeps -- what a publish of the version built grants
/// (decision 0097).
fn admitting(at: &Path, braking: &Braking<'_>) {
    let mut admitted: Vec<(String, atomos_vault::administrator::PublicKey)> = Vec::new();
    if let Some(workspace) = braking.co_signer {
        admitted.push((
            CO_SIGNER.to_owned(),
            co_signer(workspace).public().expect("public"),
        ));
    }
    for number in 0..braking.granted {
        admitted.push((
            format!("granted-{number}"),
            atomos_vault::administrator::PrivateKey::generate()
                .expect("a key")
                .public()
                .expect("public"),
        ));
    }
    // Each an owner, holding `full` -- a machine verifies an approval of
    // theirs, and counts them among the administrators its image lists --
    // admitted by `atomos admin add`, which writes the vault's record of who
    // the administrators are with the file (decision 0096).
    for (name, public) in admitted {
        atomos_typed(
            &[
                "--yes".as_ref(),
                "admin".as_ref(),
                "add".as_ref(),
                at.as_os_str(),
                name.as_ref(),
                "--key".as_ref(),
                public.to_string().as_ref(),
                "--mail".as_ref(),
                format!("{name}@example.org").as_ref(),
                "--right".as_ref(),
                "full".as_ref(),
            ],
            &[PASSPHRASE],
        );
    }
}

/// The name the second administrator of a test of four eyes goes by.
pub(crate) const CO_SIGNER: &str = "co-signer";

/// The key of the second administrator of a test of four eyes, in
/// `workspace`: made the first time it is asked for, kept under
/// [`PASSPHRASE`] where `atomos approve` reads it ([`co_signer_key`]).
fn co_signer(workspace: &Path) -> atomos_vault::administrator::PrivateKey {
    let file = co_signer_key(workspace);
    let passphrase = atomos_secret::SecretBox::new(Box::from(PASSPHRASE));
    if let Ok(written) = std::fs::read_to_string(&file) {
        return atomos_vault::administrator::PrivateKey::read(&written, &passphrase)
            .expect("opened");
    }
    let key = atomos_vault::administrator::PrivateKey::generate().expect("a key");
    std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
    std::fs::write(
        &file,
        key.written(&passphrase).expect("written").expose_secret(),
    )
    .expect("kept");
    key
}

/// Where the co-signer's key of the test in `workspace` is kept.
pub(crate) fn co_signer_key(workspace: &Path) -> PathBuf {
    workspace.join("co-signer/id_atomos")
}

/// Two builds of `slotted` in `at`, as [`updated`] makes them, the first
/// on a disk laid out as `laying` says, each of a project that says what
/// `braking` says -- the co-signer admitted from the version installed on
/// -- the second admitting its `granted` administrators more and taking out
/// its `taken_out` entries: acts the machine's velocity brake counts
/// (decision 0097) as the second is pushed.
pub(crate) fn updated_braked(
    at: &Path,
    (slotted, laying): (&Slotted, Laying),
    braking: &Braking<'_>,
) -> Updated {
    updated_braked_with(at, (slotted, laying), braking, "")
}

/// [`updated_braked`], the machine's file of the version installed ending
/// in `added` as well: the operator's own tests it asks, say.
pub(crate) fn updated_braked_with(
    at: &Path,
    (slotted, laying): (&Slotted, Laying),
    braking: &Braking<'_>,
    added: &str,
) -> Updated {
    let (first, second) = (at.join("first"), at.join("second"));
    let [_, earlier, later] = versions();
    let quiet = Fitted {
        pushed: true,
        breaking: false,
        sealed: false,
        laid_over: &[],
    };
    let installed = Braking {
        granted: 0,
        taken_out: 0,
        ..*braking
    };
    let (fitted, before) =
        version_built_braked((slotted, &first), added, (quiet, &earlier), &installed);
    one_project(&first, &second);
    let (tested, after) = version_built_braked((slotted, &second), AFTER, (quiet, &later), braking);
    let disk = laid_by(
        laying,
        (at, (slotted, &first)),
        (&fitted, &before),
        Size::Bytes512,
    );
    let image = publishable(&second, &tested, false);
    Updated {
        disk,
        second,
        image,
        before,
        after,
        sector: Size::Bytes512,
        installed: fitted,
        slotted: *slotted,
    }
}

impl Updated {
    /// [`Updated::started`], its real-time clock starting at `base`: a
    /// wall clock set forward, as root or a firmware would set it.
    pub(crate) fn started_clocked(&self, at: &Path, base: &machine::Moment) -> Started {
        self.started_as(at, &[], (Some(base), None))
    }

    /// `atomos publish --planned` of [`Updated::image`] to the machine
    /// behind `port`: its manifest held back until approved (decision
    /// 0097).
    pub(crate) fn publishing_planned(&self, port: u16) -> Publishing {
        Publishing::of_asking(
            &self.second.join(self.slotted.file_name()),
            &self.image,
            (port, &["--planned"]),
        )
    }

    /// Where `atomos publish` keeps the versions of the machine, and what
    /// the velocity brake asks of a publication beside them.
    pub(crate) fn kept(&self) -> PathBuf {
        self.second.join("keys/published")
    }

    /// The publication `atomos publish` held back put in place past it, as
    /// a program that holds nothing back would: the machine's brake is not
    /// the command line's to keep (decision 0097).
    pub(crate) fn put_in_place_past_the_command_line(&self) {
        let kept = self.kept();
        assert!(
            !kept.join("manifest").exists(),
            "held back by the command line"
        );
        moved(
            Name::path(&kept.join("manifest.planned")),
            Name::path(&kept.join("manifest")),
            Existing::Refused,
        )
        .expect("put in place past the command line");
    }

    /// The publication of the machine held -- held back, or the one the
    /// machine blocked -- approved with `atomos approve` by the
    /// administrator whose key is `key`: each act shown, counted against
    /// the version the first build laid on the disk, as the machine counts
    /// it -- a manifest of it as `atomos publish` would have signed one
    /// ([`as_published`]). What it said.
    pub(crate) fn approved(&self, at: &Path, key: &Path) -> String {
        let keys = self.second.join("keys");
        let against = as_published((&self.slotted, &at.join("first")));
        let said = atomos_typed_as(
            key,
            &[
                "--yes".as_ref(),
                "approve".as_ref(),
                "--config".as_ref(),
                self.second.as_os_str(),
                "--machine".as_ref(),
                self.slotted.machine().as_ref(),
                "--keys".as_ref(),
                keys.as_os_str(),
                "--against".as_ref(),
                against.as_os_str(),
                "--because".as_ref(),
                "the acceptance tests' bulk work".as_ref(),
            ],
            &[PASSPHRASE],
        );
        assert!(
            said.contains("administrator_grants") || said.contains("publications"),
            "{said}"
        );
        said
    }

    /// A version newer than [`Updated::after`], the current minute's, made
    /// ready to push as a build no build stands behind: the second build's
    /// files under the newer version's name and record, kept, and its
    /// manifest signed by the acceptance tests' administrator in place --
    /// its root hash no system's, so that the machine running the update
    /// takes it for another version, declaring what the update declared. A
    /// machine that blocks it asks none of its files. The version, and the
    /// finished build to hand `atomos publish`.
    pub(crate) fn published_again(&self) -> (String, PathBuf) {
        let version = atomos_engine::moment::versioned(std::time::SystemTime::now());
        let again = self.second.join("again");
        std::fs::create_dir_all(&again).expect("a directory for the copy");
        let image = again.join("image.efi");
        for ending in ["efi", "root.raw", "root-verity.raw", "loader.efi"] {
            std::fs::copy(
                self.image.with_extension(ending),
                image.with_extension(ending),
            )
            .unwrap_or_else(|why| panic!("the {ending}: {why}"));
        }
        let record_at = image.with_extension("manifest.json");
        let record = std::fs::read_to_string(self.image.with_extension("manifest.json"))
            .expect("the record");
        std::fs::write(&record_at, record.replacen(&self.after, &version, 1))
            .expect("the record of the newer version");
        let kept = self.kept();
        kept_as_published(&self.second.join("keys"), &image, &version);
        // Read as the machine reads it: held to the administrator who
        // signed it, then read (REQ-SIGN-215).
        let pushed = std::fs::read(kept.join("manifest")).expect("the manifest pushed");
        let today = atomos_vault::administrator::Day::of(std::time::SystemTime::now());
        let administrators = [atomos_vault::administrator::Administrator {
            name: "the acceptance tests' administrator".to_owned(),
            key: administrator_key().public().expect("public"),
            created: today,
            expires: today.days_later(1),
        }];
        let verifier = atomos_update::verifier::Ed25519 {
            administrators: &administrators,
        };
        let apart = atomos_update::manifest::separated(&pushed).expect("held apart");
        let vouched = atomos_update::verifier::Verifier::signer(&verifier, &apart, today)
            .expect("the acceptance tests' administrator's");
        let mut manifest = atomos_update::manifest::read(&vouched)
            .expect("it reads")
            .manifest()
            .clone();
        manifest.version.clone_from(&version);
        manifest.root_hash = atomos_cryptography::digest::content(version.as_bytes());
        std::fs::write(
            kept.join("manifest"),
            manifest.signed(&administrator_key()).expect("signed"),
        )
        .expect("the newer manifest in place");
        (version, image)
    }

    /// `atomos publish` of the finished build at `image` to the machine
    /// behind `port`.
    pub(crate) fn publishing_of(&self, image: &Path, port: u16) -> Publishing {
        Publishing::of(&self.second.join(self.slotted.file_name()), image, port)
    }
}

/// A newer version pushed onto a machine whose disk is laid out in, and
/// presented in, `sector` sectors -- by the installer, where `laying` says
/// so: written, started after the restart, marked good and kept, the
/// publication waiting for it.
pub(crate) fn pushed_started_and_marked_good(at: &Path, laid: (Size, Laying)) {
    let update = updated_on(at, Update::AsBuilt, laid);
    let Started { machine, port } = update.started(at);
    // Each start told by the root hash atomos-init reads its system against,
    // the root hash of the signed command line of the UKI it started (decision
    // 0078 as amended 2026-12-23): the update's another than the version
    // before's.
    let (before, started) = (update.verified_before(), update.verified_after());
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let said = plain(&machine.waiting_for(
        &format!("{started:?}, or {before:?} again"),
        Timeout::Scenario.duration(),
        |said| {
            let said = plain(said);
            said.contains(&started) || said.matches(&before).count() > 1
        },
    ));
    let (first, after) = (said.find(&before), said.find(&started));
    let again = format!(
        "restarted into {} again, not {}",
        update.before, update.after
    );
    assert!(after.is_some(), "{again}:\n{}", tail(&said));
    assert!(first.is_some() && first < after, "{}", tail(&said));
    assert!(
        has_entry(&said, "update-written", &[&update.after, "tester"]),
        "{}",
        tail(&said)
    );
    let said = machine.waiting_for(
        &format!("TESTD summary after the last {started:?}"),
        Timeout::Boot.duration(),
        |said| after_the_last(&plain(said), &started).contains("TESTD summary"),
    );
    let booted = after_the_last(&plain(&said), &started).to_owned();
    held_with_the_updater(
        &booted,
        &[
            "updates:slot",
            "updates:blessed",
            "updates:floor",
            "updates:recorded",
            "updates:unpinned",
            "target:root/slot",
        ],
    );
    assert!(
        !booted.contains("reboot: Restarting system"),
        "{}",
        tail(&booted)
    );
    assert_eq!(writes_said(&plain(&said)), 1);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    // The report the machine's reporter read in its own sandbox says the
    // update runs only where the root hash it read of the verified root is
    // the one `atomos publish` reads in the pushed UKI's `.cmdline` -- and
    // the writer, which reads it the same way, told the update apart from
    // the version that ran.
    assert!(
        publication.contains(&format!(
            "{} runs {}, marked good",
            update.slotted.machine(),
            update.after
        )),
        "{publication}"
    );
}

/// The Boot Loader Interface's vendor: systemd-boot's variables,
/// `LoaderEntryOneShot` among them.
const LOADER_VARIABLE: atomos_qemu::variables::Guid = atomos_qemu::variables::Guid::new(
    0x4a67_b082,
    0x0a4c,
    0x41cf,
    [0xb6, 0xc7, 0x44, 0x0b, 0x29, 0xbb, 0x8c, 0x4f],
);

/// Decision 0067, stage 3, as amended 2026-12-27 (roadmap M9.84): a machine
/// of `at` pushed the version after its own, which is written -- the
/// machine's start after the write ends QEMU, rather than start it -- and
/// started again with the version before chosen at the boot loader's menu
/// for that start ([`Updated::started_choosing`]): the new version in place
/// and never started, the version before running and counting no boots.
/// Pushed the same version again, the writer writes nothing and starts the
/// machine again into it, as after a write: on trial, marked good, and the
/// publication ends on it.
pub(crate) fn started_into_once_the_version_before_was_chosen(at: &Path) {
    let update = updated(at, Update::AsBuilt);
    let (before, after) = (update.verified_before(), update.verified_after());
    let Started { mut machine, port } = update.started(at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    // The guest's start again after the write ends QEMU.
    machine
        .monitor()
        .and_then(|mut monitor| {
            monitor.execute(r#"{"execute":"set-action","arguments":{"reboot":"shutdown"}}"#)
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let publishing = update.publishing(port);
    let written = plain(&machine.finished(Timeout::Scenario.duration()));
    let _cut = publishing.cut_off();
    assert_eq!(writes_said(&written), 1, "{}", tail(&written));
    assert!(!written.contains(&after), "{}", tail(&written));
    drop(machine);
    // The version before chosen at the menu once: started, counting no
    // boots, the new version beside it never started.
    let chosen = format!("atomos_{}.efi", update.before).to_ascii_lowercase();
    let Started { machine, port } = update.started_choosing(at, &chosen);
    let again = until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    assert!(
        again.contains(&before) && !again.contains(&after),
        "{}",
        tail(&again)
    );
    // The pass: nothing written, the machine started again into the new
    // version, on trial, and marked good.
    let publishing = update.publishing(port);
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after the last {after:?}"),
        Timeout::Scenario.duration(),
        |said| after_the_last(&plain(said), &after).contains("TESTD summary"),
    ));
    let pass = &said[..said.find(&after).unwrap_or(said.len())];
    assert_eq!(writes_said(pass), 1, "{}", tail(pass));
    assert!(pass.contains("reboot: Restarting system"), "{}", tail(pass));
    let booted = after_the_last(&said, &after);
    held_with_the_updater(booted, &["updates:slot", "updates:blessed"]);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    assert!(
        publication.contains(&format!("flipped runs {}, marked good", update.after)),
        "{publication}"
    );
}

/// What a machine says as `atomos-init` starts `version`: the version its
/// image says (decision 0078, amended 2026-12-23), said at every start.
pub(crate) fn starting(version: &str) -> String {
    format!("atomos-init: the version is {version}")
}
