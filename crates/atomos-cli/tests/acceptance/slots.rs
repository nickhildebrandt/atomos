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
//! were; a version of a day before the minimum
//! version the machine's TPM holds, refused though it is newer than the
//! version that runs; and an older UKI renamed on the ESP to a newer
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

use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_config::schema::update::RECEIVE_PORT;
use atomos_image::gpt::{self, Guid, Kind, Partition, Table};
use atomos_image::sector::Size;
use atomos_qemu::machine::{self, Forward, Network};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::listening::{self, Transport};
use atomos_testkit::qemu::{
    self, Machine, booted_from, card, credential, described, plain, user_network,
};
use atomos_testkit::timeout::Timeout;

use super::atomos_test::shared_with_every_test;
use super::booted::{reported, tail};
use super::building::{
    Starting, around, around_in, built_as, db_certificate, enrolled_firmware, every_machine_keyed,
    every_program, installer_written, machine_keys, on_its_floor, output, plane_written, shipped,
    signed_as_built, signing_keys, the_keys_of,
};
use super::kept::vault_secret;
use super::vaulted::{ADMINISTRATOR_KEY, PASSPHRASE, admitted, atomos_installed, atomos_typed};
use super::vm::changed_in_its_project;
use crate::common::administrator::atomos_typed_as;
use crate::common::copied;
use crate::common::fixtures;

/// A virtual machine of nothing else, written as a disk and as its UKI,
/// whose system a test puts into a slot as it chooses.
const SLOTTED: &str = "data/machines/flipped/flipped.atomos.yaml";

/// A machine with no pool, installed beside another system.
const BESIDE: &str = "data/machines/beside/beside.atomos.yaml";

/// What the second build adds, so that its system is another, with another
/// root hash and other partitions.
const AFTER: &str = "description: the version after\n";

/// What the third build adds instead: another system again.
const AFTER_THAT: &str = "description: the version after that\n";

/// A sector, as the medium's table counts them.
const SECTOR: u64 = 512;

/// Where a medium's partition and the other system's start: a mebibyte in.
const FIRST: u64 = 2048;

/// A machine `boot` starts on the user network it is handed -- one whose
/// port of the loopback the hypervisor forwards to the machine's receiver
/// -- and that port, once QEMU's own socket listens on it: a port found
/// free can be another's by the time QEMU binds it, and QEMU then ends and
/// is started again on another.
fn with_the_receiver_forwarded(boot: impl Fn(Network) -> Machine) -> (Machine, u16) {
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
    /// the slot its network names ([`fixtures::flipped_pushed`]), by firmware that enrols the project's db
    /// key.
    pub(crate) fn started(&self, at: &Path) -> Started {
        self.started_failing(at, &[])
    }

    /// [`Updated::started`], its daemon told that `failing` fail where it
    /// boots -- claims a TPM the test gave a state of its own breaks.
    pub(crate) fn started_failing(&self, at: &Path, failing: &[&str]) -> Started {
        self.started_as(at, failing, None)
    }

    /// [`Updated::started`], its daemon told that `failing` fail where it
    /// boots, its real-time clock starting at `clock`, where one is given,
    /// and at the host's moment otherwise.
    fn started_as(&self, at: &Path, failing: &[&str], clock: Option<&machine::Moment>) -> Started {
        let own = its_vault_s_passphrase(at);
        let (machine, port) = with_the_receiver_forwarded(|network| {
            Machine::start(
                &enrolled_firmware(&at.join("first/keys"), at),
                at,
                // On the floor of the version laid: a plane's, where its
                // project is managed.
                &on_its_floor(
                    &at.join("first"),
                    machine::Machine {
                        clock: clock.cloned(),
                        disks: vec![machine::Disk {
                            block: self.sector.block(),
                            ..booted_from(&self.disk)
                        }],
                        cards: vec![card("52:54:00:00:06:01", Some(0x10), network)],
                        credentials: std::iter::once(credential("atomos.vault", &own))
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
        Publishing::of(&self.second.join("flipped.atomos.yaml"), &self.image, port)
    }

    /// `atomos publish` of [`Updated::image`] as a version of another
    /// machine of the project -- `elsewhere`, declared beside it as its
    /// copy, its receiver's key made by the project as a build of it makes
    /// it --
    /// to the machine behind `port`, which is not that machine.
    pub(crate) fn publishing_elsewhere(&self, port: u16) -> Publishing {
        let file = self.second.join(atomos_config::project::FILE);
        let declared = std::fs::read_to_string(&file).expect("the project");
        let one = "machines:\n  - name: flipped\n    instances: one\n";
        let both = format!("{one}  - name: elsewhere\n    instances: one\n");
        std::fs::write(&file, fixtures::edited(&declared, one, &both)).expect("the project");
        let elsewhere = self.second.join("elsewhere.atomos.yaml");
        std::fs::copy(self.second.join("flipped.atomos.yaml"), &elsewhere)
            .expect("the other machine's file");
        atomos_typed(
            &[
                "--yes".as_ref(),
                "vault".as_ref(),
                "rotate".as_ref(),
                self.second.as_os_str(),
                "receiver_elsewhere".as_ref(),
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
            keys.join("receiver-flipped.pem"),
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
            said.contains(&format!(
                "{} runs, and this machine's TPM holds a minimum version of",
                self.before
            )),
            "{}",
            tail(&said)
        );
        let (published, publication) = self.publishing(started.port).ended(Timeout::Scenario);
        assert!(!published, "{publication}");
        assert!(
            publication.contains(&format!("flipped refused {}: ", self.after))
                && publication.contains("built before"),
            "{publication}"
        );
        let refused = plain(&machine.until(
            &["the day of the minimum version"],
            Timeout::Answer.duration(),
        ));
        assert!(
            refused.contains(&format!("the manifest brings {}, built before", self.after)),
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
        let (_, machine) = PROJECT_AND_MACHINE;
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
    fn of(machine: &Path, image: &Path, port: u16) -> Self {
        Self::of_asking(machine, image, (port, &[]))
    }

    /// [`Publishing::of`], `atomos publish` asked `asked` beside.
    fn of_asking(machine: &Path, image: &Path, (port, asked): (u16, &[&str])) -> Self {
        use std::io::Write as _;
        let beside = machine.parent().expect("the project's directory");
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
            .args(every_program("publish"))
            .arg("--image")
            .arg(image)
            .args(["--at", "127.0.0.1", "--port", &port.to_string()])
            .arg("--keys")
            .arg(beside.join("keys"))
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

/// How many times the console says a pushed version was written.
pub(crate) fn writes_said(said: &str) -> usize {
    said.matches(", pushed and signed by tester, is written into")
        .count()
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
}

/// What the hypervisor hands the machine of the project in `at`'s `first`
/// to open its vault: its own passphrase, which the project's vault keeps.
fn its_vault_s_passphrase(at: &Path) -> String {
    vault_secret(&at.join("first"), "passphrase_flipped")
}

/// The project of the build in `first` handed to the build in `later`, as
/// one project is built again: its file -- wired, its administrator
/// admitted -- its vault, the public halves beside its keys, and the keys
/// directory the first build kept ([`the_keys_of`]): the keys it signed with
/// and the machine's vault. Two builds of one machine carry one receiver's
/// key and open by one passphrase.
fn one_project(first: &Path, later: &Path) {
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

/// How a test build is made: whether its machine takes pushed versions,
/// and whether its daemon breaks each claim once it asked them all.
#[derive(Clone, Copy)]
struct Fitted {
    /// Whether the project admits an administrator, who pushes versions.
    pushed: bool,
    /// Whether the claims are broken after they are asked (Q-230).
    breaking: bool,
    /// Whether its vault is the one its TPM opens (decision 0258), where it
    /// is pushed to: the hypervisor's otherwise.
    sealed: bool,
    /// What its test image lays over it besides
    /// ([`atomos_test_image::fitting::TestFitting::laid`]): a fault no
    /// configuration says, which a check of the boot's assessment meets.
    laid_over: &'static [(&'static str, &'static str)],
}

/// The test image of [`SLOTTED`] with `added` after it, built into `at`
/// -- on its network, with its vault and receiver
/// ([`fixtures::flipped_pushed`]), of a project that admits an
/// administrator, where `fitted` says so: the first build's project, where
/// [`one_project`] handed it to `at` -- signed with the build's db key, and
/// the version its record names.
fn version_built(at: &Path, added: &str, fitted: Fitted, version: &str) -> (Vec<u8>, String) {
    version_built_braked(at, added, (fitted, version), &Braking::default())
}

/// [`version_built`], its project saying what `braking` says before it is
/// built (decision 0097): its `brake` block and the co-signer, where it is
/// not handed over -- the first build's -- and the administrators it grants
/// more either way. The image carries them, and the digest of what it
/// declares is in its `os-release` and its UKI's signed `.osrel`.
fn version_built_braked(
    at: &Path,
    added: &str,
    (fitted, version): (Fitted, &str),
    braking: &Braking<'_>,
) -> (Vec<u8>, String) {
    let file = at.join(atomos_config::project::FILE);
    let handed = std::fs::read_to_string(&file).ok();
    let project = changed_in_its_project(at, SLOTTED, |fixture| {
        let carried = match (fitted.pushed, fitted.sealed) {
            (true, false) => fixtures::flipped_pushed(&fixture),
            (true, true) => fixtures::flipped_sealed(&fixture),
            (false, _) => fixture,
        };
        format!("{carried}{added}")
    });
    if fitted.pushed {
        if let Some(declared) = handed {
            std::fs::write(&file, declared).expect("the project handed over");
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
                plane_written(at, "flipped");
            }
        } else {
            let declared = std::fs::read_to_string(&file).expect("the project");
            std::fs::write(
                &file,
                format!(
                    "{}{}",
                    fixtures::flipped_project_wired(&declared),
                    braking.brake
                ),
            )
            .expect("the project, wired and braked");
            admitted(at.as_os_str());
            admitting(at, braking);
            // With the co-signer, the project has two administrators: it is
            // managed, and its plane runs on its one machine.
            if braking.co_signer.is_some() {
                plane_written(at, "flipped");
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
    built_as(at, &project.display().to_string(), version);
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
    let fitting = atomos_test_image::fitting::TestFitting {
        breaking: fitted.breaking,
        // atomos Setup's staged seal, stood in for at the first start.
        setup: fitted.sealed,
        updates_said: fitted.pushed,
        laid: &laid,
        ..atomos_test_image::fitting::TestFitting::alone(&daemon)
    };
    let image = signed_as_built(
        at,
        &atomos_test_image::tested(
            &std::fs::read(output(at, "efi")).expect("the UKI"),
            &fitting,
        )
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
fn versions() -> [String; 3] {
    let minutes_ago = |back: u64| {
        atomos_engine::moment::versioned(
            std::time::SystemTime::now() - std::time::Duration::from_secs(60 * back),
        )
    };
    [minutes_ago(3), minutes_ago(2), minutes_ago(1)]
}

/// The test image of [`SLOTTED`], built into `at`, and a disk around it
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

/// The test image of [`SLOTTED`], built into `at`, and a disk around it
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
    )
}

/// [`updated_breaking`], the version on the disk `earlier`: a build of that
/// moment, on a disk of `sector` sectors laid out as `laying` says.
fn updated_from(
    at: &Path,
    (update, breaking): (Update, [bool; 2]),
    (earlier, sector, laying): (&str, Size, Laying),
) -> Updated {
    let (first, second) = (at.join("first"), at.join("second"));
    let [_, _, later] = versions();
    let laid_over = match update {
        Update::LaidOver(files) => files,
        Update::AsBuilt | Update::Spoiled => &[],
    };
    let fitted_as = |breaking, laid_over| Fitted {
        pushed: true,
        breaking,
        sealed: false,
        laid_over,
    };
    let (fitted, before) = version_built(&first, "", fitted_as(breaking[0], &[]), earlier);
    one_project(&first, &second);
    let (tested, after) = version_built(&second, AFTER, fitted_as(breaking[1], laid_over), &later);
    assert_eq!(
        (before.as_str(), after.as_str()),
        (earlier, later.as_str()),
        "the versions asked for"
    );
    let disk = match laying {
        Laying::ByTheTest => laid(at, &first, &fitted, sector),
        Laying::ByTheInstaller => installed(at, &first, (&fitted, &before), sector),
    };
    let image = publishable(&second, &tested, None);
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
    }
}

/// The version published from `image` spoiled past its parity, its record
/// holding the spoiled system: what an administrator publishes and never
/// starts ([`Update::Spoiled`]).
fn spoiled_past_its_parity(image: &Path) {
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
/// release, and the next is the record's word alone here.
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
    let barrier_at = publishable(&second, &barrier_image, None);
    kept_as_published(&third.join("keys"), &barrier_at, &barrier);
    let image = publishable(&third, &tested, Some("the next"));
    (
        Updated {
            disk,
            second: third,
            image,
            before,
            after,
            sector: Size::Bytes512,
            installed: fitted,
        },
        barrier,
    )
}

/// The build of `at` copied into its `published` directory, its UKI
/// `tested` -- the build's own with the claims' daemon in it, signed with
/// the build's db key -- and its record holding it, and naming its Debian
/// release `release` where one is given: the finished build `atomos
/// publish` is handed.
fn publishable(at: &Path, tested: &[u8], release: Option<&str>) -> PathBuf {
    let copy = at.join("published");
    std::fs::create_dir_all(&copy).expect("a directory for the copy");
    for ending in ["root.raw", "root-verity.raw", "loader.efi", "manifest.json"] {
        std::fs::copy(output(at, ending), copy.join(format!("image.{ending}")))
            .unwrap_or_else(|why| panic!("the {ending}: {why}"));
    }
    let image = copy.join("image.efi");
    std::fs::write(&image, tested).expect("the tested UKI");
    held_by_its_record(&image, "uki", tested);
    if let Some(release) = release {
        let record_at = image.with_extension("manifest.json");
        let mut record: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&record_at).expect("the record"))
                .expect("a record");
        record["release"] = serde_json::Value::String(release.to_owned());
        std::fs::write(&record_at, record.to_string()).expect("the record");
    }
    image
}

/// The record beside the finished build at `image` made to hold `bytes` as
/// its output of `format`.
fn held_by_its_record(image: &Path, format: &str, bytes: &[u8]) {
    let record_at = image.with_extension("manifest.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&record_at).expect("the record"))
            .expect("a record");
    let outputs = record["outputs"].as_array_mut().expect("its outputs");
    let output = outputs
        .iter_mut()
        .find(|output| output["format"] == format)
        .unwrap_or_else(|| panic!("the record names its {format}"));
    output["sha256"] =
        serde_json::Value::String(hex::encode(atomos_cryptography::digest::sha256(bytes)));
    output["bytes"] = serde_json::Value::from(bytes.len());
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

/// The project [`SLOTTED`] is the machine of, and the machine, as the
/// fixture's project names them: what a manifest is signed for, and what
/// the machine's report says it is.
pub(crate) const PROJECT_AND_MACHINE: (&str, &str) = ("flipped", "flipped");

/// A manifest of the version the build in `at` made, as `atomos publish`
/// signs one for a version it pushes -- its parts held as built, its root
/// hash its UKI's command line's, and what it declares of whom its machine
/// trusts and how it brakes the project's, as the build stamped its digest
/// into the UKI's signed `.osrel` -- signed by the acceptance tests'
/// administrator and kept beside the build: what an approval of the
/// velocity brake names to count a publication's acts against, for a
/// version laid on a disk rather than published (decision 0097).
fn as_published(at: &Path) -> PathBuf {
    use atomos_update::manifest::{Held, Manifest};
    let held_of = |ending: &str| {
        let mut file = std::fs::File::open(output(at, ending)).expect("the part");
        let mut hasher = atomos_cryptography::digest::Sha256::new();
        let bytes = std::io::copy(&mut file, &mut hasher).expect("read");
        Held {
            bytes,
            sha256: hasher.finish(),
        }
    };
    let text = std::fs::read_to_string(output(at, "manifest.json")).expect("the record");
    let record: serde_json::Value = serde_json::from_str(&text).expect("a record");
    let uki = std::fs::read(output(at, "efi")).expect("the UKI");
    let declared = declared_by_the_project(at);
    assert_eq!(
        atomos_update::release::Stated::of_uki(&uki).and_then(|stated| stated.declaration),
        Some(declared.declaration().digest()),
        "the declaration the build stamped into its UKI's .osrel"
    );
    let (project, machine) = PROJECT_AND_MACHINE;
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
        requirements: serde_json::from_value(record["requirements"].clone())
            .expect("the record says what the image needs"),
        expires: atomos_vault::administrator::Day::of(std::time::SystemTime::now())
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

/// What the project in `at` declares of whom its machine trusts and how it
/// brakes, assembled as `atomos build` and `atomos publish` assemble it
/// (decision 0097): its owners, its recovery key and its brake's limits.
fn declared_by_the_project(at: &Path) -> atomos_update::manifest::Declared {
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
            let machine = project::machine(&display, &source)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            (entry, display, machine)
        })
        .collect();
    let published = project::assemble_every(&read, &shown, machines)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .into_iter()
        .find_map(|(_, _, config)| config.published)
        .expect("a project that admits an administrator");
    atomos_update::manifest::Declared {
        administrators: published.administrators,
        recovery: published.recovery.map(|recovery| recovery.key),
        limits: published.brake,
    }
}

/// The version of noon on the day `days` before the one `version` was
/// built on.
fn days_before(version: &str, days: i64) -> String {
    let day = atomos_update::floor::day_of(version)
        .unwrap_or_else(|| panic!("{version} is of a day"))
        .days_later(-days);
    format!("{}T1200Z", day.to_string().replace('-', ""))
}

/// What `machine` -- of [`updated`], its update [`Update::Spoiled`] --
/// said once it fell back: each of three starts of the update failed, and
/// PID 1 started the machine again itself after a minute, the rescue shell
/// a test image asks for not started on trial; then the version before,
/// kept and marked good, the update never written again.
pub(crate) fn fell_back_after_three_tries(update: &Updated, machine: &Machine) {
    let stopped = "This version is on trial: the machine starts again in a minute";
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
        let shelled = said.contains("starting the rescue shell");
        assert!(said.contains("is corrupted") && !shelled, "{}", tail(&said));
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
    let image = publishable(&second, &tested, None);
    Updated {
        disk,
        second,
        image,
        before: lowered,
        after,
        sector: Size::Bytes512,
        installed,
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

/// The disk of `at` the build in `first` is started from, its UKI `fitted`
/// -- the build's, the test's daemon fitted in -- its system in slot A, as
/// `atomos test` lays a disk out. The disk.
fn laid(at: &Path, first: &Path, fitted: &[u8], sector: Size) -> PathBuf {
    let disk = at.join("disk.qcow2");
    around_in(
        (&disk, sector),
        fitted,
        b"",
        Starting::Built(&output(first, "efi")),
    );
    disk
}

/// The disk of the build in `first`, of `version`, as `atomos installer
/// write` writes the virtual machine's into `at/installed.img`, laid out
/// in `sector` sectors (decision 0141) -- and over it, as `atomos test`
/// starts a disk, its ESP again with the test image `fitted` in place of
/// the build's UKI: what a machine there starts from, as one disk.
fn installed(at: &Path, first: &Path, (fitted, version): (&[u8], &str), sector: Size) -> PathBuf {
    let written = at.join("installed.img");
    let said = installer_written(
        first,
        (&first.join("flipped.atomos.yaml"), "flipped"),
        (&written, sector),
    );
    assert!(said.contains(&format!("flipped {version}")), "{said}");
    assert_eq!(
        atomos_image::read::esp(&written)
            .expect("the ESP of the disk written")
            .sector,
        sector,
        "the sectors the disk is laid out in"
    );
    let disk = at.join("disk.qcow2");
    around(&disk, fitted, b"", Starting::Disk(&written));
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
/// record the TPM holds none of: never made, or taken away
/// ([`atomos_update::floor::Lost::Absent`]).
const NONE_HELD: &str =
    "the TPM holds none at its index: no version was marked good on this TPM yet";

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

/// [`on_trial_below_the_minimum`], and beside it on the ESP, ranked below
/// it with its one fallback boot to count, `+1`, the same UKI's copy under
/// the name of a version of three days before -- as the writer leaves the
/// version before, here one whose image says the same older version and so
/// fails the check too.
fn on_trial_below_the_minimum_and_the_version_before(at: &Path) -> Lowered {
    let [_, _, today] = versions();
    let (lowered, before) = (days_before(&today, 2), days_before(&today, 3));
    started_on_trial(at, &lowered, &[(&lowered, "+3"), (&before, "+1")])
}

/// What the TPM of a machine of [`below_the_last_proven`] holds beside its
/// counter, ahead of the clock (decision 0094).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recorded {
    /// Today's version, the last marked good, as the unit that
    /// raises the minimum records it on a start of atomos's: under the
    /// Secure Boot state that start measured ([`recorded_by_a_start`]).
    Today,
    /// Nothing: the record taken away beside the counted counter, by a
    /// system that holds the owner's empty authorization.
    TakenAway,
    /// Nothing, and no counter of atomos's: both taken away and another
    /// counter pumped ahead, by a system that holds the owner's empty
    /// authorization -- so that the start defines the counter again, ahead
    /// of the clock, as the first start of a machine does on a TPM whose
    /// counters ran ahead: where that start once made the record as none,
    /// and none let any version pass (decision 0094).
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
            recorded_by_a_start(at, &today);
            minimum_kept(at, &ahead);
        }
        Recorded::TakenAway => {
            minimum_kept(at, &ahead);
            record_written_elsewhere(at, &lowered);
            record_taken_away(at);
        }
        Recorded::TakenAwayWithTheCounter => counter_ran_ahead(at, &ahead),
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
/// Secure Boot state, older than its own moment admits it by -- never
/// marked good, and started again at once.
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
    for told in held_below(recorded, version)
        .into_iter()
        .chain(["One on trial falls back".to_owned()])
    {
        assert!(first.contains(&told), "{told}:\n{}", tail(first));
    }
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

/// What the check of the boot's assessment says of `version` below what
/// `recorded` leaves: below the record of today's version -- the record
/// held first, whatever the minimum -- or, ahead of the clock, with no
/// record to hold it to, the cause the TPM gave and the version older than
/// its own moment admits it by.
fn held_below(recorded: Recorded, version: &str) -> Vec<String> {
    let older = format!("{version} is older, so it is held closed");
    match recorded {
        Recorded::Today => {
            vec!["as the day of the last version this machine ran and marked good".to_owned()]
        }
        Recorded::TakenAway | Recorded::TakenAwayWithTheCounter => {
            vec![NONE_HELD.to_owned(), older]
        }
        Recorded::ElsewhereWritten => vec![
            "the index there was written under another Secure Boot state than this start's"
                .to_owned(),
            older,
        ],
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
    for told in held_below(Recorded::Today, &version)
        .into_iter()
        .chain(["started by hand from the boot menu is said so".to_owned()])
    {
        assert!(booted.contains(&told), "{told}:\n{}", tail(booted));
    }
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
            && !booted.contains("is recorded as the last version marked good"),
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
            atomos_image::floor::proven::written(atomos_image::floor::count(day.number())).to_vec()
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
/// warning; marked good, recorded as the last version marked
/// good, and started once -- no machine locked out by a record taken away.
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
    for told in [
        "The minimum is not enforced".to_owned(),
        format!(
            "no record of the last version marked good holds {version} in the minimum's place: \
             {NONE_HELD}"
        ),
        format!(
            "It passes as a version whose own moment, signed in its image, is of the last {} \
             days",
            atomos_update::floor::RECENT
        ),
        format!(
            "{version} is recorded as the last version marked good in this machine's \
             TPM"
        ),
    ] {
        assert!(booted.contains(&told), "{told}:\n{}", tail(booted));
    }
    held(
        booted,
        &["updates:blessed", "updates:slot", "updates:recorded"],
    );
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
    let own = its_vault_s_passphrase(at);
    let machine = Machine::start(
        &enrolled_firmware(&first.join("keys"), at),
        at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            cards: vec![card("52:54:00:00:06:01", Some(0x10), user_network())],
            credentials: std::iter::once(credential("atomos.vault", &own))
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
    let below = format!("{version} runs, and this machine's TPM holds a minimum version of");
    assert!(said.contains(&below), "{below}:\n{}", tail(&said));
    assert!(
        !said.contains("is marked good: the minimum version this machine's TPM holds is raised"),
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
    let own = its_vault_s_passphrase(at);
    let machine = Machine::start(
        &enrolled_firmware(&at.join("first/keys"), at),
        at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            cards: vec![card("52:54:00:00:06:01", Some(0x10), user_network())],
            credentials: std::iter::once(credential("atomos.vault", &own))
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
/// named as one systemd-boot counts the starts of, each of `named` a
/// version and its count, `+3` or `+1`, as `atomos-update` names a version
/// it wrote and the one it ranked below -- or none, as built, the start
/// counted by nothing: the first by renaming it, where its name changes,
/// each after by a copy of it. Renamed in place, as the writer renames the
/// running UKI: atomos's FAT writer dates every entry, as the firmware's
/// driver asks of one systemd-boot renames to count a try. A slot keeps the
/// version's own name: a partition's carries no count.
fn counted(disk: &Path, version: &str, named: &[(&str, &str)]) {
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

/// What `atomos-update trial` says as it leaves its reason to start the
/// machine again: a version on trial whose boot did not complete.
const FELL_BACK: &str = "atomos-update: the version that runs is on trial, and its boot did \
                         not complete: the machine starts again, a try counted off";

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
        first.contains(&format!(
            "{version} runs, and this machine's TPM holds a minimum version of"
        )),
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
    assert!(first.contains(FELL_BACK), "{}", tail(first));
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
/// three tries and the version before's one, each start ended by the check;
/// and there, no version keeping a try, the machine stays -- said by the
/// trial's generator, which judges the boot since PID 1 no longer does, and
/// by the unit that would start it again, at the highest priority -- and
/// starts no more within a minute after, the version before the one that
/// runs: a stable state a person is told of, never a loop of restarts
/// (decision 0067).
pub(crate) fn stayed_once_both_versions_failed(at: &Path) {
    let Lowered {
        machine,
        version,
        verified,
    } = on_trial_below_the_minimum_and_the_version_before(at);
    let stays = "no version on the ESP has a try left";
    let below = format!("{version} runs, and this machine's TPM holds a minimum version of");
    let said = plain(&machine.waiting_for(
        &format!("{verified:?} four times, {stays:?} twice after the last"),
        Timeout::Scenario.duration(),
        |said| {
            let said = plain(said);
            said.matches(&verified).count() >= 4
                && after_the_last(&said, &verified).matches(stays).count() >= 2
        },
    ));
    assert_eq!(said.matches(&verified).count(), 4, "{}", tail(&said));
    // Each start held below the minimum: the three on trial, and the last,
    // under the version before's name, as its own image says it.
    let starts = said.match_indices(&verified).map(|(at, _)| at).skip(1);
    let mut from = 0;
    for to in starts.chain([said.len()]) {
        assert!(said[from..to].contains(&below), "{}", tail(&said[from..to]));
        from = to;
    }
    let last = after_the_last(&said, &verified);
    for who in [
        "atomos-trial-generator: the version is counted",
        "atomos-update: the version that runs",
    ] {
        assert!(
            last.contains(who) && last.contains(stays),
            "{who}:\n{}",
            tail(last)
        );
    }
    // Started no more.
    let after = plain(
        &machine
            .try_waiting_for(Timeout::Start.duration(), |said| {
                plain(said).matches(&verified).count() > 4
            })
            .unwrap_or_else(|unheard| unheard.said),
    );
    let restarted = after_the_last(&after, stays);
    assert!(
        after.matches(&verified).count() == 4 && !restarted.contains("reboot: Restarting system"),
        "started again with no try left:\n{}",
        tail(&after)
    );
}

/// A machine of `at` an administrator pushes a version to, as [`updated`]
/// makes it, whose TPM holds no counter of atomos's and an owner
/// authorization another system set: its first start cannot define the
/// counter.
pub(crate) fn with_the_tpm_s_owner_elsewhere(at: &Path) -> Updated {
    let update = updated(at, Update::AsBuilt);
    seeded(at, &[("tpm2_changeauth", &["-c", "o", "another-system-s"])]);
    update
}

/// What `started` -- [`with_the_tpm_s_owner_elsewhere`] -- said once its
/// boot was reported and the version pushed: the cause named, by the unit
/// that reads the minimum and by the writer, the publication refused, and
/// nothing written.
pub(crate) fn said_the_owner_is_elsewhere(update: &Updated, started: &Started) -> String {
    let machine = &started.machine;
    let cause = "its owner hierarchy has an authorization value";
    until_said(machine, "TESTD summary", Timeout::Scenario.duration());
    let (published, publication) = update.publishing(started.port).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains(&format!("flipped refused {}", update.after))
            || publication.contains(&format!("flipped could not write {}", update.after)),
        "{publication}"
    );
    let said = plain(&machine.waiting_for(
        &format!("{cause:?} twice"),
        Timeout::Answer.duration(),
        |said| plain(said).matches(cause).count() >= 2,
    ));
    // The counter's definition refused: the record beside it is never
    // made by that unit (decision 0094).
    assert!(
        said.contains(
            "the TPM refused to define the minimum version's counter 0x01a70001: its owner \
             hierarchy has an authorization value"
        ),
        "{}",
        tail(&said)
    );
    assert_eq!(writes_said(&said), 0, "written without the minimum");
    assert_eq!(said.matches(&update.verified_before()).count(), 1);
    said
}

/// A machine of `at` an administrator pushes a version to, as [`updated`]
/// makes it, whose TPM had a counter of another program's counted thirty days past tomorrow and
/// taken away: its first start defines atomos's above it, ahead of the
/// clock (decision 0078, "The residual risk").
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
    let attributes = format!("{:#x}", atomos_image::floor::ATTRIBUTES);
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
/// pushed to it started: the version on the disk, with no record beside
/// the counter, admitted as a version of the last thirty days by its own
/// signed moment, said as a warning that names the record lost -- as a
/// machine installed on a TPM whose counters ran ahead starts (decision
/// 0094, amended 2026-12-23) -- and
/// recorded as the last version marked good once its first start was clean, the
/// minimum said ahead of the clock, the version written all the same,
/// started and marked good -- of the same day as the version before it, so
/// the record held, and nothing to record again -- and the publication
/// done.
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
    assert!(said.contains("after tomorrow"), "{}", tail(&said));
    assert!(
        said.contains("The minimum is not enforced"),
        "{}",
        tail(&said)
    );
    // Admitted by its own moment, with no record yet, and recorded in the
    // TPM beside the counter as the last version marked good, which a version is
    // held to in the minimum's place (decision 0094).
    let admitted = format!(
        "no record of the last version marked good holds {} in the minimum's place: {NONE_HELD}",
        update.before
    );
    assert!(said.contains(&admitted), "{admitted}:\n{}", tail(&said));
    assert!(
        said.contains(&format!(
            "It passes as a version whose own moment, signed in its image, is of the last {} days",
            atomos_update::floor::RECENT
        )),
        "{}",
        tail(&said)
    );
    assert!(
        said.contains(&format!(
            "{} is recorded as the last version marked good in this machine's TPM",
            update.before
        )),
        "{}",
        tail(&said)
    );
    assert!(
        said.contains(&format!(
            "{}, pushed and signed by tester, is written into",
            update.after
        )),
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

/// The TPM of the machine started in `at` ([`seeded`]), its minimum version
/// raised to the day of `version` by the commands the units run
/// (`atomos_image::floor`), before the machine first starts.
fn minimum_kept(at: &Path, version: &str) {
    use atomos_image::floor;
    let left = at.join("seeded");
    std::fs::create_dir_all(&left).expect("a directory");
    let day = atomos_update::floor::day_of(version).expect("a day");
    let at_left = left.display().to_string();
    let target = format!("echo {}", floor::count(day.number()));
    let read = floor::read_commands(&at_left, 0);
    let raise = floor::raise_commands(&at_left, &target, 0);
    seeded(at, &[("sh", &["-c", &read]), ("sh", &["-c", &raise])]);
    let public = std::fs::read_to_string(left.join(floor::PUBLIC)).expect("read");
    let count = std::fs::read(left.join(floor::COUNT)).expect("read");
    assert_eq!(
        floor::read(&public, &count).map(atomos_update::floor::day),
        Ok(day)
    );
}

/// The TPM of the machine started in `at` given the record of the last
/// version marked good as only a start of atomos writes it --
/// under the Secure Boot state that start measured, which the host's
/// emulator, measuring none, never has (decision 0094): a build of
/// `version`, by the first build's keys, on a disk of its own in `at`'s
/// `recording`, started by the same firmware -- uncounted, as a machine's
/// first start is -- on QEMU's network alone, marked good, its minimum
/// raised and recorded, and shut down. The record read back on the host is
/// `version`'s day.
fn recorded_by_a_start(at: &Path, version: &str) {
    use atomos_image::floor::{count, proven};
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
    let own = its_vault_s_passphrase(at);
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("first/keys"), at),
        at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            cards: vec![card("52:54:00:00:06:01", Some(0x10), user_network())],
            credentials: vec![credential("atomos.vault", &own)],
            ..described(at)
        },
    );
    let recorded =
        format!("{version} is recorded as the last version marked good in this machine's TPM");
    let said = plain(&machine.waiting_for(
        &format!("{recorded:?}"),
        Timeout::Scenario.duration(),
        |said| plain(said).contains(&recorded),
    ));
    assert!(said.contains(&recorded), "{}", tail(&said));
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the recording machine shut down");
    std::fs::remove_file(&disk).expect("the recording disk removed");
    let day = atomos_update::floor::day_of(version).expect("a day");
    assert_eq!(
        record_in(at),
        Some(proven::written(count(day.number())).to_vec()),
        "the record the start wrote; read, the TPM said: {}",
        why_no_record(at)
    );
}

/// The record of the last version marked good of the TPM of the machine in `at`
/// ([`seeded`]) taken away, as a system that holds the owner's empty
/// authorization takes it.
fn record_taken_away(at: &Path) {
    let index = format!("{:#x}", atomos_image::floor::proven::INDEX);
    seeded(at, &[("tpm2_nvundefine", &[index.as_str(), "-C", "o"])]);
    assert_eq!(record_in(at), None, "the record taken away");
}

/// The TPM of the machine started in `at` ([`seeded`]) given a record of
/// the last version marked good of the day of `version`, written by the
/// commands of the raise on the host -- whose emulator measured nothing,
/// so under another Secure Boot state than the machine's, as another
/// system the firmware starts writes one (decision 0094).
fn record_written_elsewhere(at: &Path, version: &str) {
    use atomos_image::floor::{count, proven};
    let left = at.join("seeded");
    std::fs::create_dir_all(&left).expect("a directory");
    let day = atomos_update::floor::day_of(version).expect("a day");
    let written = proven::written(count(day.number()));
    std::fs::write(left.join(proven::NEXT), written).expect("left to be written");
    let record = proven::record_commands(&left.display().to_string(), 0);
    seeded(at, &[("sh", &["-c", &record])]);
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
    use atomos_image::floor::proven;
    let read = at.join("record-read");
    let _ = std::fs::remove_file(&read);
    let index = format!("{:#x}", proven::INDEX);
    // What tpm2_nvread says where it reads nothing is kept beside, for a
    // test that expected a record to say why there was none
    // ([`why_no_record`]).
    let command = format!(
        "/usr/bin/tpm2_nvread -C {index} -s {} -o {} {index} 2>{} || :",
        atomos_image::floor::SIZE,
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
/// warning that names the record lost, marked good, and recorded again --
/// under this machine's Secure Boot state, the record read on the host the
/// update's day -- and the publication done.
pub(crate) fn recorded_again_by_an_update(update: &Updated, started: Started, at: &Path) -> String {
    use atomos_image::floor::{count, proven};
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
    for told in held_below(Recorded::TakenAway, &update.before)
        .into_iter()
        .chain([format!(
            "{}, pushed and signed by tester, is written into",
            update.after
        )])
    {
        assert!(first.contains(&told), "{told}:\n{}", tail(first));
    }
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    let booted = after_the_last(&said, &started).to_owned();
    for told in [
        format!(
            "no record of the last version marked good holds {} in the minimum's place: \
             {NONE_HELD}",
            update.after
        ),
        format!(
            "It passes as a version whose own moment, signed in its image, is of the last {} \
             days",
            atomos_update::floor::RECENT
        ),
    ] {
        assert!(booted.contains(&told), "{told}:\n{}", tail(&booted));
    }
    // The record's claim is told failing, as the version on the disk
    // fails it: what the update recorded is read on the host below. The
    // minimum ahead of the clock is not enforced, so its claim fails on the
    // update's start too (measured 2026-12-23).
    held(&booted, &["updates:blessed", "updates:slot"]);
    crate::acceptance::booted::failed_as_told(&booted, &["updates:floor"]);
    assert!(
        booted.contains(&format!(
            "{} is recorded as the last version marked good in this machine's TPM",
            update.after
        )),
        "{}",
        tail(&booted)
    );
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the machine shut down");
    let day = atomos_update::floor::day_of(&update.after).expect("a day");
    assert_eq!(
        record_in(at),
        Some(proven::written(count(day.number())).to_vec()),
        "recorded again"
    );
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
fn held(said: &str, claims: &[&str]) {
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

/// A disk at `at` of `bytes` holding another system: an ESP of 1 GiB with
/// that system's boot loader on it, and its own filesystem after it, the
/// bytes of which are returned with where they start -- what an
/// installation beside it must leave as they were.
fn another_system(at: &Path, bytes: u64) -> (Vec<u8>, u64) {
    let sectors = bytes / SECTOR;
    let esp = (1u64 << 30) / SECTOR;
    let theirs_at = FIRST + esp;
    let theirs: Vec<u8> = (0..(64u64 << 20))
        .map(|n| u8::try_from((n % 251) ^ (n >> 20)).expect("a byte"))
        .collect();
    let file = std::fs::File::create(at).expect("a disk");
    file.set_len(bytes).expect("its size");
    let table = gpt::write(&Table {
        guid: Guid::from_bytes(*b"another system's"),
        sector: Size::Bytes512,
        sectors,
        partitions: vec![
            Partition {
                kind: Kind::EfiSystem,
                guid: Guid::from_bytes(*b"their EFI System"),
                first: FIRST,
                sectors: esp,
                name: "EFI system partition".to_owned(),
            },
            Partition {
                kind: Kind::LinuxData,
                guid: Guid::from_bytes(*b"their filesystem"),
                first: theirs_at,
                sectors: theirs.len() as u64 / SECTOR,
                name: "their root".to_owned(),
            },
        ],
    })
    .expect("a table");
    file.write_all_at(&table.front, 0).expect("written");
    file.write_all_at(&table.back, (sectors - 33) * SECTOR)
        .expect("written");
    let loader = atomos_image::fat::File {
        path: "EFI/BOOT/BOOTX64.EFI",
        contents: b"MZ, the other system's boot loader",
    };
    let volume = atomos_image::fat::write(
        &[loader],
        (
            u32::try_from(FIRST).expect("small"),
            u32::try_from(esp).expect("small"),
        ),
        Size::Bytes512,
    )
    .expect("their ESP");
    for piece in &volume.pieces {
        file.write_all_at(&piece.bytes, FIRST * SECTOR + piece.at)
            .expect("written");
    }
    file.write_all_at(&theirs, theirs_at * SECTOR)
        .expect("written");
    (theirs, theirs_at * SECTOR)
}

/// `atomos install --beside` of [`BESIDE`] in `at`, onto a disk of 24 GiB
/// holding [`another_system`]: the disk, the keys the install signed it
/// with, and that system's partition's bytes with where they start.
pub(crate) fn installed_beside_another_system(at: &Path) -> (PathBuf, PathBuf, Vec<u8>, u64) {
    let project = changed_in_its_project(&at.join("beside"), BESIDE, |fixture| fixture);
    every_machine_keyed(&at.join("beside"));
    let settings = at.join("settings.yaml");
    std::fs::write(&settings, "hostname: beside\n").expect("the settings");
    shared_with_every_test(&at.join("cache"));
    let disk = at.join("disk.raw");
    let (theirs, theirs_at) = another_system(&disk, 24 << 30);
    let mut arguments: Vec<&std::ffi::OsStr> = vec![
        "--yes".as_ref(),
        "install".as_ref(),
        project.as_os_str(),
        "--settings".as_ref(),
        settings.as_os_str(),
        "--beside".as_ref(),
        disk.as_os_str(),
    ];
    let cache = at.join("cache");
    arguments.extend(["--cache".as_ref(), cache.as_os_str()]);
    let programs = every_program("install");
    arguments.extend(programs.iter().map(std::ffi::OsString::as_os_str));
    let said = atomos_installed(&arguments);
    assert!(said.contains("Installed"), "{said}");
    let machine = project
        .file_name()
        .and_then(|file| file.to_str())
        .and_then(|file| file.strip_suffix(".atomos.yaml"))
        .expect("a machine's file");
    let keys = machine_keys(&at.join("beside"), machine);
    (disk, keys, theirs, theirs_at)
}

/// The bytes of `disk` at `at`, as many as `like` holds.
pub(crate) fn read_at(disk: &Path, at: u64, like: &[u8]) -> Vec<u8> {
    let mut read = vec![0; like.len()];
    std::fs::File::open(disk)
        .and_then(|file| file.read_exact_at(&mut read, at))
        .expect("read");
    read
}

/// What a project of a test of the velocity brake (decision 0097) says
/// beside the fixture's: the administrators it admits more than the
/// acceptance tests' own, and its `brake` block.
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

/// Two builds of one machine in `at`, as [`updated`] makes them, each of a
/// project that says what `braking` says -- the co-signer admitted from the
/// version installed on -- the second admitting its `granted`
/// administrators more: grants the machine's velocity brake counts
/// (decision 0097) as the second is pushed.
pub(crate) fn updated_braked(at: &Path, braking: &Braking<'_>) -> Updated {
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
        ..*braking
    };
    let (fitted, before) = version_built_braked(&first, "", (quiet, &earlier), &installed);
    one_project(&first, &second);
    let (tested, after) = version_built_braked(&second, AFTER, (quiet, &later), braking);
    let disk = laid(at, &first, &fitted, Size::Bytes512);
    let image = publishable(&second, &tested, None);
    Updated {
        disk,
        second,
        image,
        before,
        after,
        sector: Size::Bytes512,
        installed: fitted,
    }
}

impl Updated {
    /// [`Updated::started`], its real-time clock starting at `base`: a
    /// wall clock set forward, as root or a firmware would set it.
    pub(crate) fn started_clocked(&self, at: &Path, base: &machine::Moment) -> Started {
        self.started_as(at, &[], Some(base))
    }

    /// `atomos publish --planned` of [`Updated::image`] to the machine
    /// behind `port`: its manifest held back until approved (decision
    /// 0097).
    pub(crate) fn publishing_planned(&self, port: u16) -> Publishing {
        Publishing::of_asking(
            &self.second.join("flipped.atomos.yaml"),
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
        let against = as_published(&at.join("first"));
        let said = atomos_typed_as(
            key,
            &[
                "--yes".as_ref(),
                "approve".as_ref(),
                "--config".as_ref(),
                self.second.as_os_str(),
                "--machine".as_ref(),
                "flipped".as_ref(),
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
        let signed = atomos_update::manifest::read(
            &std::fs::read(kept.join("manifest")).expect("the manifest pushed"),
        )
        .expect("it reads");
        let mut manifest = signed.manifest;
        manifest.version.clone_from(&version);
        manifest.root_hash = atomos_cryptography::digest::sha256(version.as_bytes());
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
        Publishing::of(&self.second.join("flipped.atomos.yaml"), image, port)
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
    let wrote = format!(
        "{}, pushed and signed by tester, is written into",
        update.after
    );
    assert!(said.contains(&wrote), "{}", tail(&said));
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
        publication.contains(&format!("flipped runs {}, marked good", update.after)),
        "{publication}"
    );
}

/// What holds the TPM's resource manager's device back from systemd on a
/// version on trial: udev runs `sleep` for the event that adds it, and
/// systemd has the device unit only once udev is done with that event
/// ([`TPM_HELD`]) -- as a udev rule that takes long leaves it. The node in
/// `/dev` is there from the kernel's start all the same, so that a check
/// started before the device unit would read the TPM and pass: what the
/// test holds is the order, the device found before the check starts.
pub(crate) const TPM_LATE: (&str, &str) = (
    "/etc/udev/rules.d/99-atomos-test-tpm-late.rules",
    "ACTION==\"add\", SUBSYSTEM==\"tpmrm\", RUN+=\"/usr/bin/sleep 30\"\n",
);

/// How long [`TPM_LATE`] holds the device back at least.
const TPM_HELD: Duration = Duration::from_secs(30);

/// A ruleset nftables does not load, laid over the version on trial's: a
/// rule that jumps to a chain nothing declares.
pub(crate) const RULESET_UNLOADABLE: (&str, &str) = (
    "/etc/nftables.conf",
    "flush ruleset\ntable inet atomos_test {\n\tchain held {\n\t\tjump nowhere\n\t}\n}\n",
);

/// What systemd says, in the journal the console carries, as it does
/// `what` with `unit`: `Starting`, `Found device`.
fn systemd_did(what: &str, unit: &str) -> String {
    format!("systemd[1]: {what} {unit}")
}

/// What systemd says, in the journal the console carries, of `unit`'s
/// state: `Failed with result`, `Triggering OnFailure= dependencies.`.
fn systemd_of(unit: &str, said: &str) -> String {
    format!("systemd[1]: {unit}: {said}")
}

/// A version pushed whose test image holds the TPM's device back
/// ([`TPM_LATE`]), onto a machine of `at`: written, started after the
/// restart, its minimum's read -- a check of the boot's assessment that
/// reads the TPM, ordered after its device -- started once the device is
/// there and only once, and the version marked good and kept (decision
/// 0078, amended 2026-12-23). What the trial's boot said, for the record.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn with_its_tpm_late_marked_good(at: &Path) -> String {
    let update = updated(at, Update::LaidOver(&[TPM_LATE]));
    let Started { machine, port } = update.started(at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let started = starting(&update.after);
    until_said(&machine, &started, Timeout::Scenario.duration());
    let said = machine.waiting_for(
        "the trial's boot to its summary",
        Timeout::Boot.duration(),
        |said| after_the_last(&plain(said), &started).contains("TESTD summary"),
    );
    let booted = after_the_last(&plain(&said), &started).to_owned();
    eprintln!("the trial's boot:\n{booted}");
    // The device came late: udev held it for as long as the rule sleeps,
    // by the kernel's clock from udev's start to systemd's finding it.
    let found = systemd_did("Found device", "dev-tpmrm0.device");
    let stamped = |marker: &str| {
        booted
            .lines()
            .find(|line| line.contains(marker))
            .and_then(atomos_testkit::timed::kernel_time)
    };
    let udev = stamped("systemd[1]: Started systemd-udevd.service");
    assert!(
        matches!((udev, stamped(&found)), (Some(udev), Some(device)) if device >= udev + TPM_HELD),
        "the TPM's device was not held back {TPM_HELD:?} past udev's start ({udev:?}):\n{}",
        tail(&booted)
    );
    // The check waited for it, and started once: its first start its verdict.
    let floor = systemd_did("Starting", atomos_config::schema::update::FLOOR);
    let (device, read) = (booted.find(&found), booted.find(&floor));
    assert!(
        device.is_some() && read.is_some() && device < read,
        "the minimum's read did not start after the TPM's device was there:\n{}",
        tail(&booted)
    );
    assert_eq!(
        booted.matches(&floor).count(),
        1,
        "the minimum's read started more than once:\n{}",
        tail(&booted)
    );
    held_with_the_updater(&booted, &["updates:blessed", "updates:floor"]);
    assert!(
        !booted.contains("reboot: Restarting system"),
        "{}",
        tail(&booted)
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    assert!(
        publication.contains(&format!(
            "flipped runs {}, proven and marked good",
            update.after
        )),
        "{publication}"
    );
    booted
}

/// A version pushed whose ruleset does not load ([`RULESET_UNLOADABLE`]),
/// onto a machine of `at`: on each of its tries, `nftables.service` -- a
/// check of the boot's assessment -- fails at its first start, never
/// started again, and the fallback starts the machine again at once, a try
/// counted off; once the tries are spent, the version before starts,
/// marked good as it was, and the publication says it fell back (decision
/// 0078, amended 2026-12-23). What the fallback's boot said.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn with_its_ruleset_unloadable_fell_back(at: &Path) -> String {
    let update = updated(at, Update::LaidOver(&[RULESET_UNLOADABLE]));
    let Started { machine, port } = update.started(at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let (before, started) = (starting(&update.before), starting(&update.after));
    let said = plain(&machine.waiting_for(
        "three tries, then the version before to its summary",
        Timeout::Scenario.duration(),
        |said| {
            let said = plain(said);
            said.contains(&started)
                && after_the_last(&said, &started).contains(&before)
                && after_the_last(&said, &before).contains("TESTD summary")
        },
    ));
    let back = after_the_last(&said, &started);
    assert!(
        back.contains(&before) && after_the_last(back, &before).contains("TESTD summary"),
        "the version before did not start again:\n{}",
        tail(&said)
    );
    // Each try: one start of the check, failed, and the machine started
    // again at once -- no restart in between, and nothing marked good.
    let failed = systemd_of("nftables.service", "Failed with result");
    let starts = systemd_did("Starting", "nftables.service");
    let fallen = systemd_of("nftables.service", "Triggering OnFailure= dependencies.");
    let tries: Vec<&str> = said
        .split(&started)
        .skip(1)
        .map(|boot| boot.split(&before).next().unwrap_or(boot))
        .collect();
    // systemd-boot's three tries of a version on trial (`+3`), each spent.
    assert_eq!(tries.len(), 3, "{}", tail(&said));
    for (number, boot) in tries.iter().enumerate() {
        eprintln!("try {}:\n{boot}", number + 1);
        assert_eq!(
            (
                boot.matches(&starts).count(),
                boot.matches(&failed).count(),
                boot.matches(&fallen).count()
            ),
            (1, 1, 1),
            "try {}: the check did not fail once, at its one start, and start the fallback:\n{}",
            number + 1,
            tail(boot)
        );
        assert!(
            boot.contains("reboot: Restarting system")
                && !reported(boot)
                    .iter()
                    .any(|line| line.starts_with("TESTD ok updates:blessed ")),
            "try {}: not started again at once, or marked good:\n{}",
            number + 1,
            tail(boot)
        );
    }
    let booted = after_the_last(back, &before).to_owned();
    held(&booted, &["updates:blessed"]);
    assert_eq!(writes_said(&said), 1, "written again after its tries");
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains(&format!("flipped fell back to {}", update.before)),
        "{publication}"
    );
    booted
}

/// What a machine says as `atomos-init` starts `version`: the version its
/// image says (decision 0078, amended 2026-12-23), said at every start.
pub(crate) fn starting(version: &str) -> String {
    format!("atomos-init: the version is {version}")
}

/// A machine whose vault its TPM opens (decision 0258), on a disk with its
/// first version in slot A, and two later versions to publish: the second
/// as built, the third spoiled past its parity. Every version is built by
/// one project's keys -- one PCR policy key, which every version's signed
/// policy is signed with, so that what the first start sealed opens in each
/// -- and its test image stands in for atomos Setup at the first start
/// ([`atomos_test_image::fitting::SETUP_CREDENTIAL`]).
pub(crate) struct Sealed {
    /// The disk.
    pub(crate) disk: PathBuf,
    /// The version on the disk.
    pub(crate) first: String,
    /// The second version: its build, the image published, its version.
    pub(crate) second: Published,
    /// The third, spoiled.
    pub(crate) third: Published,
}

/// A version to publish: the build it is published from, the finished
/// build `atomos publish` is handed, and its version.
pub(crate) struct Published {
    /// The build: its project, its machine's file and its keys.
    pub(crate) build: PathBuf,
    /// The finished build, its UKI the test's.
    pub(crate) image: PathBuf,
    /// Its version.
    pub(crate) version: String,
}

/// [`Sealed`], built in `at`.
pub(crate) fn sealed_by_its_tpm(at: &Path) -> Sealed {
    let (first, second, third) = (at.join("first"), at.join("second"), at.join("third"));
    let [earliest, earlier, later] = versions();
    let sealed = Fitted {
        pushed: true,
        breaking: false,
        sealed: true,
        laid_over: &[],
    };
    let (fitted, before) = version_built(&first, "", sealed, &earliest);
    one_project(&first, &second);
    one_project(&first, &third);
    let (pushed, after) = version_built(&second, AFTER, sealed, &earlier);
    let (spoiled, last) = version_built(&third, AFTER_THAT, sealed, &later);
    assert_eq!(
        [&before, &after, &last],
        [&earliest, &earlier, &later],
        "the versions asked for"
    );
    let disk = laid(at, &first, &fitted, Size::Bytes512);
    let image = publishable(&second, &pushed, None);
    let broken = publishable(&third, &spoiled, None);
    spoiled_past_its_parity(&broken);
    Sealed {
        disk,
        first: before,
        second: Published {
            build: second,
            image,
            version: after,
        },
        third: Published {
            build: third,
            image: broken,
            version: last,
        },
    }
}

impl Sealed {
    /// The machine started from its disk in `at` in `firmware`, its one card
    /// on QEMU's network with a port of the loopback forwarded to its
    /// receiver, handed its vault's passphrase as atomos Setup's stand-in
    /// takes it -- and nothing else: no credential the keyring opens the
    /// vault by, and nothing typed.
    pub(crate) fn started(&self, at: &Path, firmware: &qemu::Firmware) -> Started {
        let own = its_vault_s_passphrase(at);
        let (machine, port) = with_the_receiver_forwarded(|network| {
            Machine::start(
                firmware,
                at,
                &machine::Machine {
                    disks: vec![machine::Disk {
                        block: Size::Bytes512.block(),
                        ..booted_from(&self.disk)
                    }],
                    cards: vec![card("52:54:00:00:06:01", Some(0x10), network)],
                    credentials: vec![credential(
                        atomos_test_image::fitting::SETUP_CREDENTIAL,
                        &own,
                    )],
                    ..described(at)
                },
            )
        });
        Started { machine, port }
    }

    /// `atomos publish` of `version` to the machine behind `port`.
    pub(crate) fn publishing(version: &Published, port: u16) -> Publishing {
        Publishing::of(
            &version.build.join("flipped.atomos.yaml"),
            &version.image,
            port,
        )
    }
}

/// The firmware the machine of `at` starts in -- the project's db
/// certificate in PK, KEK and db ([`enrolled_firmware`]) -- or, where
/// `another` says so, with a db certificate of another key beside it in
/// db: Secure Boot still starts the project's images, and PCR 7, which
/// measures db, holds another value.
pub(crate) fn the_firmware(at: &Path, another: bool) -> qemu::Firmware {
    let keys = at.join("first/keys");
    let firmware = enrolled_firmware(&keys, at);
    if !another {
        return firmware;
    }
    let other = at.join("other-keys");
    signing_keys(&other);
    let (own, beside) = (db_certificate(&keys), db_certificate(&other));
    firmware.changed(at, "another-db.vars.fd", |store| {
        store
            .enrol(&own, &[&beside])
            .expect("the store has room for a second certificate in db");
    })
}
