// SPDX-License-Identifier: Apache-2.0

//! A running machine in a test's directory, as the updater finds one: the
//! kernel's block devices under `sys/class/block`, the disk and its
//! partitions as files under `dev`, udev's links to each slot's partitions,
//! the verified root `atomos-init` made over the slot it runs from, the
//! version its image says in its `os-release` and the root hash it was
//! started with, the ESP at `efi`, and what the build told the updater --
//! and an update for it, signed by its administrator, handed over by a
//! stand-in for the administrator's command that pushes it.

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use atomos_image::disk;
use atomos_image::gpt::{self, Guid, Kind, Partition, Table};
use atomos_image::sector;
use atomos_update::machine::SlotName;
use atomos_update::manifest::{Declared, Held, Manifest};
use atomos_update::source::{Handed, Handing as Pieces, Request, Source};
use atomos_vault::administrator::{Administrator, Day, PrivateKey};

/// The version the machine runs.
pub(crate) const RUNNING: &str = "20261201t0800z";

/// The version the update brings.
pub(crate) const NEWER: &str = "20261213t1200z";

/// The version slot B held before, where a test says it held one.
pub(crate) const BEFORE: &str = "20261101t0800z";

/// The disk's own identifier.
pub(crate) fn disk_guid() -> Guid {
    Guid::from_bytes(*b"the machine disk")
}

/// Sectors of each slot's system partition: small, as the writer reads a
/// slot's size from its partition.
pub(crate) const SYSTEM_SECTORS: u64 = 256;

/// Sectors of each slot's verity partition.
pub(crate) const VERITY_SECTORS: u64 = 64;

/// The root hash of the system that runs.
pub(crate) const RUNNING_ROOT: [u8; 32] = [0x11; 32];

/// Where the kernel shows the identifier of the verified root's device
/// (`dm/uuid`), which names the root hash it was verified against.
pub(crate) const IDENTIFIED: &str = "sys/class/block/dm-0/dm/uuid";

/// What the floor's unit left of the record of the last version marked good
/// (decision 0094), as [`Machine::proven`] lays it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Left {
    /// The record, holding the count.
    Record(u64),
    /// The mark that the TPM holds no index at its handle.
    Absent,
    /// An index of its shape under another write policy.
    Unbound,
    /// Defined, and never written.
    Unwritten,
    /// What the TPM refused as the record was read.
    Failed,
    /// Nothing at all.
    Nothing,
}

/// The TPM a test that reaches none is given: a port on the loopback
/// address nothing listens on, which refuses at once.
pub(crate) const NO_TPM: atomos_cryptography::tpm::Device =
    atomos_cryptography::tpm::Device::Emulator { port: 1 };

/// The TPM's reading the check of the minimum makes
/// (`atomos_update::program::Context::floor_read`) in a test of its
/// verdicts, which reaches no TPM: what the test left in the minimum's
/// directory ([`Machine::floor`], [`Machine::proven`]), read back as the
/// writer reads it -- what does not read standing for a TPM that refused,
/// its cause kept -- and left again by the check as a reading of a TPM is.
pub(crate) fn as_left(context: &atomos_update::program::Context) -> atomos_update::kept::Read {
    use atomos_update::kept::Unkept;
    let updater = atomos_update::machine::Machine::under(&context.root);
    let refused =
        |error: atomos_update::machine::Error| Unkept::Unopened(atomos_error::said(&error));
    (
        updater.floor().map_err(refused),
        updater.proven().map_err(refused),
    )
}

/// The day the tests judge signatures on.
pub(crate) fn today() -> Day {
    "2026-12-13".parse().expect("a day")
}

/// An output that takes nothing: udev's standard output gone, or a
/// connection whose other end ended -- every write refused, as a pipe whose
/// reader ended refuses it.
pub(crate) struct Closed;

impl std::io::Write for Closed {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The clocks the program reads itself on [`today`]: noon by the wall
/// clock, an hour into the boot, the time service not saying the clock is
/// set.
pub(crate) fn now() -> atomos_update::braked::Clocks {
    atomos_update::braked::Clocks {
        wall: 1_797_163_200_000,
        boottime: 3_600_000,
        synchronised: false,
    }
}

std::thread_local! {
    /// The spans each asking of the clock on this thread was given, in
    /// order ([`asked_within`]).
    static ASKED: std::cell::RefCell<Vec<std::time::Duration>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The kernel's flag agreeing with a time service that says the clock is
/// synchronised -- a [`atomos_update::program::Context`]'s reading of it.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the context's reading of the flag returns what the kernel answers"
)]
pub(crate) fn kernel_agrees() -> Result<bool, atomos_syscall_process::Errno> {
    Ok(true)
}

/// The time service saying the clock is synchronised, today the context's
/// day -- a [`atomos_update::program::Context`]'s asking of the clock -- the
/// span it was given recorded.
pub(crate) fn clock_set(
    context: &atomos_update::program::Context,
    within: std::time::Duration,
) -> Result<atomos_update::floor::Clock, atomos_update::clock::Error> {
    answered(
        within,
        Ok(atomos_update::floor::Clock::Synchronised(context.today)),
    )
}

/// The same, the time service not saying the clock is synchronised within
/// the span.
pub(crate) fn clock_unset(
    _: &atomos_update::program::Context,
    within: std::time::Duration,
) -> Result<atomos_update::floor::Clock, atomos_update::clock::Error> {
    answered(within, Ok(atomos_update::floor::Clock::Unsynchronised))
}

/// The same, the time service taking the question and never answering it.
pub(crate) fn clock_unsaid(
    context: &atomos_update::program::Context,
    within: std::time::Duration,
) -> Result<atomos_update::floor::Clock, atomos_update::clock::Error> {
    answered(
        within,
        Err(atomos_update::clock::Error {
            at: atomos_update::clock::interface(&context.root),
            source: atomos_time_interface::client::Error::Unanswered {
                within: within.max(atomos_time_interface::client::ANSWERED_WITHIN),
            },
        }),
    )
}

/// `said`, as the time service answered an asking given `within`: the
/// span recorded for [`asked_within`].
fn answered(
    within: std::time::Duration,
    said: Result<atomos_update::floor::Clock, atomos_update::clock::Error>,
) -> Result<atomos_update::floor::Clock, atomos_update::clock::Error> {
    ASKED.with_borrow_mut(|asked| asked.push(within));
    said
}

/// [`clock_set`] where `set`, [`clock_unset`] where not.
pub(crate) fn clock(
    set: bool,
) -> fn(
    &atomos_update::program::Context,
    std::time::Duration,
) -> Result<atomos_update::floor::Clock, atomos_update::clock::Error> {
    if set { clock_set } else { clock_unset }
}

/// What a test's unit held at most -- a [`atomos_update::program::Context`]'s
/// reader of its peak, which a machine's group answers --: the unit a
/// part's tests stand in for, which says it as it ends.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the context's reader of a peak, whose type a machine's reading gives: it may fail there"
)]
pub(crate) fn held() -> Result<Option<atomos_peer::peak::Peak>, atomos_peer::peak::Error> {
    Ok(Some(atomos_peer::peak::Peak {
        unit: "atomos-update-test.service".to_owned(),
        bytes: 4_096,
    }))
}

/// The spans the clock was asked for on this thread since the last call,
/// in order: how long each judgement let the time service be followed.
pub(crate) fn asked_within() -> Vec<std::time::Duration> {
    ASKED.with_borrow_mut(std::mem::take)
}

/// A pass of the writer's on [`today`], the clocks reading [`now`].
pub(crate) fn pass() -> atomos_update::written::Pass {
    atomos_update::written::Pass {
        today: today(),
        now: now(),
    }
}

/// A machine in a test's directory.
pub(crate) struct Machine {
    pub(crate) directory: atomos_testkit::shallow::Directory,
    pub(crate) key: PrivateKey,
    /// The size of its disk's logical sector, which the disk is laid out in.
    pub(crate) sector: sector::Size,
}

/// Where each partition starts and how many sectors it holds, in sectors of
/// `sector`'s size: the ESP, system A, verity A, system B, verity B -- the
/// same bytes on a disk of either size.
fn placed(sector: sector::Size) -> [(u64, u64); 5] {
    let in_sectors = |sectors_of_512: u64| sectors_of_512 * 512 / sector.bytes();
    let esp = (in_sectors(2048), in_sectors(2048));
    let (system, verity) = (in_sectors(SYSTEM_SECTORS), in_sectors(VERITY_SECTORS));
    let a = esp.0 + esp.1;
    let a_verity = a + system;
    let b = a_verity + verity;
    let b_verity = b + system;
    [
        esp,
        (a, system),
        (a_verity, verity),
        (b, system),
        (b_verity, verity),
    ]
}

/// A PE32+ image of `sections`, each its name and its bytes, in their
/// order, with the optional header and the data directories a signature's
/// table is named in: what the writer reads a UKI's signed sections from,
/// unsigned.
pub(crate) fn unsigned_uki_of(sections: &[(&str, &[u8])]) -> Vec<u8> {
    const PE: usize = 0x40;
    const OPTIONAL: usize = PE + 24;
    const OPTIONAL_SIZE: usize = 240;
    const TABLE: usize = OPTIONAL + OPTIONAL_SIZE;
    const ENTRY: usize = 40;
    let headers = (TABLE + ENTRY * sections.len()).next_multiple_of(0x200);
    let mut image = vec![0u8; headers];
    let put = |image: &mut Vec<u8>, at: usize, bytes: &[u8]| {
        image[at..at + bytes.len()].copy_from_slice(bytes);
    };
    put(&mut image, 0, b"MZ");
    put(
        &mut image,
        0x3C,
        &u32::try_from(PE).expect("small").to_le_bytes(),
    );
    put(&mut image, PE, b"PE\0\0");
    put(&mut image, PE + 4, &0x8664u16.to_le_bytes());
    let count = u16::try_from(sections.len()).expect("few");
    put(&mut image, PE + 6, &count.to_le_bytes());
    put(
        &mut image,
        PE + 20,
        &u16::try_from(OPTIONAL_SIZE).expect("small").to_le_bytes(),
    );
    put(&mut image, OPTIONAL, &0x20Bu16.to_le_bytes());
    put(
        &mut image,
        OPTIONAL + 60,
        &u32::try_from(headers).expect("small").to_le_bytes(),
    );
    // Sixteen data directories, the certificate table's among them.
    put(&mut image, OPTIONAL + 108, &16u32.to_le_bytes());
    for (index, (name, bytes)) in sections.iter().enumerate() {
        let entry = TABLE + ENTRY * index;
        put(&mut image, entry, name.as_bytes());
        let length = u32::try_from(bytes.len()).expect("short");
        put(&mut image, entry + 8, &length.to_le_bytes());
        put(&mut image, entry + 16, &length.to_le_bytes());
        let at = u32::try_from(image.len()).expect("short");
        put(&mut image, entry + 20, &at.to_le_bytes());
        image.extend_from_slice(bytes);
    }
    image
}

/// `uki` signed with `key`, as a build signs one (Authenticode).
pub(crate) fn signed_with(uki: Vec<u8>, key: &atomos_testkit::secure_boot::DbKey) -> Vec<u8> {
    atomos_image::signed_data::Signatory::of(&key.certificate)
        .expect("a db certificate")
        .signed(uki, &key.key)
        .expect("signed")
}

/// A UKI of `sections`, signed with the project's key, whose certificate
/// every machine of the tests names (`atomos_image::admission::SIGNERS`).
pub(crate) fn uki_of(sections: &[(&str, &[u8])]) -> Vec<u8> {
    signed_with(
        unsigned_uki_of(sections),
        &atomos_testkit::secure_boot::PROJECT,
    )
}

/// A UKI whose one section is a `.cmdline` of `line`, and no `.osrel`: a
/// UKI that says no version.
pub(crate) fn uki(line: &str) -> Vec<u8> {
    uki_of(&[(".cmdline", line.as_bytes())])
}

/// The `os-release` the build writes into the image of `version` that
/// declares `declared`: its version, and the digest of its declaration
/// (decision 0078, amended 2026-12-23).
pub(crate) fn os_release(version: &str, declared: &Declared) -> String {
    format!(
        "NAME=\"atomos\"\nIMAGE_ID=gw\nIMAGE_VERSION={version}\n{}={}\n",
        atomos_brake::declaration::FIELD,
        atomos_hexadecimal::encode(declared.declaration().digest())
    )
}

/// The UKI of the image of `version` verified against `root_hash` that
/// declares `declared`, as the build makes one: its command line names the
/// root hash, its `.osrel` says the version and carries the declaration's
/// digest -- by the one maker of a test's UKIs, an entry systemd-boot makes
/// of it ([`atomos_testkit::uki`]) -- signed with the project's key, as the
/// build signs it ([`signed_as_built`]).
pub(crate) fn image_uki(root_hash: &[u8; 32], version: &str, declared: &Declared) -> Vec<u8> {
    let line = format!(
        "roothash={} systemd.verity_root_options=superblock=false",
        atomos_hexadecimal::encode(root_hash)
    );
    uki_saying(&line, version, declared)
}

/// The UKI of the image of `version` that declares `declared`, its command
/// line `line`, signed with the project's key as the build signs it.
pub(crate) fn uki_saying(line: &str, version: &str, declared: &Declared) -> Vec<u8> {
    signed_as_built(atomos_testkit::uki::with_release(
        &os_release(version, declared),
        line,
    ))
}

/// `uki`, one of [`atomos_testkit::uki`]'s, signed with the project's key
/// as a build signs one: its stub's optional header first says its sixteen
/// data directories, the certificate table's among them, which the maker's
/// stub leaves uncounted (`NumberOfRvaAndSizes`, 108 bytes into the
/// optional header at 152), and with none an image has no place for a
/// signature.
fn signed_as_built(mut uki: Vec<u8>) -> Vec<u8> {
    uki[152 + 108..152 + 112].copy_from_slice(&16u32.to_le_bytes());
    signed_with(uki, &atomos_testkit::secure_boot::PROJECT)
}

/// The UKI of the version that runs, [`RUNNING`]: its `.osrel` says the
/// version, under the image's own name, `IMAGE_ID`, which every version of
/// one machine's says alike ([`os_release`]), and its command line names
/// [`RUNNING_ROOT`].
pub(crate) fn running_uki() -> Vec<u8> {
    atomos_testkit::uki::with_release(
        &format!("NAME=\"atomos\"\nIMAGE_ID=gw\nIMAGE_VERSION={RUNNING}\n"),
        &format!(
            "quiet roothash={} systemd.verity_root_options=superblock=false",
            atomos_hexadecimal::encode(RUNNING_ROOT)
        ),
    )
}

/// The hardware of the machine the tests run on: four gibibytes, two
/// processors, x86-64-v3 and the platform every device has, Secure Boot on,
/// a disk and two ports -- no AES-NI.
pub(crate) static HARDWARE: std::sync::LazyLock<atomos_hardware::inventory::Inventory> =
    std::sync::LazyLock::new(|| {
        // As the hardware unit records it, read as the writer reads it.
        atomos_hardware::inventory::read(
            "memory 4294967296\ncores 2\ncapabilities x86-64-v3,tpm-2.0,uefi,secure-boot\n\
             capabilities-not-known none\nsecure-boot on\nflaws known\n\
             memory-encryption known none\nkernel-sme known not-offered\n\
             disk vda 34359738368 \
             [vda] hdd 512/512 write-back not-reported:none not-reported:none no-raid\n\
             port enp0s2\nport enp0s3\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    });

/// What every version of the tests needs: a gibibyte and a quarter, one
/// processor, the platform every device has, one disk of 20 GB and a port
/// -- AES-NI recommended, which the machine lacks.
pub(crate) fn requirements() -> atomos_hardware::requirements::Requirements {
    use atomos_hardware::capability::Capability;
    use atomos_hardware::requirements::{Level, Requirements};
    Requirements::new(
        &Level {
            boot: 120 << 20,
            memory: 1280 << 20,
            cores: 1,
            capabilities: [
                Capability::MicroarchitectureLevel,
                Capability::Tpm2,
                Capability::Uefi,
                Capability::SecureBoot,
            ]
            .into(),
            disks: vec![20_000_000_000],
            nvme: 0,
            ports: 1,
        },
        &Level {
            capabilities: [Capability::Aes].into(),
            ..Level::default()
        },
    )
}

/// The administrators a machine whose administrator holds `key` trusts, as
/// the build told it and as every manifest of its project declares them:
/// `nick`, alone.
pub(crate) fn administrators(key: &PrivateKey) -> Vec<Administrator> {
    vec![Administrator {
        name: "nick".to_owned(),
        key: key.public().expect("public"),
        created: "2026-12-01".parse().expect("a day"),
        expires: "2027-12-01".parse().expect("a day"),
    }]
}

/// An update's three parts and its manifest.
#[derive(Clone)]
pub(crate) struct Update {
    pub(crate) system: Vec<u8>,
    pub(crate) verity: Vec<u8>,
    pub(crate) uki: Vec<u8>,
    pub(crate) manifest: Manifest,
}

impl Update {
    /// The update to `version`: a system, its verity partition, and a UKI
    /// whose command line names its root hash and whose `.osrel` says its
    /// version and what it declares, its manifest declaring the
    /// administrator holding `key` as the machine trusts them.
    pub(crate) fn of(version: &str, key: &PrivateKey) -> Self {
        let system: Vec<u8> = (0..60_000u32).map(|n| (n % 251) as u8).collect();
        let verity: Vec<u8> = (0..20_000u32).map(|n| (n % 239) as u8).collect();
        let root_hash = [0x5a; 32];
        let declared = Declared::administrators(administrators(key));
        let uki = image_uki(&root_hash, version, &declared);
        let held = |bytes: &[u8]| Held {
            bytes: bytes.len() as u64,
            sha256: atomos_cryptography::digest::content(bytes),
        };
        let manifest = Manifest {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            version: version.to_owned(),
            requires: None,
            follows: None,
            root_hash,
            system: held(&system),
            verity: held(&verity),
            uki: held(&uki),
            requirements: requirements(),
            expires: "2027-01-12".parse().expect("a day"),
            deadline: None,
            declared,
        };
        Self {
            system,
            verity,
            uki,
            manifest,
        }
    }

    /// The update to `version` as a build makes one: a system of whole
    /// blocks, the verity partition made of it, and a UKI whose command line
    /// says both as a build writes it ([`atomos_image::verity::Verity::cmdline`])
    /// -- what an installer stick carries, whose partitions end where the
    /// command line says.
    pub(crate) fn verified(version: &str, key: &PrivateKey) -> Self {
        let system: Vec<u8> = (0..8 * 4096u32).map(|n| (n % 251) as u8).collect();
        let written = atomos_image::verity::write(&system, [3; 32]).expect("whole blocks");
        let mut update = Self::of(version, key);
        update.uki = uki_saying(
            &format!("quiet {} console=ttyS0", written.verity.cmdline()),
            version,
            &update.manifest.declared,
        );
        let held = |bytes: &[u8]| Held {
            bytes: bytes.len() as u64,
            sha256: atomos_cryptography::digest::content(bytes),
        };
        update.manifest.root_hash = written.verity.root;
        update.manifest.system = held(&system);
        update.manifest.verity = held(&written.partition);
        update.manifest.uki = held(&update.uki);
        update.system = system;
        update.verity = written.partition;
        update
    }

    /// The same, its image and its manifest declaring `declared`: its UKI
    /// made again to carry its digest, and the manifest holding the new
    /// UKI.
    pub(crate) fn declaring(mut self, declared: Declared) -> Self {
        self.uki = image_uki(&self.manifest.root_hash, &self.manifest.version, &declared);
        self.manifest.uki = Held {
            bytes: self.uki.len() as u64,
            sha256: atomos_cryptography::digest::content(&self.uki),
        };
        self.manifest.declared = declared;
        self
    }

    /// The same, its image and its manifest declaring `more`
    /// administrators besides the machine's, each of a key of its own,
    /// named after `named`: as many grants, as the velocity brake counts
    /// them (decision 0097).
    pub(crate) fn granting(self, named: &str, more: usize) -> Self {
        let mut declared = self.manifest.declared.clone();
        for number in 0..more {
            declared.administrators.push(Administrator {
                name: format!("admin-{}-{number}", named.to_ascii_lowercase()),
                key: PrivateKey::generate()
                    .expect("a key")
                    .public()
                    .expect("public"),
                created: "2026-12-01".parse().expect("a day"),
                expires: "2027-12-01".parse().expect("a day"),
            });
        }
        self.declaring(declared)
    }

    /// The files an administrator's command hands over for it to
    /// `machine`, by the names the writer asks for, the manifest signed by
    /// the machine's administrator following the publication the machine
    /// took last ([`Machine::published`]): one read just now.
    pub(crate) fn served(&self, machine: &Machine) -> BTreeMap<String, Vec<u8>> {
        self.served_by(machine, &machine.key)
    }

    /// [`Update::served`], the manifest signed by `key`.
    pub(crate) fn served_by(
        &self,
        machine: &Machine,
        key: &PrivateKey,
    ) -> BTreeMap<String, Vec<u8>> {
        self.following(machine.published(), key)
    }

    /// [`Update::served_by`], the manifest following `follows` -- the
    /// publication a machine was read at, however long ago.
    pub(crate) fn following(
        &self,
        follows: Option<[u8; 32]>,
        key: &PrivateKey,
    ) -> BTreeMap<String, Vec<u8>> {
        let version = &self.manifest.version;
        let manifest = Manifest {
            follows,
            ..self.manifest.clone()
        };
        BTreeMap::from([
            (
                "manifest".to_owned(),
                manifest.signed(key).expect("signed").into_bytes(),
            ),
            (format!("{version}.root.raw"), self.system.clone()),
            (format!("{version}.root-verity.raw"), self.verity.clone()),
            (format!("{version}.efi"), self.uki.clone()),
        ])
    }
}

/// A stand-in for the administrator's command, on the push's far side: the
/// files it hands over by name, in pieces as the command hands them
/// ([`Pieces`]), and what it was asked, in order -- each question as the
/// writer's line says it, a part past its start with its byte, with what
/// `seen` saw of the machine when it came. A file it does not have it hands
/// nothing of, not even the last piece, as a command that went before it
/// answered; one it is to cut short, its first bytes and no last piece, as
/// a command whose connection was cut.
pub(crate) struct Handing<'a> {
    pub(crate) files: BTreeMap<String, Vec<u8>>,
    pub(crate) asked: Mutex<Vec<(String, String)>>,
    pub(crate) seen: Box<dyn Fn() -> String + 'a>,
    /// A file to cut short, and after how many of its bytes.
    pub(crate) cut: Option<(String, usize)>,
    /// After how many questions the connection is gone, where it goes: each
    /// later one refused as it is opened, as a connection whose other end
    /// went.
    pub(crate) gone_after: Option<usize>,
}

impl<'a> Handing<'a> {
    /// Handing over `files`.
    pub(crate) fn of(files: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            files,
            asked: Mutex::new(Vec::new()),
            seen: Box::new(String::new),
            cut: None,
            gone_after: None,
        }
    }

    /// Handing over `files`, and noting what `seen` sees at each question.
    pub(crate) fn seeing(files: BTreeMap<String, Vec<u8>>, seen: impl Fn() -> String + 'a) -> Self {
        Self {
            files,
            asked: Mutex::new(Vec::new()),
            seen: Box::new(seen),
            cut: None,
            gone_after: None,
        }
    }

    /// Handing over `files`, the one named `name` cut short after `after`
    /// of its bytes.
    pub(crate) fn cutting(files: BTreeMap<String, Vec<u8>>, name: &str, after: usize) -> Self {
        Self {
            cut: Some((name.to_owned(), after)),
            ..Self::of(files)
        }
    }

    /// The names asked for, in order.
    pub(crate) fn names(&self) -> Vec<String> {
        self.asked
            .lock()
            .expect("the log")
            .iter()
            .map(|(name, _)| name.clone())
            .collect()
    }
}

impl Source for Handing<'_> {
    fn open(&self, request: &Request) -> std::io::Result<Box<dyn std::io::Read>> {
        let name = request.file();
        let mut asked = self.asked.lock().expect("the log");
        if self.gone_after.is_some_and(|after| asked.len() >= after) {
            return Err(std::io::ErrorKind::ConnectionRefused.into());
        }
        asked.push((request.line(), (self.seen)()));
        drop(asked);
        let mut handed = Vec::new();
        let from = match request {
            Request::Part { from, .. } => usize::try_from(*from).expect("small"),
            Request::Manifest | Request::Approval { .. } | Request::Quorum => 0,
        };
        if let Some(bytes) = self.files.get(&name).map(|bytes| &bytes[from..]) {
            let mut pieces = Pieces::onto(&mut handed);
            match &self.cut {
                Some((cut, after)) if *cut == name => {
                    pieces.write_all(&bytes[..*after]).expect("in memory");
                }
                _ => {
                    pieces.write_all(bytes).expect("in memory");
                    pieces.finished().expect("in memory");
                }
            }
        }
        Ok(Box::new(Handed::from(std::io::Cursor::new(handed))))
    }
}

impl Machine {
    /// A machine running [`RUNNING`] from slot A of `vda`, slot B holding
    /// what a slot holds before anything is written into it -- and the
    /// UKI of `b` on the ESP, where a version is given -- its administrator
    /// `nick` with a key of the test's own.
    pub(crate) fn new(b: Option<&str>) -> Self {
        Self::on(b, sector::Size::Bytes512)
    }

    /// As [`Machine::new`], on a disk of `sector`-byte sectors, laid out in
    /// them as the installer lays such a disk out (decision 0133).
    pub(crate) fn on(b: Option<&str>, sector: sector::Size) -> Self {
        // The kit's directory (§5d rule 31), whose path is short wherever
        // it lies: the program under test reaches the writer's and the
        // report's sockets by their paths below the machine's root. The
        // machine is about 1.5 MB: its slots are small and its disk sparse.
        let directory =
            atomos_testkit::shallow::directory("update").expect("a directory of the test's own");
        let key = PrivateKey::generate().expect("a key");
        let machine = Self {
            directory,
            key,
            sector,
        };
        machine.lay_out(b);
        // The directory a reason to start the machine again is left in, as
        // the units that leave one have systemd make it.
        std::fs::create_dir_all(machine.path(atomos_update::machine::RESTART))
            .expect("the units' runtime directory");
        // The receiver's, kept past each of its runs, which holds the lock
        // of the one publication carried at a time.
        std::fs::create_dir_all(
            machine
                .path(atomos_update::machine::PUBLICATION)
                .parent()
                .expect("its directory"),
        )
        .expect("the receiver's runtime directory");
        // The firmware's variables, as efivarfs gives them on a machine the
        // firmware booted -- the boot not counted until a test counts it.
        std::fs::create_dir_all(machine.updater().variables().place())
            .expect("the firmware's variables");
        machine
    }

    /// Its root.
    pub(crate) fn root(&self) -> &Path {
        self.directory.path()
    }

    /// `relative` under its root.
    pub(crate) fn path(&self, relative: &str) -> PathBuf {
        self.root().join(relative.trim_start_matches('/'))
    }

    /// `contents` written at `relative`, its directories made.
    pub(crate) fn write(&self, relative: &str, contents: impl AsRef<[u8]>) {
        let path = self.path(relative);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("its directory");
        std::fs::write(path, contents).expect("written");
    }

    /// The machine as the updater finds it.
    pub(crate) fn updater(&self) -> atomos_update::machine::Machine {
        atomos_update::machine::Machine::under(self.root())
    }

    /// The disk: its table, each slot's partitions named and identified as
    /// the disk was laid out with them.
    fn lay_out(&self, b: Option<&str>) {
        self.tabled(true);
        self.kernel_s_view();
        self.told(b);
    }

    /// The disk's table written again without its ESP: a disk that holds
    /// two slots and no EFI System partition.
    pub(crate) fn esp_taken_out_of_the_table(&self) {
        self.tabled(false);
    }

    /// The disk's table written, its ESP in it where `esp`.
    fn tabled(&self, esp: bool) {
        let placed = placed(self.sector);
        let one = self.sector.bytes();
        let last = placed[4].0 + placed[4].1;
        let sectors = last + (1 << 20) / one;
        let slots = [placed[1], placed[2], placed[3], placed[4]];
        let mut partitions: Vec<Partition> = esp
            .then(|| Partition {
                kind: Kind::EfiSystem,
                guid: Guid::from_bytes(*b"the machine  ESP"),
                first: placed[0].0,
                sectors: placed[0].1,
                name: "EFI System".to_owned(),
            })
            .into_iter()
            .collect();
        partitions.extend(disk::slot_partitions(disk_guid(), slots));
        let table = gpt::write(&Table {
            guid: disk_guid(),
            sector: self.sector,
            sectors,
            partitions,
        })
        .expect("a table");
        std::fs::create_dir_all(self.path("dev")).expect("dev");
        let disk = std::fs::File::create(self.path("dev/vda")).expect("the disk");
        disk.set_len(sectors * one).expect("its size");
        disk.write_all_at(&table.front, 0).expect("written");
        let back = sectors - gpt::Written::reserved_at_the_end(self.sector);
        disk.write_all_at(&table.back, back * one).expect("written");
    }

    /// udev's links to each slot's partitions, as `atomos-update slot-of`
    /// names them: relative, as udev makes them.
    pub(crate) fn linked(&self) {
        std::fs::create_dir_all(self.path("dev/disk/atomos")).expect("made");
        for (number, link) in (2..).zip(SlotName::ALL.into_iter().flat_map(SlotName::links)) {
            let at = self.path(&format!("dev/disk/atomos/{link}"));
            let _ = std::fs::remove_file(&at);
            // From `dev/disk/atomos`, two directories up: `dev`.
            let target = std::path::Path::new("..")
                .join("..")
                .join(format!("vda{number}"));
            std::os::unix::fs::symlink(target, at).expect("linked");
        }
    }

    /// The kernel's view of the disk and its partitions, under `sys`, each
    /// partition a file under `dev` holding what a slot held before.
    fn kernel_s_view(&self) {
        self.write("sys/class/block/vda/dev", "254:0\n");
        self.write(
            "sys/class/block/vda/queue/logical_block_size",
            format!("{}\n", self.sector.bytes()),
        );
        for (number, (_, sectors)) in (1..).zip(placed(self.sector)) {
            let name = format!("vda{number}");
            for under in [
                format!("sys/class/block/{name}"),
                format!("sys/class/block/vda/{name}"),
            ] {
                self.write(&format!("{under}/dev"), format!("254:{number}\n"));
                self.write(&format!("{under}/partition"), format!("{number}\n"));
            }
            // What a slot held before: bytes the writer writes over.
            self.write(
                &format!("dev/{name}"),
                vec![0xee; usize::try_from(sectors * self.sector.bytes()).expect("small")],
            );
        }
    }

    /// The verified root, as the kernel shows it: the device-mapper's
    /// device `root`, reading the partitions `beneath` -- and still made
    /// with the identifier [`Machine::booted`] gave it.
    pub(crate) fn runs_from(&self, beneath: &[&str]) {
        let slaves = self.path("sys/class/block/dm-0/slaves");
        let _ = std::fs::remove_dir_all(&slaves);
        let _ = std::fs::remove_file(&slaves);
        self.write("sys/class/block/dm-0/dev", "253:0\n");
        self.write("sys/class/block/dm-0/dm/name", "root\n");
        std::fs::create_dir_all(self.path("sys/class/block/dm-0/slaves")).expect("made");
        for partition in beneath {
            std::fs::create_dir(self.path(&format!("sys/class/block/dm-0/slaves/{partition}")))
                .expect("made");
        }
    }

    /// What the floor's unit read of the TPM: the counter, of `count`, as
    /// `atomos-update floor check` leaves it.
    pub(crate) fn floor(&self, count: u64) {
        atomos_update::kept::left_minimum(
            &self.path(atomos_image::floor::DIRECTORY.trim_start_matches('/')),
            &Ok(atomos_image::floor::Floor { count }),
        )
        .expect("left");
    }

    /// The TPM's record of the last version marked good, as the floor's
    /// unit leaves it (decision 0094): what it read at the record's handle,
    /// as `left` says.
    pub(crate) fn proven(&self, left: Left) {
        use atomos_image::floor::DIRECTORY;
        use atomos_image::floor::proven::{ABSENT, FAILED, UNBOUND, UNWRITTEN, VALUE};
        use atomos_update::floor::{Lost, Proven};
        use atomos_update::kept::Unkept;
        let directory = self.path(DIRECTORY.trim_start_matches('/'));
        let read = match left {
            Left::Record(count) => {
                // Any count, also one of no day: the bytes the TPM holds.
                for file in [VALUE, ABSENT, UNWRITTEN, UNBOUND, FAILED] {
                    let _ = std::fs::remove_file(directory.join(file));
                }
                self.write(
                    &format!("{}/{VALUE}", DIRECTORY.trim_start_matches('/')),
                    count.to_be_bytes(),
                );
                return;
            }
            Left::Absent => Ok(Proven::Lost(Lost::Absent)),
            Left::Unbound => Ok(Proven::Lost(Lost::Unbound)),
            Left::Unwritten => Ok(Proven::Lost(Lost::Empty)),
            Left::Failed => Err(Unkept::Unopened(
                "TPM2_NV_Read: 0x923, the TPM was not ready".to_owned(),
            )),
            Left::Nothing => {
                for file in [VALUE, ABSENT, UNWRITTEN, UNBOUND, FAILED] {
                    let _ = std::fs::remove_file(directory.join(file));
                }
                return;
            }
        };
        atomos_update::kept::left_proven(&directory, &read).expect("left");
    }

    /// What the image that runs says of itself in its `os-release`
    /// ([`atomos_update::release::FILE`]): `text`.
    pub(crate) fn says(&self, text: &str) {
        self.write(atomos_update::release::FILE, text);
    }

    /// The file systemd-boot counts this boot's try in, `file` -- a system
    /// entry's file name -- as efivarfs gives its `LoaderBootCountPath`:
    /// none where `file` is none, the boot not counted.
    pub(crate) fn counted_in(&self, file: Option<&str>) {
        let variable = format!(
            "{}/{}",
            atomos_uefi_variables::EFIVARS.trim_start_matches('/'),
            atomos_uefi_variables::Variable::LOADER_BOOT_COUNT_PATH.file_name()
        );
        let entry = file.map(|file| format!("\\loader\\entries\\{file}"));
        let Some(entry) = entry else {
            let _ = std::fs::remove_file(self.path(&variable));
            return;
        };
        let value = atomos_uefi_variables::Value::text_of(
            atomos_uefi_variables::Attributes::BOOTSERVICE_ACCESS
                | atomos_uefi_variables::Attributes::RUNTIME_ACCESS,
            &entry,
        );
        self.write(&variable, value.bytes());
    }

    /// The root hash the running system was verified against, `root_hash`,
    /// as the kernel shows the identifier `atomos-init` made the verified
    /// root with ([`IDENTIFIED`]).
    pub(crate) fn booted(&self, root_hash: &[u8; 32]) {
        self.write(
            IDENTIFIED,
            format!(
                "{}{}\n",
                atomos_init::verity::identifier::PREFIX,
                atomos_hexadecimal::encode(root_hash)
            ),
        );
    }

    /// `inventory`, as `atomos-update hardware` records the machine's
    /// hardware for the writer.
    pub(crate) fn hardware(&self, inventory: &atomos_hardware::inventory::Inventory) {
        self.write(
            &format!(
                "{}/{}",
                atomos_hardware::inventory::RECORDED.trim_start_matches('/'),
                atomos_hardware::inventory::RECORD
            ),
            inventory.lines(),
        );
    }

    /// What `atomos-init` and the build told the machine: the slot it runs
    /// from, its version in its image's `os-release`, its settings, its
    /// administrators, and the UKI of each version a slot holds.
    fn told(&self, b: Option<&str>) {
        self.linked();
        self.runs_from(&["vda2", "vda3"]);
        self.says(&os_release(
            RUNNING,
            &Declared::administrators(administrators(&self.key)),
        ));
        // The TPM's record of the last version marked good, as a machine's first
        // start finds it: none at its handle, until a version is marked
        // good (decision 0094).
        self.proven(Left::Absent);
        // The version that runs marked good: the TPM's minimum its day.
        self.floor(atomos_image::floor::count(
            atomos_update::floor::day_of(RUNNING)
                .expect("a day")
                .number(),
        ));
        self.write(
            atomos_update::settings::FILE,
            "# Written by atomos.\nproject office\nmachine gw\n",
        );
        // The floor the configuration holds the machine to: none, as on
        // every machine but the plane's.
        let floor = atomos_hardware::requirements::Level::default();
        self.write(
            atomos_hardware::requirements::FLOOR_IN_IMAGE.trim_start_matches('/'),
            atomos_hardware::requirements::Requirements::new(&floor, &floor).lines(),
        );
        self.write(
            atomos_update::administrators::FILE,
            format!("# Written by atomos.\n{}\n", administrators(&self.key)[0]),
        );
        // The velocity brake's limits, as the build wrote them: the
        // defaults.
        self.write(
            atomos_brake::limits::IN_IMAGE.trim_start_matches('/'),
            atomos_brake::limits::Limits::default()
                .text()
                .expect("the defaults are written"),
        );
        // The entries that keep its workloads' data, as the build wrote
        // them: none.
        self.write(
            atomos_brake::kept::IN_IMAGE.trim_start_matches('/'),
            "# Written by atomos.\n",
        );
        // The brake's ledger, holding the publish of the version that runs,
        // which an update wrote (decision 0097).
        self.ledger_holding(RUNNING);
        self.write(&format!("efi/{}", disk::boot_image(RUNNING)), running_uki());
        // The certificate of its project's key, as the build lays it into
        // the image: what a version pushed is admitted by (roadmap M8.51).
        self.write(
            atomos_image::admission::SIGNERS.trim_start_matches('/'),
            atomos_testkit::secure_boot::PROJECT.pem(),
        );
        self.entries_of(RUNNING, "");
        // The ESP atomos's own, as its installation laid it out: systemd-boot's
        // default names system entries alone.
        self.write(
            &format!("efi/{}", atomos_image::entries::LOADER_CONF),
            atomos_image::entries::loader_conf(),
        );
        // The system it was verified against, as the kernel shows the
        // identifier atomos-init made the verified root with.
        self.booted(&RUNNING_ROOT);
        // Its hardware, as `atomos-update hardware` records it: more than
        // any version of the tests needs.
        self.hardware(&HARDWARE);
        if let Some(version) = b {
            self.write(
                &format!("efi/{}", disk::boot_image(version)),
                b"MZ, the version before's UKI",
            );
            self.entries_of(version, "");
        }
    }

    /// The two entries of `version` on the ESP as an update put them in
    /// place (`atomos_image::entries::installed`): atomos Setup's, and the
    /// system's, `count` -- `+3-0`, a count systemd-boot left, or nothing,
    /// marked good -- in its name.
    pub(crate) fn entries_of(&self, version: &str, count: &str) {
        use atomos_image::entries::{self, Kind, Version};
        let named = Version::new(version).expect("a moment");
        self.write(
            &format!("efi/{}/atomos_{version}{count}.conf", entries::ENTRIES),
            entries::installed(named, Kind::System),
        );
        self.write(
            &format!("efi/{}", entries::path(named, Kind::Setup)),
            entries::installed(named, Kind::Setup),
        );
    }

    /// The brake's ledger on the ESP holding the publish of `version` as
    /// the writer carried it forward: what a machine that took `version`
    /// by an update holds, counted in no window.
    pub(crate) fn ledger_holding(&self, version: &str) {
        self.ledger_taken_away();
        let unset = atomos_brake::clock::Reading {
            wall: 0,
            synchronised: false,
            boot: None,
            tpm: None,
        };
        let (mut ledger, _, mut held) =
            atomos_update::ledger::written(&self.esp(), unset).expect("a ledger");
        ledger
            .append(
                unset,
                atomos_brake::ledger::Record::Carried(atomos_brake::ledger::Acted {
                    class: atomos_brake::class::Class::Publications,
                    actor: "nick".to_owned(),
                    weight: 1,
                    objects: vec![version.to_owned()],
                    statement: [0; 32],
                    outcome: atomos_brake::ledger::Outcome::Executed,
                }),
            )
            .expect("appended");
        held.keep(&ledger, None).expect("kept");
    }

    /// The ESP, where the updater finds it.
    pub(crate) fn esp(&self) -> PathBuf {
        self.path(atomos_update::machine::ESP)
    }

    /// The statement of the publication the machine took last, as its
    /// report says it ([`atomos_update::published`]): none where its
    /// ledger holds none, or does not read -- which the writer's next pass
    /// begins anew.
    pub(crate) fn published(&self) -> Option<[u8; 32]> {
        atomos_update::ledger::read(&self.esp())
            .ok()
            .and_then(Result::ok)
            .and_then(|ledger| atomos_update::published::Published::last(&ledger))
            .map(|published| published.statement)
    }

    /// The velocity brake's ledger, as its readers read it.
    pub(crate) fn ledger(&self) -> atomos_brake::ledger::Ledger {
        atomos_update::ledger::read(&self.esp())
            .expect("read")
            .expect("it reads")
    }

    /// The velocity brake's ledger taken away: its log, not its key.
    pub(crate) fn ledger_taken_away(&self) {
        match std::fs::remove_dir_all(self.esp().join(atomos_update::ledger::LOG)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                panic!("taken away: {}", atomos_error::said(&error))
            }
            _ => {}
        }
    }

    /// The velocity brake's ledger emptied: a log with nothing in it.
    pub(crate) fn ledger_emptied(&self) {
        self.ledger_taken_away();
        let unset = atomos_brake::clock::Reading {
            wall: 0,
            synchronised: false,
            boot: None,
            tpm: None,
        };
        let (ledger, _, _) = atomos_update::ledger::written(&self.esp(), unset).expect("begun");
        assert_eq!(ledger.length(), 0);
    }

    /// The velocity brake's ledger copied as it is, every file of its log,
    /// into a directory of its own: what [`Machine::ledger_put_back`] puts
    /// back.
    pub(crate) fn ledger_copied(&self) -> tempfile::TempDir {
        let copy = tempfile::tempdir().expect("a directory");
        copied(&self.esp().join(atomos_update::ledger::LOG), copy.path());
        copy
    }

    /// The velocity brake's ledger put back as it was copied.
    pub(crate) fn ledger_put_back(&self, copy: &Path) {
        self.ledger_taken_away();
        copied(copy, &self.esp().join(atomos_update::ledger::LOG));
    }

    /// The head of the velocity brake's ledger spoilt: what does not read.
    pub(crate) fn ledger_spoilt(&self) -> PathBuf {
        let head = self
            .esp()
            .join(atomos_update::ledger::LOG)
            .join("checkpoint");
        std::fs::create_dir_all(head.parent().expect("a parent")).expect("its directory");
        std::fs::write(&head, "not a checkpoint\n").expect("spoilt");
        head
    }

    /// What the running image carries that decides whom the machine trusts
    /// and how it brakes, `declared`, as the build writes it -- and the
    /// digest of it its `os-release` carries.
    pub(crate) fn trusts(&self, declared: &Declared) {
        let listed =
            declared
                .administrators
                .iter()
                .fold(String::new(), |mut listed, administrator| {
                    let _ = writeln!(listed, "{administrator}");
                    listed
                });
        self.write(
            atomos_update::administrators::FILE,
            format!("# Written by atomos.\n{listed}"),
        );
        let recovery = self.path(atomos_update::administrators::RECOVERY);
        match &declared.recovery {
            Some(key) => self.write(
                atomos_update::administrators::RECOVERY,
                format!("# Written by atomos.\n{key}\n"),
            ),
            None => {
                let _ = std::fs::remove_file(recovery);
            }
        }
        self.write(
            atomos_brake::limits::IN_IMAGE.trim_start_matches('/'),
            declared.limits.text().expect("written"),
        );
        self.write(
            atomos_brake::kept::IN_IMAGE.trim_start_matches('/'),
            declared.entries.text(),
        );
        self.says(&os_release(RUNNING, declared));
    }

    /// What the brake's clock unit left of the ledger's anchor in the TPM,
    /// as `atomos-update brake anchor` leaves it.
    fn anchor_left(&self, reading: atomos_ledger::anchor::Reading) {
        atomos_update::kept::left_anchor(
            &self.path(atomos_brake::clock::ANCHOR.trim_start_matches('/')),
            &Ok(reading),
        )
        .expect("left");
    }

    /// The anchor as the unit left it last, where it left one.
    fn anchor_read(&self) -> Option<atomos_ledger::anchor::Reading> {
        let directory = atomos_brake::clock::ANCHOR.trim_start_matches('/');
        let reading = std::fs::read_to_string(self.path(&format!(
            "{directory}/{}",
            atomos_update::kept::ANCHOR_READING
        )))
        .ok()?;
        atomos_update::kept::anchor_left(Some(&reading), None).ok()
    }

    /// What the brake's clock unit read of the ledger's anchor in the TPM:
    /// counted to `count`, beside the record of the count it was begun at,
    /// which a raise leaves as it was.
    pub(crate) fn anchor(&self, count: u64) {
        use atomos_ledger::anchor::{First, Reading, counter};
        let first = match self.anchor_read() {
            Some(Reading::Begun(first)) => First::Holds(first),
            _ => First::Absent,
        };
        self.anchor_left(counter(count, first));
    }

    /// The same, begun: counted for the first time, to `count`, and the
    /// record beside it written with it.
    pub(crate) fn begun(&self, count: u64) {
        self.anchor_left(atomos_ledger::anchor::Reading::Begun(count));
    }

    /// What the unit read of the record of the count the anchor was begun
    /// at beside the counter it read last: written with `first`, or -- none
    /// -- not yet written, which the unit fills with the count it read.
    pub(crate) fn recorded(&self, first: Option<u64>) {
        use atomos_ledger::anchor::{First, Reading, counter};
        let Some(Reading::Counted(count) | Reading::Begun(count)) = self.anchor_read() else {
            return;
        };
        self.anchor_left(counter(count, first.map_or(First::Unwritten, First::Holds)));
    }

    /// What the brake's clock unit read of the ledger's anchor where it was
    /// never counted.
    pub(crate) fn unanchored(&self) {
        self.anchor_left(atomos_ledger::anchor::Reading::Undefined);
    }

    /// What the brake's clock unit read for the writer
    /// ([`atomos_brake::clock::SENSED`]): the boot's identifier, `boot`, and
    /// the TPM's clock, `tpm`, as `atomos-update brake clock` writes them --
    /// none where the TPM did not answer.
    pub(crate) fn sensed(&self, boot: &str, tpm: Option<u64>) {
        self.sensed_safe(boot, tpm, true);
    }

    /// The same, the TPM saying its clock is `safe` or not.
    pub(crate) fn sensed_safe(&self, boot: &str, tpm: Option<u64>, safe: bool) {
        let sensed = atomos_brake::clock::Sensed {
            boot: atomos_brake::clock::boot(boot).expect("a boot's identifier"),
            tpm: tpm.map(|clock| atomos_brake::clock::TpmClock { clock, safe }),
        };
        self.write(
            atomos_brake::clock::SENSED.trim_start_matches('/'),
            atomos_brake::clock::written(&sensed),
        );
    }

    /// What slot B holds.
    pub(crate) fn slot_b(&self) -> (Vec<u8>, Vec<u8>) {
        (
            std::fs::read(self.path("dev/vda4")).expect("system B"),
            std::fs::read(self.path("dev/vda5")).expect("verity B"),
        )
    }

    /// Every file on the ESP with its bytes, hashed together: what a
    /// failure leaves as it was.
    pub(crate) fn esp_hashed(&self) -> String {
        let mut hasher = atomos_cryptography::digest::Hashing::content();
        let mut pending = vec![self.path("efi")];
        let mut files = Vec::new();
        // The brake's ledger aside: it records the publish judged, whatever
        // writing it then comes to (decision 0097).
        let ledger = [
            atomos_update::ledger::LOG,
            atomos_update::ledger::SEED,
            atomos_update::ledger::VERIFIER,
        ]
        .map(|path| self.esp().join(path));
        while let Some(directory) = pending.pop() {
            for entry in std::fs::read_dir(&directory).expect("listed") {
                let path = entry.expect("an entry").path();
                if ledger.contains(&path) {
                    continue;
                }
                if path.is_dir() {
                    pending.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        files.sort();
        for file in files {
            hasher.update(
                file.strip_prefix(self.root())
                    .expect("below")
                    .as_os_str()
                    .as_encoded_bytes(),
            );
            hasher.update(&std::fs::read(&file).expect("read"));
        }
        atomos_hexadecimal::encode(hasher.finish())
    }

    /// What slot A holds: what no update touches.
    pub(crate) fn slot_a(&self) -> (Vec<u8>, Vec<u8>) {
        (
            std::fs::read(self.path("dev/vda2")).expect("system A"),
            std::fs::read(self.path("dev/vda3")).expect("verity A"),
        )
    }
}

/// Every file below `from` copied below `to`, its directories made.
fn copied(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("a directory");
    for entry in std::fs::read_dir(from).expect("listed") {
        let entry = entry.expect("an entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("a type").is_dir() {
            copied(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copied");
        }
    }
}

/// The program's run with `arguments` in `context`: its status, what it
/// said on its output left unread.
pub(crate) fn ran(context: &atomos_update::program::Context, arguments: &[&str]) -> u8 {
    let arguments: Vec<std::ffi::OsString> = std::iter::once("atomos-update")
        .chain(arguments.iter().copied())
        .map(std::ffi::OsString::from)
        .collect();
    atomos_update::program::run_with(arguments, context, &mut &b""[..], &mut Vec::new())
}
