// SPDX-License-Identifier: Apache-2.0

//! atomos Setup, the second profile of every image's UKI (decision 0260),
//! started on OVMF under Secure Boot with a software TPM beside the system
//! the same UKI starts by default: the UKI laid out by the build's own
//! `atomos_engine::deliver::laid_out`, so that what is started is the
//! layout that ships -- the policy's key in the base, its signature the
//! system's own -- and what each start leaves in the TPM, in systemd's
//! variables and in `/run/systemd/` read back by a probe the shipped init
//! hands over to.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::io::Cursor;
use std::path::Path;

use atomos_boot_disk::uki::{self, Payload, Section};
use atomos_image::initramfs::Initramfs;
use atomos_image::squashfs::{Content, Node, Tree, Zstd as SquashfsZstd, write as write_squashfs};
use atomos_testkit::qemu::{
    Machine, booted_from, declared, described, plain, probe_data, workspace,
};
use atomos_testkit::timeout::Timeout;

use super::{
    GUEST_MEMORY, LOADER_VARIABLES, Parts, VERSION, firmware, handed_over_with, machine, one_guest,
    reported, signed, slot_disk, the_shipped_init_starting, utf_16,
};

/// The probe a Setup test's system starts as its init, once the shipped
/// init has held the kernel's line and handed over: the kernel's line,
/// that the writable layer is shown nowhere, as an image fitted for no
/// test shows it (`layer unshown`), PCR 11 and PCR 12 as the kernel reads them out of the TPM, the version
/// the image says in `/etc/os-release` -- its link to its own
/// `/usr/lib/os-release`, which `atomos-init` leaves as it is -- what of
/// the PCR policy `atomos-init` handed to systemd (each file's SHA-256, or
/// `none`), and -- efivarfs mounted again, its module the one `atomos-init`
/// loaded -- the entry, every entry systemd-boot listed and the profile the
/// stub says it started, as their variables say them: UTF-16 of ASCII,
/// each unit's nought taken out and the noughts that end an entry a space.
/// Last, the end of the firmware's event log, handed over on the probe's
/// port as the piece `events` (`probe_data::SEND`), not on the console,
/// whose log QEMU now and then writes a byte of twice.
const TPM_PROBE: &str = r#"#!/bin/busybox sh
B=/bin/busybox
echo "PROBE handover $$"
echo "PROBE cmdline $($B cat /proc/cmdline)"
$B test -e /run/systemd/overlay-sysroot || echo "PROBE layer unshown"
echo "PROBE pcr11 $($B cat /sys/class/tpm/tpm0/pcr-sha256/11)"
echo "PROBE pcr12 $($B cat /sys/class/tpm/tpm0/pcr-sha256/12)"
echo "PROBE version $($B sed -n 's/^IMAGE_VERSION=//p' /etc/os-release)"
for file in tpm2-pcr-signature.json tpm2-pcr-public-key.pem; do
  if [ -f /run/systemd/$file ]; then
    echo "PROBE $file $($B sha256sum /run/systemd/$file | $B cut -d ' ' -f 1)"
  else
    echo "PROBE $file none"
  fi
done
$B mount -t efivarfs efivarfs /sys/firmware/efi/efivars
for name in LoaderEntrySelected LoaderEntries StubProfile; do
  echo "PROBE $name $($B tail -c +5 /sys/firmware/efi/efivars/$name-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f | $B tr '\000' ' ' | $B sed 's/ \( \)*/\1/g')"
done
$B mount -t securityfs securityfs /sys/kernel/security
$B tail -c 3072 /sys/kernel/security/tpm0/binary_bios_measurements > /events
/bin/send events /events && echo PROBE done
$B sleep 1
$B poweroff -f
"#;

/// A root filesystem whose init is [`TPM_PROBE`], with a shell to run it
/// and its `os-release`, which states its version as a build stamps it, and
/// `/etc/os-release` the link to it, as an image has it.
fn root_probing_the_tpm(shell: &[u8]) -> Vec<u8> {
    fn node(mode: u16, data: &[u8]) -> Node<'_> {
        Node {
            mode,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::File(data),
        }
    }
    let mut tree = Tree::new();
    let release = format!("ID=atomos\nIMAGE_VERSION={VERSION}\n");
    tree.add("usr/lib/os-release", node(0o644, release.as_bytes()))
        .unwrap();
    tree.add(
        "etc/os-release",
        Node {
            content: Content::Symlink(b"../usr/lib/os-release".to_vec()),
            ..Node::directory(0o777)
        },
    )
    .unwrap();
    tree.add("sbin/init", node(0o755, TPM_PROBE.as_bytes()))
        .unwrap();
    tree.add("bin/busybox", node(0o755, shell)).unwrap();
    tree.add(probe_data::SENDER, node(0o755, probe_data::SEND.as_bytes()))
        .unwrap();
    for directory in ["etc", "proc", "sys", "dev", "run", "tmp"] {
        tree.add(directory, Node::directory(0o755)).unwrap();
    }
    let mut buffer = Cursor::new(Vec::new());
    write_squashfs(&tree, &mut buffer, &SquashfsZstd::default()).expect("a writable tree");
    buffer.into_inner()
}

/// What the machine started from `disk` in `at` reported, systemd-boot
/// starting the entry `chosen` -- by its `LoaderEntryOneShot` variable, as
/// `systemctl reboot --boot-loader-entry` chooses one -- or its default:
/// what it said, and the end of its event log.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn probed_the_tpm(at: &Path, disk: &Path, chosen: Option<&str>) -> (String, Vec<u8>) {
    std::fs::create_dir_all(at).expect("a directory for the start");
    let firmware = match chosen {
        Some(entry) => firmware(at).changed(at, "chosen.vars.fd", |store| {
            store
                .set(
                    "LoaderEntryOneShot",
                    LOADER_VARIABLES,
                    atomos_qemu::variables::BOOT,
                    &utf_16(&format!("{entry}\0")),
                )
                .expect("room");
        }),
        None => firmware(at),
    };
    let mut machine = Machine::start(
        &firmware,
        at,
        &machine::Machine {
            memory: GUEST_MEMORY,
            disks: vec![booted_from(disk)],
            ports: vec![probe_data::port(at)],
            ..described(at)
        },
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its probe:\n{said}"
    );
    // The evidence, whole, in the run's log as well as in a failure's.
    eprintln!("{said}");
    let events = probe_data::received(at)
        .and_then(|pieces| pieces.piece("events").map(<[u8]>::to_vec))
        .unwrap_or_else(|error| panic!("the probe: {}\n{said}", atomos_error::said(&error)));
    eprintln!(
        "the end of the event log: {}",
        atomos_hexadecimal::encode(&events)
    );
    (said, events)
}

/// Whether `log`, the end of an event log, holds the bytes `record` in a
/// row.
fn holds(log: &[u8], record: &[u8]) -> bool {
    log.windows(record.len()).any(|window| window == record)
}

/// The SHA-256 of `bytes`, as `sha256sum` prints it.
fn sha256_of(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
}

/// The SHA-256 of the public half of the key that signs PCR 11 as the
/// stub leaves it, which the stub hands on at either start.
fn moment_key_s_hash(policy: &atomos_engine::signing::Signing) -> String {
    sha256_of(policy.policy().expect("the key's public half").pem())
}

/// `text` as UTF-16, its nought after it: as systemd-boot and the stub
/// measure what they measure into PCR 12.
fn utf_16_ended(text: &str) -> Vec<u8> {
    format!("{text}\0")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// PCR 12 at Setup's start, worked out by hand: noughts extended by the
/// load options systemd-boot hands the UKI, `@1`, and then by the profile
/// the stub starts, `1`.
fn setup_s_pcr_12() -> String {
    let extended = |pcr: [u8; 32], event: &str| {
        let mut both = pcr.to_vec();
        both.extend_from_slice(&atomos_cryptography::digest::standard(
            atomos_cryptography::digest::Standard::TcgPcClientEvent,
            &utf_16_ended(event),
        ));
        atomos_cryptography::digest::standard(
            atomos_cryptography::digest::Standard::TpmExtend,
            &both,
        )
    };
    atomos_hexadecimal::encode_upper(extended(extended([0; 32], "@1"), "1"))
}

/// The UKI of the shipped init's `archive`, its line `line`, laid out by
/// the build's own `deliver::laid_out` -- the system's profile and atomos
/// Setup's, the policy's key in the base, `policy`'s signature the
/// system's -- and signed for Secure Boot as a build signs it. Its
/// `os-release` is the `identity` module's, which a build lays in byte for
/// byte, as the boot menu is to read it -- the version a build stamps into
/// it is no part of these tests. systemd-boot lists no profile whose
/// `os-release` names nothing, and Setup's keeps the image's name alone.
pub(super) fn every_image_s_uki(
    parts: &Parts,
    archive: &Initramfs,
    line: &str,
    policy: &atomos_engine::signing::Signing,
) -> Vec<u8> {
    let mut initrd = Vec::new();
    archive.write(&mut initrd).expect("a writable archive");
    let release = atomos_modules::identity::statement(atomos_config::os_release::VERSION, "gw01");
    signed(
        atomos_engine::deliver::laid_out(
            &parts.stub,
            &[
                Payload {
                    section: Section::OsRelease,
                    data: release.as_bytes(),
                },
                Payload {
                    section: Section::Cmdline,
                    data: line.as_bytes(),
                },
                Payload {
                    section: Section::Uname,
                    data: parts.release.as_bytes(),
                },
            ],
            (
                (&parts.kernel, &initrd),
                &atomos_engine::deliver::setup_line(line.as_bytes()),
            ),
            Some(policy),
        )
        .expect("a UKI laid out as a build lays one out"),
    )
}

/// A signer of two PCR policy keys of the run's own, on a thread of its
/// own, as a build asks its signer for a policy's signatures: the keys made
/// now, and no db key -- [`signed`] signs for Secure Boot.
pub(super) fn policy_of_the_run() -> atomos_engine::signing::Signing {
    let policy =
        atomos_build_signer::pcr_policy::PolicyKeys::generate().expect("keys of the run's own");
    let keys = atomos_build_signer::Keys::new(
        Err("the test's signer of a PCR policy holds no db key".to_owned()),
        Ok(policy),
    );
    atomos_engine::signing::Signing::new(keys.on_a_thread().expect("a thread of its own"))
}

#[test]
fn atomos_setup_starts_as_the_uki_s_second_profile_and_measures_apart_from_the_system() {
    // One UKI laid out as a build lays one out and signed for Secure Boot,
    // two entries of the first type the disk writer writes for it: the
    // system by default, atomos Setup by its own, `<version>-setup.conf`. Each starts the same system
    // from its slot through the shipped init, which holds the kernel's line
    // to the image's -- Setup's the image's and its target after it -- and
    // hands on what the stub laid of the PCR policy: the signature and its
    // key at the system's start, the key alone at Setup's, as `.pcrsig` is
    // the system's own section. PCR 11 is what the build works out for each
    // profile, so the policy signed for the system's is no value Setup's
    // start reaches. And PCR 12, noughts at the system's start, is not at
    // Setup's (storage design §9.4, "to be confirmed against 257",
    // confirmed here): systemd-boot measures the load options it hands the
    // UKI, `@1`, as an `EV_IPL` event, and the stub the profile it started,
    // `1`, as an `EV_EVENT_TAG` event of its tag 0x13aed6db -- each UTF-16
    // with its nought, the records read out of the event log.
    let _machines = declared(one_guest());
    let at = workspace();
    let parts = Parts::fetched();
    let policy = policy_of_the_run();
    let (archive, line, system, written) =
        the_shipped_init_starting(&parts, &root_probing_the_tpm(&parts.busybox));
    let image = every_image_s_uki(&parts, &archive, &line, &policy);
    let disk = slot_disk(&parts, &at, &image, (&system, &written), &[]);
    let pcr = |profile| {
        atomos_hexadecimal::encode_upper(
            atomos_image::pcr::measured(&image, profile).expect("measured"),
        )
    };
    let noughts = "0".repeat(64);
    // The two records of the event log: `EV_IPL`'s data the load options,
    // and the tagged event's its tag, the size of its data and the data.
    let load_options = utf_16_ended("@1");
    let tag = 0x13ae_d6db_u32.to_le_bytes();
    let profile_tag = [tag.as_slice(), &4_u32.to_le_bytes(), &utf_16_ended("1")].concat();
    let key = moment_key_s_hash(&policy);
    let signature = sha256_of(
        uki::carried_in(
            &image,
            Section::PcrSignature,
            atomos_image::pcr::SYSTEM_PROFILE,
        )
        .expect("the system's signature"),
    );

    let (said, events) = probed_the_tpm(&at.join("system"), &disk, None);
    handed_over_with(&said, &line);
    let probe = reported(&said);
    assert_eq!(
        probe["pcr11"],
        pcr(atomos_image::pcr::SYSTEM_PROFILE),
        "{said}"
    );
    assert_eq!(probe["pcr12"], noughts, "{said}");
    assert_eq!(probe["version"], VERSION, "{said}");
    assert_eq!(probe["tpm2-pcr-signature.json"], signature, "{said}");
    assert_eq!(probe["tpm2-pcr-public-key.pem"], key, "{said}");
    assert_eq!(probe["StubProfile"].trim(), "0", "{said}");
    assert!(
        !holds(&events, &tag),
        "{}",
        atomos_hexadecimal::encode(&events)
    );

    // systemd-boot names an entry of the first type by its file's name in
    // small letters: the version's two entries (`atomos_image::entries`).
    let version = atomos_image::entries::Version::new(VERSION).expect("a version");
    let system_entry = atomos_image::entries::id(version, atomos_image::entries::Kind::System)
        .to_ascii_lowercase();
    assert!(
        probe["LoaderEntrySelected"].eq_ignore_ascii_case(&system_entry),
        "{said}"
    );
    let setup =
        atomos_image::entries::id(version, atomos_image::entries::Kind::Setup).to_ascii_lowercase();
    let listed = probe["LoaderEntries"].to_ascii_lowercase();
    let listed: Vec<&str> = listed.split_whitespace().collect();
    assert!(
        listed.contains(&system_entry.as_str()) && listed.contains(&setup.as_str()),
        "{listed:?}:\n{said}"
    );

    let (said, events) = probed_the_tpm(&at.join("setup"), &disk, Some(&setup));
    let probe = reported(&said);
    assert_eq!(probe.get("handover").copied(), Some("1"), "{said}");
    assert!(
        probe["LoaderEntrySelected"].eq_ignore_ascii_case(&setup),
        "{said}"
    );
    assert_eq!(
        probe["cmdline"].trim().as_bytes(),
        atomos_engine::deliver::setup_line(line.as_bytes()),
        "{said}"
    );
    assert_eq!(
        probe["pcr11"],
        pcr(atomos_image::pcr::SETUP_PROFILE),
        "{said}"
    );
    assert_ne!(
        probe["pcr11"],
        pcr(atomos_image::pcr::SYSTEM_PROFILE),
        "{said}"
    );
    assert_eq!(probe["pcr12"], setup_s_pcr_12(), "{said}");
    assert_ne!(probe["pcr12"], noughts, "{said}");
    assert!(
        holds(&events, &load_options),
        "{}",
        atomos_hexadecimal::encode(&events)
    );
    assert!(
        holds(&events, &profile_tag),
        "{}",
        atomos_hexadecimal::encode(&events)
    );
    // The key alone: no signature reaches Setup.
    assert_eq!(probe["tpm2-pcr-signature.json"], "none", "{said}");
    assert_eq!(probe["tpm2-pcr-public-key.pem"], key, "{said}");
    assert_eq!(probe["StubProfile"].trim(), "1", "{said}");
    // The version, as the image says it, Setup started from it too.
    assert_eq!(probe["version"], VERSION, "{said}");
}
