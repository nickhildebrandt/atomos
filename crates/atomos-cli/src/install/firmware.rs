// SPDX-License-Identifier: Apache-2.0

//! This machine's firmware, as `atomos install --beside` finds it before it
//! writes a boot entry into it (decision 0061): whether UEFI started the
//! machine and its variables are at hand ([`Firmware`]); whether the
//! machine starts from the disk at all ([`starts_from`]) -- an entry for a
//! disk meant for another machine would go into the wrong firmware, and
//! start nothing; and whether Secure Boot lets it start atomos's boot loader
//! ([`secure_boot`]) -- under Secure Boot, firmware whose `db` does not
//! hold the project's db certificate refuses the loader and starts the next
//! entry, the other system's, while the installation said atomos starts.
//!
//! **This machine starts from the disk** where its firmware started it from
//! the disk's ESP this time (`BootCurrent`'s entry names the partition),
//! where another of its boot entries names that ESP -- the other system's
//! own, as Windows and every Linux installer write one -- or where the
//! running system's root is on the disk. A machine started from an
//! installer's stick, installing onto its internal disk, knows it by the
//! second; one installing onto the disk it runs from, by the first or the
//! third. A disk named by none of them is another machine's, and is
//! installed onto only where the command says so (`--for-another-machine`).

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_image::gpt::Guid;
use atomos_image::{boot_order, load_option, signature_list};

use super::boot_entry::Efivars;

/// The type efivarfs is mounted as, in the mount table.
const EFIVARFS: &str = "efivarfs";

/// The variable that says whether the firmware enforces Secure Boot: one
/// byte, 1 where it does.
const SECURE_BOOT: &str = "SecureBoot";

/// The variable that names the boot entry the firmware started this time.
const BOOT_CURRENT: &str = "BootCurrent";

/// How deep a stack of devices -- device-mapper over device-mapper -- the
/// root's disk is looked for beneath: deeper than any a system is built of.
const STACKED: usize = 8;

/// This machine's firmware, by where efivarfs would have its variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Firmware {
    /// Started by UEFI, its variables through efivarfs at the place.
    Variables(PathBuf),
    /// Started by UEFI -- the kernel made the place -- and efivarfs not
    /// mounted there.
    Unmounted(PathBuf),
    /// Not started by UEFI: the kernel made no such place.
    Absent,
}

impl Firmware {
    /// This machine's firmware, where its variables would be at `at` --
    /// [`atomos_init::esp::EFIVARS`] -- and `mounts` is its mount table.
    pub(super) fn found(at: &Path, mounts: &[atomos_mounts::Mount]) -> Self {
        if mounts
            .iter()
            .any(|mount| mount.point == at && mount.kind == EFIVARFS)
        {
            Self::Variables(at.to_path_buf())
        } else if at.is_dir() {
            Self::Unmounted(at.to_path_buf())
        } else {
            Self::Absent
        }
    }
}

/// Why this machine starts from the disk of the kernel's `numbers`, whose
/// ESP's unique GUID is `esp`: by its firmware's variables in `efivars`,
/// and the numbers of the device its root is on, `root`, with every block
/// device under `devices` ([`super::DEVICES`]). Nothing where it does not.
///
/// # Errors
///
/// A variable that cannot be read.
pub(super) fn starts_from(
    efivars: &Efivars<'_>,
    (esp, numbers): (Guid, (u32, u32)),
    (root, devices): (Option<(u32, u32)>, &Path),
) -> Result<Option<&'static str>, Error> {
    let entries = efivars.entries()?;
    let on = |value: &[u8]| load_option::read(value).is_ok_and(|option| option.on(esp));
    let current = efivars
        .global(BOOT_CURRENT)?
        .and_then(|value| boot_order::read(&value).ok())
        .and_then(|numbers| numbers.first().copied());
    if entries
        .iter()
        .any(|(number, value)| Some(*number) == current && on(value))
    {
        return Ok(Some("its firmware started it from the disk's ESP"));
    }
    if entries.iter().any(|(_, value)| on(value)) {
        return Ok(Some("a boot entry of its firmware names the disk's ESP"));
    }
    if root.is_some_and(|root| disks_beneath(devices, root, STACKED).contains(&numbers)) {
        return Ok(Some("its running system's root is on the disk"));
    }
    Ok(None)
}

/// The numbers of the device the root filesystem is on, where it is a
/// block device's: nothing for an overlay, tmpfs or any other the kernel
/// numbers anonymously (major nought).
pub(super) fn root_device(root: &Path) -> Option<(u32, u32)> {
    let device = atomos_syscall::fs::stat(root).ok()?.st_dev;
    let numbers = (
        atomos_syscall::fs::major(device),
        atomos_syscall::fs::minor(device),
    );
    (numbers.0 != 0).then_some(numbers)
}

/// The whole disks the block device of `numbers` is on, as the kernel lists
/// them under `devices`: the disk of a partition, the disks beneath a
/// device-mapper's device -- each of its `slaves` in turn -- and a whole
/// disk itself; `depth` levels at most.
fn disks_beneath(devices: &Path, numbers: (u32, u32), depth: usize) -> Vec<(u32, u32)> {
    let Ok(at) = devices
        .join(format!("{}:{}", numbers.0, numbers.1))
        .canonicalize()
    else {
        return Vec::new();
    };
    if at.join("partition").is_file() {
        return at
            .parent()
            .and_then(|disk| numbered(&disk.join("dev")))
            .into_iter()
            .collect();
    }
    let slaves: Vec<(u32, u32)> = std::fs::read_dir(at.join("slaves"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|slave| numbered(&slave.path().join("dev")))
        .collect();
    if slaves.is_empty() {
        return vec![numbers];
    }
    if depth == 0 {
        return Vec::new();
    }
    slaves
        .into_iter()
        .flat_map(|slave| disks_beneath(devices, slave, depth - 1))
        .collect()
}

/// The numbers a `dev` file of the kernel's says, `8:0`.
fn numbered(file: &Path) -> Option<(u32, u32)> {
    let text = std::fs::read_to_string(file).ok()?;
    let (major, minor) = text.trim().split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// Whether this machine's firmware enforces Secure Boot, and so holds what
/// it starts to its `db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SecureBoot {
    /// It does not: it starts atomos's boot loader unchecked.
    Off,
    /// It does, and its `db` holds the project's db certificate, at the
    /// place: it believes atomos's boot loader and UKI, which the key of
    /// that certificate signed.
    Trusted(PathBuf),
}

/// Whether the firmware whose variables are `efivars` starts what the key
/// of the project's db certificate at `certificate` signed: Secure Boot
/// off, or on with `db` holding that certificate.
///
/// # Errors
///
/// Secure Boot on, and the certificate not there, no certificate, or not
/// in `db` -- the firmware would refuse atomos's boot loader, and start the
/// next entry -- with the remedy; or a `db` that is no signature database,
/// or a variable that cannot be read.
pub(super) fn secure_boot(efivars: &Efivars<'_>, certificate: &Path) -> Result<SecureBoot, Error> {
    let on = efivars
        .global(SECURE_BOOT)?
        .is_some_and(|value| value.first().is_some_and(|byte| *byte != 0));
    if !on {
        return Ok(SecureBoot::Off);
    }
    let text = std::fs::read_to_string(certificate).with_context(|| {
        format!(
            "Secure Boot is on in this machine's firmware, and the project's db certificate is \
             not there to hold its db to, {}: name the project's keys with --keys; nothing has \
             been written",
            certificate.display()
        )
    })?;
    let der = atomos_engine::secure_boot::Vouching::new(&text)
        .with_context(|| format!("{}", certificate.display()))?
        .certificate()
        .to_vec();
    let db = efivars
        .value(signature_list::DATABASE, signature_list::DATABASE_VENDOR)?
        .unwrap_or_default();
    let lists = signature_list::read(&db).context("this machine's firmware's db")?;
    if signature_list::certificates(&lists).any(|held| held == der) {
        return Ok(SecureBoot::Trusted(certificate.to_path_buf()));
    }
    anyhow::bail!(
        "Secure Boot is on in this machine's firmware, and its db does not hold the project's db \
         certificate, {}: the firmware would refuse atomos's boot loader and start the next \
         entry, the other system's. Enrol the certificate in db -- in the firmware's setup, its \
         Secure Boot key management, from the file on a FAT-formatted stick; atomos has no \
         enrolment of its own yet (roadmap M8.5) -- or turn Secure Boot off, and install again; \
         nothing has been written",
        certificate.display()
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_image::boot_order::{self, VENDOR};
    use atomos_image::gpt::Guid;
    use atomos_image::load_option::{HardDrive, LoadOption};
    use atomos_image::signature_list::{self, DATABASE_VENDOR, List, Signature, X509};

    use super::{Firmware, SecureBoot, disks_beneath, root_device, secure_boot, starts_from};
    use crate::install::boot_entry::Efivars;

    /// The variable `name` of `vendor` written into `at` as efivarfs has
    /// it: its attributes, then `value`.
    fn variable(at: &Path, (name, vendor): (&str, &str), value: &[u8]) {
        let mut whole = 7u32.to_le_bytes().to_vec();
        whole.extend(value);
        std::fs::write(at.join(format!("{name}-{vendor}")), whole).expect("written");
    }

    /// Another system's entry, on the partition of `guid`.
    fn entry(guid: Guid) -> Vec<u8> {
        LoadOption {
            description: "another".to_owned(),
            ..LoadOption::atomos(
                &[],
                HardDrive::of_a_gpt(1, guid, 2048, 1024),
                atomos_image::load_option::LOADER,
            )
        }
        .bytes()
        .expect("small")
    }

    #[test]
    fn the_firmware_is_its_variables_where_efivarfs_is_mounted() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("efivars");
        assert_eq!(Firmware::found(&at, &[]), Firmware::Absent);
        std::fs::create_dir(&at).expect("made");
        assert_eq!(Firmware::found(&at, &[]), Firmware::Unmounted(at.clone()));
        let mount = |kind: &str| atomos_mounts::Mount {
            id: 1,
            device: "efivarfs".to_owned(),
            root: std::path::PathBuf::from("/"),
            point: at.clone(),
            options: Vec::new(),
            kind: kind.to_owned(),
            source: "efivarfs".into(),
        };
        assert_eq!(
            Firmware::found(&at, &[mount("tmpfs")]),
            Firmware::Unmounted(at.clone()),
            "another filesystem there"
        );
        assert_eq!(
            Firmware::found(&at, &[mount("efivarfs")]),
            Firmware::Variables(at.clone())
        );
    }

    #[test]
    fn this_machine_starts_from_a_disk_its_firmware_or_its_root_names() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let devices = at.join("devices");
        std::fs::create_dir(&devices).expect("made");
        let esp = Guid::from_bytes([3; 16]);
        let disk = (8, 0);
        let efivars = Efivars::at(at);
        let asked = |root| starts_from(&efivars, (esp, disk), (root, &devices));
        // Nothing names it.
        variable(at, ("Boot0000", VENDOR), &entry(Guid::from_bytes([4; 16])));
        variable(at, ("BootCurrent", VENDOR), &[0, 0]);
        assert_eq!(asked(None).expect("read"), None);
        // Another entry names its ESP: the other system's.
        variable(at, ("Boot0001", VENDOR), &entry(esp));
        assert_eq!(
            asked(None).expect("read"),
            Some("a boot entry of its firmware names the disk's ESP")
        );
        // Started from it this time.
        variable(at, ("BootCurrent", VENDOR), &boot_order::bytes(&[1]));
        assert_eq!(
            asked(None).expect("read"),
            Some("its firmware started it from the disk's ESP")
        );
        // Its root on it, through a partition and through device-mapper.
        let empty = at.join("empty");
        std::fs::create_dir(&empty).expect("made");
        let bare = Efivars::at(&empty);
        let tree = at.join("sys");
        for (path, dev) in [("sda", "8:0"), ("sda/sda2", "8:2"), ("dm-0", "253:0")] {
            std::fs::create_dir_all(tree.join(path)).expect("made");
            std::fs::write(tree.join(path).join("dev"), format!("{dev}\n")).expect("written");
        }
        std::fs::write(tree.join("sda/sda2/partition"), "2\n").expect("written");
        std::fs::create_dir(tree.join("dm-0/slaves")).expect("made");
        std::os::unix::fs::symlink(tree.join("sda/sda2"), tree.join("dm-0/slaves/sda2"))
            .expect("linked");
        for (numbers, path) in [("8:0", "sda"), ("8:2", "sda/sda2"), ("253:0", "dm-0")] {
            std::os::unix::fs::symlink(tree.join(path), devices.join(numbers)).expect("linked");
        }
        for root in [(8, 2), (253, 0), (8, 0)] {
            assert_eq!(
                starts_from(&bare, (esp, disk), (Some(root), &devices)).expect("read"),
                Some("its running system's root is on the disk"),
                "{root:?}"
            );
        }
        assert_eq!(
            starts_from(&bare, (esp, (8, 16)), (Some((253, 0)), &devices)).expect("read"),
            None,
            "another disk's"
        );
        assert_eq!(
            starts_from(&bare, (esp, disk), (Some((7, 1)), &devices)).expect("read"),
            None,
            "a device the kernel does not list"
        );
        // A stack deeper than any system is built of ends.
        assert_eq!(disks_beneath(&devices, (253, 0), 0), Vec::new());
        // What cannot be read is said.
        let unreadable = at.join("unreadable");
        assert!(starts_from(&Efivars::at(&unreadable), (esp, disk), (None, &devices)).is_err());
    }

    #[test]
    fn the_root_is_a_block_device_s_or_none() {
        let directory = tempfile::tempdir().expect("a directory");
        assert_eq!(root_device(&directory.path().join("missing")), None);
        // /proc is the kernel's, numbered anonymously.
        assert_eq!(root_device(Path::new("/proc")), None);
    }

    #[test]
    fn under_secure_boot_db_must_hold_the_project_s_certificate() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let keys = at.join("keys");
        std::fs::create_dir(&keys).expect("made");
        crate::testing::enrolling::tests::a_db_key(&keys);
        let certificate = keys.join("secure-boot-db.crt");
        let der = atomos_engine::secure_boot::Vouching::new(
            &std::fs::read_to_string(&certificate).expect("the certificate"),
        )
        .expect("a certificate")
        .certificate()
        .to_vec();
        let efivars = Efivars::at(at);
        let said = |error: anyhow::Error| atomos_error::said(error.as_ref());
        // Off: no variable, or nought.
        assert_eq!(
            secure_boot(&efivars, &certificate).expect("off"),
            SecureBoot::Off
        );
        variable(at, ("SecureBoot", VENDOR), &[0]);
        assert_eq!(
            secure_boot(&efivars, &certificate).expect("off"),
            SecureBoot::Off
        );
        // On, and no db at all, or one of other certificates: refused.
        variable(at, ("SecureBoot", VENDOR), &[1]);
        let refused = said(secure_boot(&efivars, &certificate).expect_err("no db"));
        assert!(
            refused.contains("its db does not hold the project's db certificate")
                && refused.contains("Enrol the certificate in db"),
            "{refused}"
        );
        let lists = |data: Vec<Vec<u8>>| {
            signature_list::bytes(&[List {
                kind: X509,
                header: Vec::new(),
                size: 16 + data.first().map_or(0, Vec::len),
                signatures: data
                    .into_iter()
                    .map(|data| Signature {
                        owner: Guid::from_bytes([5; 16]),
                        data,
                    })
                    .collect(),
            }])
        };
        let mut other = der.clone();
        other[der.len() - 1] ^= 1;
        variable(at, ("db", DATABASE_VENDOR), &lists(vec![other]));
        assert!(
            said(secure_boot(&efivars, &certificate).expect_err("other")).contains("does not hold")
        );
        // Holding it: trusted.
        variable(at, ("db", DATABASE_VENDOR), &lists(vec![der]));
        assert_eq!(
            secure_boot(&efivars, &certificate).expect("trusted"),
            SecureBoot::Trusted(certificate.clone())
        );
        // A db that is no database, and a certificate that is not there or
        // none.
        variable(at, ("db", DATABASE_VENDOR), b"no lists");
        assert!(
            said(secure_boot(&efivars, &certificate).expect_err("bad"))
                .starts_with("this machine's firmware's db")
        );
        let missing = said(secure_boot(&efivars, &at.join("none.crt")).expect_err("none"));
        assert!(
            missing.contains("not there to hold its db to") && missing.contains("--keys"),
            "{missing}"
        );
        std::fs::write(at.join("bad.crt"), "not a certificate").expect("written");
        assert!(
            said(secure_boot(&efivars, &at.join("bad.crt")).expect_err("bad")).contains("bad.crt")
        );
    }
}
