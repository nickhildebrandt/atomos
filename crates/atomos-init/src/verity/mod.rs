// SPDX-License-Identifier: Apache-2.0

//! PID 1's side of the verified root: the kernel's implementations of
//! verity's hash, loaded before dm-verity takes its table; which of the
//! slots found holding the system is the one the machine runs; and the
//! requests to the device-mapper that make the root a device, and make
//! and take away a verified system through them ([`device`]). What the
//! command line names, the hash and the names the kernel's crypto API asks
//! a module by are the boot disk's (`atomos_boot_disk::verity`); the
//! loading, the choice and the requests PID 1's alone.

pub mod device;

use atomos_boot_disk::verity::implementations;
use atomos_journal::Priority;

/// Every implementation of `hash` among the modules `aliases` names -- the
/// initramfs's `modules.alias`, read by the one reader of the kernel's
/// module files (`atomos-kernel-modules`) -- loaded by `load` before
/// dm-verity takes its table: each module named for a name the kernel's
/// crypto API asks one by ([`implementations`]), once, matched as `modprobe`
/// matches a name. And what `atomos-init` says of them, once a boot: the
/// modules loaded, the kernel handing dm-verity the best implementation
/// they register. One the kernel refuses with `ENODEV` -- written for
/// hardware the machine does not have: a processor without the
/// instructions it uses, or VIA's hash engine (`padlock_sha`) on every
/// processor but VIA's and Zhaoxin's -- is left unsaid. Any other refusal
/// makes the line a warning, and is no reason to stop: the kernel's generic
/// implementation is built in, and hashes where nothing better is there.
pub fn load_implementations(
    hash: &str,
    aliases: &atomos_kernel_modules::aliases::Aliases,
    mut load: impl FnMut(&str) -> Result<(), std::io::Error>,
) -> (Priority, String) {
    let absent = Some(atomos_syscall_process::Errno::NODEV.raw_os_error());
    let mut named = std::collections::BTreeSet::new();
    let (mut loaded, mut refused) = (Vec::new(), Vec::new());
    for name in implementations(hash) {
        for module in aliases.modules(&name) {
            if !named.insert(module.as_str()) {
                continue;
            }
            match load(module.as_str()) {
                Ok(()) => loaded.push(module.as_str()),
                Err(why) if why.raw_os_error() == absent => {}
                Err(why) => refused.push(format!("{module}: {why}")),
            }
        }
    }
    let loaded = if loaded.is_empty() {
        format!("no implementation of {hash} beside the kernel's own")
    } else {
        format!("the implementations of {hash} in {}", loaded.join(", "))
    };
    if refused.is_empty() {
        return (
            Priority::Info,
            format!("atomos-init: {loaded} loaded for dm-verity"),
        );
    }
    (
        Priority::Warning,
        format!(
            "atomos-init: {loaded} loaded for dm-verity, and the system is hashed by the best \
             the kernel has without what it refused: {}",
            refused.join("; ")
        ),
    )
}

/// Which of the slots found holding the system is the one the machine runs,
/// each found by whether it lies on the disk the machine started from:
/// [`Holding`].
#[must_use]
pub fn holding<T>(found: Vec<(bool, T)>, booted_known: bool) -> Holding<T> {
    let (booted, others): (Vec<_>, Vec<_>) = found
        .into_iter()
        .partition(|(on_the_booted_disk, _)| *on_the_booted_disk);
    let mut booted = booted.into_iter().map(|(_, slot)| slot);
    match (booted.next(), booted.next()) {
        (Some(_), Some(_)) => return Holding::Twice,
        (Some(slot), None) => return Holding::Found(slot),
        (None, _) => {}
    }
    let mut others = others.into_iter().map(|(_, slot)| slot);
    match (booted_known, others.next(), others.next()) {
        (_, None, _) => Holding::Waiting,
        (true, Some(_), _) => Holding::Elsewhere,
        (false, Some(slot), None) => Holding::Found(slot),
        (false, Some(slot), Some(_)) => Holding::Unnamed(slot),
    }
}

/// What [`holding`] finds of the slots holding the system.
#[derive(Debug, PartialEq, Eq)]
pub enum Holding<T> {
    /// The one the machine runs: the one on the disk it started from -- the
    /// disk of the ESP systemd-boot names -- whatever another disk holds; or,
    /// where the firmware names none, the one slot that holds it on any disk.
    Found(T),
    /// None yet: a disk may still come.
    Waiting,
    /// One on another disk than the one the machine started from, and none on
    /// that one: an installation medium of the same build, or a disk taken
    /// from another machine -- never the one this machine runs, and never
    /// the one an update writes.
    Elsewhere,
    /// More than one on the disks the firmware names -- two copies of one
    /// image, whose ESPs carry one GUID, a medium and the disk it was
    /// written to: which this machine started from is not known, and
    /// neither is chosen, as an update would write the other.
    Twice,
    /// Where the firmware names no disk, the first of several, by the order
    /// the kernel lists them: each holds the system the root hash verifies,
    /// so whichever runs, it is the one the command line names -- a machine
    /// whose disks mirror each other runs. With no disk named, it has no
    /// ESP of its own mounted, and is not updated.
    Unnamed(T),
}

/// `struct dm_ioctl`'s size: what every request to the device-mapper begins
/// with.
pub const HEADER: usize = 312;

/// Where `struct dm_ioctl` holds the device's name, `name[128]`.
const NAMED: usize = 48;

/// Where it holds the device's identifier, `uuid[129]`.
const IDENTIFIED: usize = 176;

/// The most of a name or an identifier written into the header: `name[128]`
/// holds 127 bytes before its nought (`uuid[129]` would hold 128, and the
/// identifier `atomos-init` writes is 78).
const LONGEST: usize = 127;

/// `struct dm_target_spec`'s size.
const TARGET: usize = 40;

/// `DM_READONLY_FLAG`.
const READ_ONLY: u32 = 1;

/// A request to the device-mapper's control device for the device `name`:
/// its header, version 4, `flags`, and `body` after it.
fn request(name: &str, flags: u32, targets: u32, body: &[u8]) -> Vec<u8> {
    let size = (HEADER + body.len()).next_multiple_of(8);
    let mut out = vec![0u8; size];
    out[0..4].copy_from_slice(&4u32.to_ne_bytes());
    out[12..16].copy_from_slice(&u32::try_from(size).unwrap_or(u32::MAX).to_ne_bytes());
    out[16..20].copy_from_slice(&u32::try_from(HEADER).unwrap_or(u32::MAX).to_ne_bytes());
    out[20..24].copy_from_slice(&targets.to_ne_bytes());
    out[28..32].copy_from_slice(&flags.to_ne_bytes());
    written(&mut out, NAMED, name);
    out[HEADER..HEADER + body.len()].copy_from_slice(body);
    out
}

/// `text` into the header `out` at `at`, cut at [`LONGEST`] bytes: the
/// nought after it is the header's own.
fn written(out: &mut [u8], at: usize, text: &str) {
    let text = &text.as_bytes()[..text.len().min(LONGEST)];
    out[at..at + text.len()].copy_from_slice(text);
}

/// `DM_DEV_CREATE`'s request: a device of this name and this identifier,
/// read-only ([`atomos_boot_disk::verity::Root::identifier`]).
#[must_use]
pub fn create(name: &str, identifier: &str) -> Vec<u8> {
    let mut out = request(name, READ_ONLY, 0, &[]);
    written(&mut out, IDENTIFIED, identifier);
    out
}

/// `DM_TABLE_LOAD`'s request: one verity target of `sectors` with `table`.
#[must_use]
pub fn load(name: &str, sectors: u64, table: &str) -> Vec<u8> {
    let mut parameters = table.as_bytes().to_vec();
    parameters.push(0);
    let length = (TARGET + parameters.len()).next_multiple_of(8);
    let mut target = vec![0u8; length];
    target[8..16].copy_from_slice(&sectors.to_ne_bytes());
    target[20..24].copy_from_slice(&u32::try_from(length).unwrap_or(u32::MAX).to_ne_bytes());
    target[24..30].copy_from_slice(b"verity");
    target[TARGET..TARGET + parameters.len()].copy_from_slice(&parameters);
    request(name, READ_ONLY, 1, &target)
}

/// `DM_DEV_SUSPEND`'s request without the suspend flag: the loaded table
/// made live.
#[must_use]
pub fn resume(name: &str) -> Vec<u8> {
    request(name, 0, 0, &[])
}

/// `DM_DEV_REMOVE`'s request: the device taken away.
#[must_use]
pub fn remove(name: &str) -> Vec<u8> {
    request(name, 0, 0, &[])
}

#[cfg(test)]
mod tests {
    use atomos_boot_disk::verity::{HASH, Root};

    use super::{HEADER, Holding, create, holding, load, load_implementations, resume};

    /// What a build of atomos writes, for an image of 60,251 blocks: the
    /// words of `atomos_image::verity::Verity::cmdline`.
    const WRITTEN: &str = "quiet roothash=3F0C7A0B5E6D4C3B2A1908F7E6D5C4B3A29180F7E6D5C4B3A29180F7E6D5C4B3 \
        systemd.verity_root_options=superblock=false,format=1,hash=sha256,data-block-size=4096,\
hash-block-size=4096,data-blocks=60251,hash-offset=4096,\
salt=0909090909090909090909090909090909090909090909090909090909090909,\
fec-offset=1953792,fec-roots=2 console=ttyS0";

    fn root() -> Root {
        atomos_boot_disk::verity::system(WRITTEN).expect("a verified root")
    }

    /// The lines of Debian's 6.12 `modules.alias` for the modules that
    /// implement SHA-256 beside the generic one, built in, in part: SHA-NI,
    /// AVX2, AVX and SSSE3 in one, asked for by `crypto-sha256`; VIA's hash
    /// engine's, which needs a fallback, by `crypto-sha256-all` -- here by
    /// both -- and a disk's driver, which is none of them.
    fn debian_s_aliases() -> atomos_kernel_modules::aliases::Aliases {
        atomos_kernel_modules::aliases::read(
            "alias crypto-sha256-ni sha256_ssse3\n\
             alias crypto-sha256 sha256_ssse3\n\
             alias sha256 sha256_ssse3\n\
             alias cpu:type:x86,ven*fam*mod*:feature:*013D* sha256_ssse3\n\
             alias crypto-sha256 padlock_sha\n\
             alias crypto-sha256-all padlock_sha\n\
             alias cpu:type:x86,ven*fam*mod*:feature:*00AA* padlock_sha\n\
             alias virtio:d00000002v* virtio_blk\n",
        )
        .expect("modules.alias")
    }

    #[test]
    fn each_implementation_is_loaded_once_and_one_for_hardware_the_machine_lacks_is_unsaid() {
        // A processor with SSSE3 or better, not VIA's: `padlock_sha`
        // answers ENODEV, as its initialisation does there.
        let mut asked = Vec::new();
        let (priority, said) = load_implementations(HASH, &debian_s_aliases(), |module| {
            asked.push(module.to_owned());
            match module {
                "sha256_ssse3" => Ok(()),
                _ => Err(atomos_syscall_process::Errno::NODEV.into()),
            }
        });
        assert_eq!(asked, ["sha256_ssse3", "padlock_sha"]);
        assert_eq!(
            (priority, said.as_str()),
            (
                atomos_journal::Priority::Info,
                "atomos-init: the implementations of sha256 in sha256_ssse3 loaded for dm-verity"
            )
        );
    }

    #[test]
    fn a_refusal_for_another_reason_is_a_warning_and_the_rest_are_loaded_all_the_same() {
        let (priority, said) =
            load_implementations(HASH, &debian_s_aliases(), |module| match module {
                "sha256_ssse3" => Err(atomos_syscall_process::Errno::PERM.into()),
                _ => Ok(()),
            });
        assert_eq!(priority, atomos_journal::Priority::Warning);
        assert_eq!(
            said,
            format!(
                "atomos-init: the implementations of sha256 in padlock_sha loaded for dm-verity, \
                 and the system is hashed by the best the kernel has without what it refused: \
                 sha256_ssse3: {}",
                std::io::Error::from(atomos_syscall_process::Errno::PERM)
            )
        );
    }

    #[test]
    fn modules_that_implement_no_hash_leave_the_kernel_s_own_and_say_so() {
        // An initramfs that carries none, as the test kit's guests: the
        // kernel's generic implementation hashes.
        let disks = atomos_kernel_modules::aliases::read("alias virtio:d00000002v* virtio_blk\n")
            .expect("modules.alias");
        let (priority, said) =
            load_implementations(HASH, &disks, |module| panic!("{module} implements no hash"));
        assert_eq!(
            (priority, said.as_str()),
            (
                atomos_journal::Priority::Info,
                "atomos-init: no implementation of sha256 beside the kernel's own loaded for \
                 dm-verity"
            )
        );
    }

    #[test]
    fn each_request_is_a_device_mapper_header_with_its_name_and_its_body() {
        // `struct dm_ioctl` (include/uapi/linux/dm-ioctl.h): `name[128]` at
        // 48, `uuid[129]` at 176, each ended by a nought.
        let created = create("root", &root().identifier());
        assert_eq!(created.len(), HEADER);
        assert_eq!(&created[..4], &4u32.to_ne_bytes(), "version 4");
        assert_eq!(&created[28..32], &1u32.to_ne_bytes(), "read-only");
        assert_eq!(&created[48..53], b"root\0");
        let identifier =
            b"ATOMOS-VERITY-3f0c7a0b5e6d4c3b2a1908f7e6d5c4b3a29180f7e6d5c4b3a29180f7e6d5c4b3\0";
        assert_eq!(&created[176..176 + identifier.len()], identifier);
        // A name or an identifier longer than the header holds is cut,
        // the nought after it kept: never written over the next field.
        let long = "x".repeat(200);
        let created = create(&long, &long);
        assert_eq!(&created[48..175], &long.as_bytes()[..127]);
        assert_eq!(created[175], 0);
        assert_eq!(&created[176..303], &long.as_bytes()[..127]);
        assert_eq!(created[303..].iter().filter(|byte| **byte != 0).count(), 0);
        let loaded = load("root", 64, "1 a b");
        assert_eq!(loaded.len() % 8, 0);
        assert_eq!(
            &loaded[12..16],
            &u32::try_from(loaded.len()).expect("small").to_ne_bytes()
        );
        assert_eq!(&loaded[20..24], &1u32.to_ne_bytes(), "one target");
        let target = &loaded[HEADER..];
        assert_eq!(
            &target[8..16],
            &64u64.to_ne_bytes(),
            "its length in sectors"
        );
        assert_eq!(&target[24..31], b"verity\0");
        assert_eq!(&target[40..46], b"1 a b\0");
        assert_eq!(
            &resume("root")[28..32],
            &0u32.to_ne_bytes(),
            "not suspended"
        );
    }

    #[test]
    fn the_slot_on_the_disk_the_machine_started_from_is_the_one_it_runs() {
        // An installation medium of the same build beside the disk: the
        // disk's, in whatever order the kernel lists them.
        assert_eq!(
            holding(vec![(false, "usb"), (true, "disk")], true),
            Holding::Found("disk")
        );
        assert_eq!(
            holding(vec![(true, "disk"), (false, "usb")], true),
            Holding::Found("disk")
        );
        // The medium alone, the disk not there yet, or never: not it.
        assert_eq!(holding(vec![(false, "usb")], true), Holding::Elsewhere);
        assert_eq!(holding(Vec::<(bool, &str)>::new(), true), Holding::Waiting);
        // Two copies of one image, both carrying the ESP the firmware
        // names: neither, whatever else is there.
        assert_eq!(
            holding(vec![(true, "disk"), (false, "other"), (true, "usb")], true),
            Holding::Twice
        );
        // Where the firmware names no disk: the one slot there is, and the
        // first of two -- each holds what the root hash verifies.
        assert_eq!(
            holding(vec![(false, "disk")], false),
            Holding::Found("disk")
        );
        assert_eq!(
            holding(vec![(false, "disk"), (false, "mirror")], false),
            Holding::Unnamed("disk")
        );
        assert_eq!(holding(Vec::<(bool, &str)>::new(), false), Holding::Waiting);
    }
}
