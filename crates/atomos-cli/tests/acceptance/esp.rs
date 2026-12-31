// SPDX-License-Identifier: Apache-2.0

//! The ESP of a test machine's disk, changed with the machine off: where
//! the partition table says it lies, in the disk read out raw.

use std::path::Path;

use atomos_boot_disk::gpt::{self, Kind};

/// `change` done to `disk`'s ESP, where the partition table says it lies:
/// handed the disk read out raw with `qemu-img`, the ESP's first byte in
/// it and its length in bytes, and the raw disk written back as qcow2.
pub(crate) fn in_the_esp(disk: &Path, change: impl FnOnce(&Path, u64, u64)) {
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
    change(
        &raw,
        esp.extent.first() * sector.bytes(),
        esp.extent.sectors() * sector.bytes(),
    );
    converted(&raw, ("qcow2", disk));
    std::fs::remove_file(&raw).expect("the copy removed");
}

/// Both copies of the machine record on `disk`'s ESP zeroed, where the
/// record's own geometry places them (decision 0304 §3).
pub(crate) fn records_zeroed(disk: &Path) {
    in_the_esp(disk, |raw, first, length| {
        use std::os::unix::fs::FileExt as _;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(raw)
            .expect("the disk, raw");
        for region in atomos_machine_record::region::Region::BOTH {
            let room = region.within(length).expect("an ESP that holds the record");
            let zeroes = vec![0; usize::try_from(room.end - room.start).expect("a room's bytes")];
            file.write_all_at(&zeroes, first + room.start)
                .expect("the copy zeroed");
        }
    });
}
