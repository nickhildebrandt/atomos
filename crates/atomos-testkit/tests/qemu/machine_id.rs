// SPDX-License-Identifier: Apache-2.0

//! The machine's ID on the ESP it started from (Q-130), through the shipped
//! init: made and kept where there is none, the ESP then at `/efi` for the
//! running machine; and a file where it is kept that is no ID, said and left
//! as it is, the ESP let go so that nothing of the machine's is kept on it.

use atomos_testkit::qemu::{Machines, declared, workspace};

use super::drivers::{FOR_THE_ESP, FOR_THE_INITRAMFS, drivers_of};
use super::{
    GUEST_MEMORY, PROBE, Parts, boot, machine, reported, root_of, slot_disk,
    the_shipped_init_starting, uki_of,
};

#[test]
fn an_esp_whose_machine_id_file_is_no_id_is_left_as_it_is_and_not_mounted_for_the_machine() {
    // Q-130 on its failure path, beside its success: one image whose root
    // carries the disks' and the ESP's drivers, as an image's does, started
    // from two disks. From one whose ESP holds no ID, the ID is made and
    // kept there, and the ESP stays at /efi for the machine. From one whose
    // ESP holds a file where the ID is kept that is no machine ID,
    // atomos-init says so, starts with an ID made for this boot, leaves the
    // file as it is, and lets the ESP go: a machine whose ID is not kept
    // there has nothing at /efi, so that no pool is created and recorded
    // against an ID that changes at every boot (Q-370).
    const NOT_AN_ID: &[u8] = b"not a machine ID\n";
    let _machines = declared(Machines::of(
        1,
        GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    let wanted: Vec<&str> = FOR_THE_INITRAMFS
        .iter()
        .chain(&FOR_THE_ESP)
        .copied()
        .collect();
    let modules: Vec<(String, Vec<u8>)> = drivers_of(&parts, &wanted)
        .into_iter()
        .map(|(path, bytes)| (format!("usr/lib/modules/{}/{path}", parts.release), bytes))
        .collect();
    let (archive, line, system, written) =
        the_shipped_init_starting(&parts, &root_of(&parts.busybox, PROBE, &modules));
    let image = uki_of(&parts, &archive, b"ID=atomos\n", line.as_bytes());

    let kept = at.directory("kept");
    let disk = slot_disk(&parts, &kept, &image, (&system, &written), &[]);
    let said = boot(&kept, &disk);
    assert!(
        said.contains(", made now and kept on /dev/vda1, which is at /efi for the machine"),
        "the ID was not made and kept on the ESP:\n{said}"
    );
    assert_eq!(
        reported(&said).get("efi").copied(),
        Some("mounted"),
        "the ESP is not at /efi though the ID is kept there:\n{said}"
    );

    let refused = at.directory("refused");
    let disk = slot_disk(
        &parts,
        &refused,
        &image,
        (&system, &written),
        &[atomos_fat::write::File {
            path: atomos_boot_disk::esp::ID_FILE,
            contents: NOT_AN_ID,
        }],
    );
    let said = boot(&refused, &disk);
    let probe = reported(&said);
    assert!(
        said.contains(&format!(
            "atomos-init: the machine ID is made for this boot, because it could not be kept on \
             the ESP: /mnt/merged/efi/{} is not a machine ID, and is left as it is",
            atomos_boot_disk::esp::ID_FILE
        )),
        "atomos-init did not say why the ID is not kept:\n{said}"
    );
    assert_eq!(
        probe.get("efi").copied(),
        Some("unmounted"),
        "the ESP stayed at /efi though the ID is not kept there:\n{said}"
    );
    assert_eq!(
        probe.get("handover").copied(),
        Some("1"),
        "the machine did not start:\n{said}"
    );
    let esp = atomos_image::read::esp(&disk).expect("the disk's ESP");
    let left: Vec<&[u8]> = esp
        .files
        .iter()
        .filter(|(path, _)| path.eq_ignore_ascii_case(atomos_boot_disk::esp::ID_FILE))
        .map(|(_, contents)| contents.as_slice())
        .collect();
    assert_eq!(left, [NOT_AN_ID], "the file is not as it was");
}
