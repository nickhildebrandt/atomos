// SPDX-License-Identifier: Apache-2.0

//! A person's medium on a desktop, booted under QEMU (roadmap M22.755): a
//! stick plugged in while she is present mounted below `/run/media/<her>/`
//! by the media service and its mounter, read by her and seen by Files, a
//! stick in at the start or come to a port marked while she was away listed
//! and not mounted until her word, a type the owner's table leaves out
//! listed and refused, and her logout unmounting it; and the mounter held
//! to the owner's conditions for its walls (D-20261231-1857-5) as far as
//! a machine under QEMU can show them: a thousand mounts and unmounts, none
//! refused and none hung, the files seen by every program, and a read-only
//! mount that writes nothing. Its speed is no QEMU figure's to judge
//! (decisions-r85 R85-2): it is judged on the hardware it names.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

#[test]
fn a_stick_plugged_into_a_desktop_is_mounted_for_its_person_and_unmounted_at_her_logout() {
    // Roadmap M22.755 (the household's first day): a FAT stick plugged in
    // over QMP while `ada` is present is mounted below /run/media/ada/,
    // read by her and seen by Files, its device's writes refused while
    // mounted; the sticks in at the start, one FAT and one holding a JFS
    // superblock alone, not mounted by themselves -- the FAT one mounted
    // and ejected at her word, the JFS one listed with its type and its
    // mount refused --; root's request refused; and her logout unmounts
    // the stick.
    use crate::acceptance::removable_media::{
        a_desktop_with_sticks_in, a_stick_s_life_on_a_desktop,
    };

    let _machines = qemu::declared(Machines::of(
        1,
        crate::acceptance::desktop::MEMORY,
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let desktop = a_desktop_with_sticks_in(&at);
    a_stick_s_life_on_a_desktop(&desktop, &at);
}

#[test]
fn the_mounter_mounts_and_unmounts_a_thousand_times_without_a_hang_and_a_read_only_mount_writes_nothing()
 {
    // The owner's conditions for the mounter's walls (mm-1,
    // D-20261231-1857-5), liveness alone (decisions-r85 R85-2): a stick in
    // at the start mounted and unmounted at `ada`'s word a thousand times,
    // none refused, nothing left, and all of them within ten times a plain
    // mount(8) and umount(8) of it with the mounter's own flags and data --
    // a bound against a hang, no judgment of speed; its file read the same
    // by her, by root and by a unit with a mount namespace of its own. And
    // acts-r9: an ext4 stick whose journal waits to be replayed, mounted
    // read-only as the mounter mounts it, keeps its device's SHA-256; a
    // plain read-only mount, the breaker, changes it.
    use crate::acceptance::media_mounter::{
        a_desktop_with_ext4_sticks_in, the_mounter_held_to_the_owner_s_conditions,
    };

    let _machines = qemu::declared(Machines::of(
        1,
        crate::acceptance::desktop::MEMORY,
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let desktop = a_desktop_with_ext4_sticks_in(&at);
    the_mounter_held_to_the_owner_s_conditions(&desktop);
}
