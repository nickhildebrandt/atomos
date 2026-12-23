// SPDX-License-Identifier: Apache-2.0

//! A kernel module's ELF object as Kbuild writes one, as far as a reader of
//! its `.modinfo` reads it: what `atomos-kernel-modules`'s own tests and the
//! kernel step's read, made one way for both (§5d rule 30); and Linux
//! 7.3.10's own module tree and some of its modules' `.modinfo`, which the
//! reader's tests and the build's initramfs differential read.

/// A module's object: the table of section names and a `.modinfo` holding
/// `entries`, each ended by a zero byte -- and, with `extended`, numbered as
/// an object of more than 65,279 sections is, its count and its names'
/// index in the first section header.
#[must_use]
pub fn object_with(entries: &[&str], extended: bool) -> Vec<u8> {
    let names = b"\0.modinfo\0.shstrtab\0";
    let modinfo: Vec<u8> = entries
        .iter()
        .flat_map(|entry| entry.bytes().chain([0]))
        .collect();
    let mut object = vec![0_u8; 64];
    object[..6].copy_from_slice(b"\x7fELF\x02\x01");
    let names_at = object.len();
    object.extend_from_slice(names);
    let modinfo_at = object.len();
    object.extend_from_slice(&modinfo);
    while !object.len().is_multiple_of(8) {
        object.push(0);
    }
    let headers = object.len();
    let section = |name: u32, kind: u32, at: usize, size: usize, link: u32| {
        let mut header = vec![0_u8; 64];
        header[..4].copy_from_slice(&name.to_le_bytes());
        header[4..8].copy_from_slice(&kind.to_le_bytes());
        header[0x18..0x20].copy_from_slice(&(at as u64).to_le_bytes());
        header[0x20..0x28].copy_from_slice(&(size as u64).to_le_bytes());
        header[0x28..0x2c].copy_from_slice(&link.to_le_bytes());
        header
    };
    // The first section is the empty one; where the numbering is extended,
    // it holds the count and the names' index.
    object.extend(if extended {
        section(0, 0, 0, 3, 2)
    } else {
        section(0, 0, 0, 0, 0)
    });
    object.extend(section(1, 1, modinfo_at, modinfo.len(), 0));
    object.extend(section(10, 3, names_at, names.len(), 0));
    object[0x28..0x30].copy_from_slice(&(headers as u64).to_le_bytes());
    object[0x3a..0x3c].copy_from_slice(&64_u16.to_le_bytes());
    let (count, names_index): (u16, u16) = if extended { (0, 0xffff) } else { (3, 2) };
    object[0x3c..0x3e].copy_from_slice(&count.to_le_bytes());
    object[0x3e..0x40].copy_from_slice(&names_index.to_le_bytes());
    object
}

/// [`object_with`], numbered as nearly every module is.
#[must_use]
pub fn object(entries: &[&str]) -> Vec<u8> {
    object_with(entries, false)
}

/// Linux 7.3.10's own files of its module tree, by name, as `depmod`
/// wrote them for a build of its defconfig with the disks' drivers,
/// dm-verity, ext4, FAT and some firmware-loading cards as modules,
/// compressed with zstd (`data/linux-7.3/make-fixtures.sh`): what the
/// reader's tests and the initramfs's differential read alike (§5d rules
/// 7 and 30).
pub const LINUX_7_3: [(&str, &str); 5] = [
    ("modules.dep", include_str!("../data/linux-7.3/modules.dep")),
    (
        "modules.softdep",
        include_str!("../data/linux-7.3/modules.softdep"),
    ),
    (
        "modules.weakdep",
        include_str!("../data/linux-7.3/modules.weakdep"),
    ),
    (
        "modules.alias",
        include_str!("../data/linux-7.3/modules.alias"),
    ),
    (
        "modules.builtin",
        include_str!("../data/linux-7.3/modules.builtin"),
    ),
];

/// The `.modinfo` of six of Linux 7.3.10's modules, by the module's name,
/// as `objcopy --only-section=.modinfo` keeps it of the object Kbuild
/// built (`data/linux-7.3/make-fixtures.sh`).
pub const LINUX_7_3_MODINFO: [(&str, &[u8]); 6] = [
    (
        "dm-verity",
        include_bytes!("../data/linux-7.3/dm-verity.modinfo.o"),
    ),
    ("e100", include_bytes!("../data/linux-7.3/e100.modinfo.o")),
    (
        "efivarfs",
        include_bytes!("../data/linux-7.3/efivarfs.modinfo.o"),
    ),
    ("ext4", include_bytes!("../data/linux-7.3/ext4.modinfo.o")),
    ("r8169", include_bytes!("../data/linux-7.3/r8169.modinfo.o")),
    (
        "squashfs",
        include_bytes!("../data/linux-7.3/squashfs.modinfo.o"),
    ),
];

/// The file `name` of [`LINUX_7_3`]; `None` for a name it does not hold.
#[must_use]
pub fn linux_7_3(name: &str) -> Option<&'static str> {
    LINUX_7_3
        .iter()
        .find(|(file, _)| *file == name)
        .map(|(_, text)| *text)
}

/// The `.modinfo` of the module `name` of [`LINUX_7_3_MODINFO`]; `None`
/// for a module it does not hold.
#[must_use]
pub fn linux_7_3_modinfo(name: &str) -> Option<&'static [u8]> {
    LINUX_7_3_MODINFO
        .iter()
        .find(|(module, _)| *module == name)
        .map(|(_, bytes)| *bytes)
}
