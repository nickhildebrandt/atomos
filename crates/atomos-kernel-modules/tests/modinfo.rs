// SPDX-License-Identifier: Apache-2.0

//! What a kernel module says of itself, read from its object's `.modinfo`
//! (roadmap M15.71): the reader's partitions, its refusals, its properties
//! over any bytes, Linux 7.3's own modules, and kmod's `modinfo` as its
//! oracle.

use atomos_kernel_modules::modinfo::{Modinfo, read};
use atomos_kernel_modules::soft::Placement;
use atomos_testkit_programs::kernel_module::{linux_7_3_modinfo, object, object_with};

#[test]
fn every_entry_a_module_says_of_itself_is_read_in_its_order() {
    // Requirement: M15.71 -- the modinfo `firmware` edge, and a module's
    // soft and weak dependencies read as the files' are. Technique:
    // partition over the entries' keys (name, depends, softdep, weakdep,
    // firmware, others) and their values (none, one, several).
    let read = read(&object(&[
        "firmware=rtl_nic/rtl8168h-2.fw",
        "softdep=pre: realtek",
        "weakdep=leds",
        "softdep=post: a b",
        "firmware=rtl_nic/rtl8125b-2.fw",
        "firmware=",
        "weakdep=",
        "softdep=gcm",
        "alias=pci:v000010ECd00008168sv*sd*bc*sc*i*",
        "alias=",
        "name=r8169",
        "depends=",
        "license=GPL",
    ]))
    .expect("a module");
    assert_eq!(read.name.as_deref(), Some("r8169"));
    assert_eq!(read.depends, Vec::<String>::new());
    assert_eq!(
        read.firmware,
        ["rtl_nic/rtl8168h-2.fw", "rtl_nic/rtl8125b-2.fw"]
    );
    assert_eq!(read.weakdep, ["leds"]);
    assert_eq!(read.alias, ["pci:v000010ECd00008168sv*sd*bc*sc*i*"]);
    assert_eq!(
        read.softdep,
        [
            Placement::of("pre: realtek"),
            Placement::of("post: a b"),
            Placement::default()
        ]
    );
}

#[test]
fn linux_7_3_s_modules_say_what_their_sources_declare() {
    // Requirement: M15.71, seeds from the kernel atomos builds (v7.3).
    // Technique: example-based on the kernel's own objects; oracle: each
    // module's source at v7.3.10 (`MODULE_FIRMWARE`, `MODULE_SOFTDEP`, the
    // symbols it imports as modpost wrote them).
    let r8169 = read(linux_7_3_modinfo("r8169").expect("a module of the fixtures")).expect("r8169");
    assert_eq!(r8169.name.as_deref(), Some("r8169"));
    assert_eq!(r8169.softdep, [Placement::of("pre: realtek")]);
    assert_eq!(r8169.firmware.len(), 29);
    assert!(r8169.firmware.contains(&"rtl_nic/rtl8125b-2.fw".to_owned()));
    let e100 = read(linux_7_3_modinfo("e100").expect("a module of the fixtures")).expect("e100");
    assert_eq!(e100.firmware.len(), 3);
    assert!(
        e100.alias
            .iter()
            .all(|alias| alias.starts_with("pci:v00008086"))
    );
    assert_ne!(e100.alias, Vec::<String>::new());
    assert!(e100.firmware.iter().all(|file| file.starts_with("e100/")));
    let verity =
        read(linux_7_3_modinfo("dm-verity").expect("a module of the fixtures")).expect("dm-verity");
    assert_eq!(verity.name.as_deref(), Some("dm_verity"));
    assert_eq!(verity.depends, ["dm-mod", "dm-bufio", "reed_solomon"]);
    assert!(verity.firmware.is_empty() && verity.softdep.is_empty());
    for alone in ["efivarfs", "squashfs"] {
        let module =
            read(linux_7_3_modinfo(alone).expect("a module of the fixtures")).expect(alone);
        assert_eq!(module.name.as_deref(), Some(alone));
        assert_eq!(
            module,
            Modinfo {
                name: Some(alone.to_owned()),
                alias: vec![format!("fs-{alone}")],
                ..Modinfo::default()
            }
        );
    }
    assert_eq!(
        read(linux_7_3_modinfo("ext4").expect("a module of the fixtures"))
            .expect("ext4")
            .depends,
        ["jbd2", "crc16", "mbcache"]
    );
}

#[test]
fn a_module_s_name_and_needs_are_read_from_its_modinfo() {
    use atomos_kernel_modules::modinfo;

    let read = modinfo::read(&object(&[
        "license=GPL",
        "depends=stp,llc",
        "name=bridge",
        "vermagic=6.12.0 SMP mod_unload",
        "a line with no equals sign",
    ]))
    .expect("a module");
    assert_eq!(read.name.as_deref(), Some("bridge"));
    assert_eq!(read.depends, ["stp", "llc"]);

    let alone = modinfo::read(&object(&["depends="])).expect("a module of its own");
    assert_eq!(alone, modinfo::Modinfo::default());

    let extended = modinfo::read(&object_with(&["depends=a"], true)).expect("extended numbering");
    assert_eq!(extended.depends, ["a"]);
}

/// Verifies: REQ-IMAGE-325, M15.71. Technique: partition, boundary. Oracle: specification.
/// What is no module's object whose `.modinfo` can be read is refused for
/// what it lacks: what the one reader of ELF says of its header and its
/// section headers, no `.modinfo`, or an entry there that is no text.
#[test]
fn what_is_no_module_s_object_is_refused_for_what_it_lacks() {
    use atomos_elf::Error as Elf;
    use atomos_kernel_modules::modinfo::{Error, read};

    let module = object(&["depends=a"]);
    let with = |at: usize, bytes: &[u8]| {
        let mut changed = module.clone();
        changed[at..at + bytes.len()].copy_from_slice(bytes);
        changed
    };
    let headers = usize::try_from(u64::from_le_bytes(
        module[0x28..0x30].try_into().expect("eight bytes"),
    ))
    .expect("an offset");
    // Each object and what it is refused for: the one reader of ELF's
    // reason, or, where it has none, no `.modinfo`.
    let unread = Some;
    let no_modinfo = None;
    let cases = [
        (b"\x7fELF".to_vec(), unread(Elf::HeaderCut)),
        (with(4, &[1]), unread(Elf::Not64Bit)),
        (with(5, &[2]), unread(Elf::BigEndian)),
        // A core dump, and a module for another machine.
        (with(0x10, &[4, 0]), unread(Elf::NotObject)),
        (with(0x12, &[183, 0]), unread(Elf::NotX86_64)),
        (with(0x28, &[0; 8]), no_modinfo),
        (with(0x3a, &[32, 0]), unread(Elf::SectionHeaderSize)),
        (with(0x28, &[0xff; 8]), unread(Elf::SectionsOutside)),
        (with(0x3c, &[9, 0]), unread(Elf::SectionsOutside)),
        // Numbered as extended, and the first header counting none: the
        // table of names is a section that is not there.
        (with(0x3c, &[0, 0]), unread(Elf::SectionNamesOutside)),
        (with(0x3e, &[7, 0]), unread(Elf::SectionNamesOutside)),
        // The .modinfo section said to be empty space, as `.bss` is.
        (with(headers + 64 + 4, &[8, 0, 0, 0]), no_modinfo),
        // Its name not `.modinfo`.
        (with(headers + 64, &[10, 0, 0, 0]), no_modinfo),
        // Its bytes beyond the end.
        (
            with(headers + 64 + 0x20, &[0xff; 8]),
            unread(Elf::SectionOutside),
        ),
        // Its name's index beyond the names.
        (
            with(headers + 64, &[0xff, 0xff, 0, 0]),
            unread(Elf::SectionNamesOutside),
        ),
        // The file header itself cut short.
        (module[..0x30].to_vec(), unread(Elf::HeaderCut)),
    ];
    for (bytes, wanted) in cases {
        let error = read(&bytes).expect_err("refused");
        let why = match &error {
            Error::Object(why) => Some(*why),
            Error::NoModinfo => None,
            Error::NotText => panic!("{}", atomos_error::said(&error)),
        };
        assert_eq!(why, wanted, "{}", atomos_error::said(&error));
    }
    let error = read(&not_text()).expect_err("refused");
    assert!(
        matches!(error, Error::NotText),
        "{}",
        atomos_error::said(&error)
    );
}

/// A module whose `.modinfo` holds an entry that is not UTF-8.
fn not_text() -> Vec<u8> {
    let mut module = object(&["depends=XY"]);
    let at = module
        .windows(2)
        .position(|pair| pair == b"XY")
        .expect("the entry");
    module[at..at + 2].copy_from_slice(&[0xff, 0xfe]);
    module
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn whatever_the_bytes_the_reader_answers_and_never_with_an_empty_name(
        bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..512),
    ) {
        if let Ok(read) = atomos_kernel_modules::modinfo::read(&bytes) {
            proptest::prop_assert!(bytes.starts_with(b"\x7fELF\x02\x01"));
            proptest::prop_assert!(read.depends.iter().all(|name| !name.is_empty()));
        }
    }

    #[test]
    fn a_module_with_any_byte_changed_is_read_or_refused_and_never_with_an_empty_name(
        at in 0_usize..512,
        byte in proptest::num::u8::ANY,
    ) {
        let mut module = object(&["name=a", "depends=b,c"]);
        let at = at % module.len();
        module[at] = byte;
        if let Ok(read) = atomos_kernel_modules::modinfo::read(&module) {
            proptest::prop_assert!(read.depends.iter().all(|name| !name.is_empty()));
        }
    }
}

#[test]
#[ignore = "an oracle: needs the pinned modinfo, and the mechanism stage runs it"]
fn every_module_of_the_running_kernel_is_read_as_modinfo_reads_it() {
    // Requirement: M15.71 -- one reader of what a module says of itself.
    // Technique: differential; oracle: kmod's own reader -- the image's,
    // Debian's pinned (decision 0077) -- over every module the build
    // machine's kernel has: the same `depends`, `softdep` and `firmware`,
    // module by module, as the build reads from the image's.
    use atomos_archive_decoder::{Bounds, Encoding, PRESET_MEMORY, decode};
    use atomos_archive_methods::Xz;

    let release = String::from_utf8(
        atomos_testkit::run::command("uname")
            .arg("-r")
            .output()
            .expect("uname runs")
            .stdout,
    )
    .expect("text");
    let tree = format!("/lib/modules/{}", release.trim());
    let listed = std::fs::read_to_string(format!("{tree}/modules.dep")).expect("modules.dep");
    let files: Vec<String> = listed
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(file, _)| format!("{tree}/{file}"))
        .collect();
    assert!(files.len() > 1000, "{} modules", files.len());
    // kmod asked once for 500 modules, every entry of each: one namespace
    // and one process tree per batch. Asked a field at a time, module by
    // module, it was 8,460 of them, each laying its overlays, and they took
    // most of the 310 s to 358 s the test ran on a loaded machine (row 114
    // of the open reds).
    for batch in files.chunks(500) {
        let out = atomos_testkit_oracles::oracle::pinned("/usr/sbin/modinfo")
            .arg("-0")
            .args(batch)
            .output()
            .expect("modinfo runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let theirs = said_of_each(&out.stdout);
        let named: Vec<&str> = theirs.iter().map(|said| said.file.as_str()).collect();
        assert_eq!(named, batch, "modinfo says every module asked, in order");
        for (file, theirs) in batch.iter().zip(&theirs) {
            let bytes = std::fs::read(file).expect("the module");
            let object = if Encoding::of(&bytes) == Some(Encoding::Xz) {
                let bounds = Bounds {
                    expanded_bytes: u64::MAX,
                    memory_bytes: PRESET_MEMORY,
                };
                decode(Xz::default(), &bytes, bounds).expect("decompressed")
            } else {
                bytes
            };
            let ours = atomos_kernel_modules::modinfo::read(&object)
                .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
            assert_eq!(ours.depends, theirs.depends, "{file}");
            assert_eq!(ours.firmware, theirs.firmware, "{file}");
            let softdeps: Vec<Placement> = theirs
                .softdep
                .iter()
                .map(|words| Placement::of(words))
                .collect();
            assert_eq!(ours.softdep, softdeps, "{file}");
        }
    }
}

/// What kmod's `modinfo -0` says of one module: its file, and the values
/// of the entries the reader is held to, none empty.
#[derive(Debug, Default)]
struct Said {
    file: String,
    depends: Vec<String>,
    firmware: Vec<String>,
    softdep: Vec<String>,
}

/// What kmod's `modinfo -0` says of each module it was asked for, in its
/// order: `filename:` and the path open a module's entries, and each entry
/// after it is `key=value` -- a signature's lines of digits, which follow
/// its own entry, are none the reader is held to.
fn said_of_each(out: &[u8]) -> Vec<Said> {
    let mut each: Vec<Said> = Vec::new();
    for entry in out
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let entry = String::from_utf8_lossy(entry);
        if let Some(file) = entry.strip_prefix("filename:") {
            each.push(Said {
                file: file.trim_start().to_owned(),
                ..Said::default()
            });
            continue;
        }
        let said = each
            .last_mut()
            .expect("modinfo names a module's file first");
        let Some((key, value)) = entry.split_once('=') else {
            continue;
        };
        let values = match key {
            "depends" => {
                said.depends.extend(
                    value
                        .split(',')
                        .filter(|name| !name.is_empty())
                        .map(str::to_owned),
                );
                continue;
            }
            "firmware" => &mut said.firmware,
            "softdep" => &mut said.softdep,
            _ => continue,
        };
        if !value.is_empty() {
            values.push(value.to_owned());
        }
    }
    each
}
