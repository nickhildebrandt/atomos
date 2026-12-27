// SPDX-License-Identifier: Apache-2.0

//! The tests of the pools' program: what it reads, decides and says.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Instant;

use atomos_hardware::redundancy::Layout;
use atomos_journal::Priority;
use atomos_zfs_model::vdev::{Top, Tree};

use super::configuration::Identity;
use super::{
    AGAIN, Content, Creation, Decided, Entry, LABEL, MEMBER_TYPE, MEMBER_TYPE_STORED, Machine,
    Passed, Pool, Seen, Unanswered, Unasked, Verdict, content, entry, label_places, layout, member,
    member_of, verdict,
};

/// The host ID of the test's machine.
const HOSTID: u32 = 0xe5f6_0718;

/// The GUID of the pool the test's machine created.
const GUID: u64 = 0x1111_2222_3333_4444;

/// The pool of the test's machine, as its labels say it.
pub(crate) fn ours() -> Identity {
    Identity {
        name: "data".to_owned(),
        guid: GUID,
        hostid: Some(u64::from(HOSTID)),
    }
}

/// What is decided of `pool` on `machine`, of [`HOSTID`].
fn decided(machine: &Machine, pool: &Pool, until: Instant) -> Result<Decided, super::Unread> {
    let listed = listed_on(machine, pool);
    super::decided(
        machine,
        (pool, HOSTID, &listed),
        (until, &mut |_| false),
        &mut super::Noticed::default(),
    )
}

/// What the list on `machine`'s ESP gives the members of `pool`.
fn listed_on(machine: &Machine, pool: &Pool) -> Vec<super::members::Listed> {
    let text = std::fs::read_to_string(&machine.members).unwrap_or_default();
    super::members::read(&text)
        .expect("a list")
        .into_iter()
        .filter(|one| one.pool == pool.name)
        .collect()
}

/// The members of `pool` seen on `machine`, none passed.
pub(crate) fn seen(machine: &Machine, pool: &Pool) -> Result<Vec<Seen>, super::Unread> {
    let found = super::seen(machine, pool, &listed_on(machine, pool))?;
    assert_eq!(found.passed, []);
    assert_eq!(found.unlike, Vec::<String>::new());
    Ok(found.members)
}

/// A partition's GUID, stored as a GPT stores it, written as the kernel
/// says it.
fn written_guid(stored: [u8; 16]) -> String {
    let number = |bytes: &[u8]| {
        bytes
            .iter()
            .fold(0u64, |out, byte| (out << 8) | u64::from(*byte))
    };
    let reversed = |bytes: &[u8]| number(&bytes.iter().rev().copied().collect::<Vec<u8>>());
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        reversed(&stored[..4]),
        reversed(&stored[4..6]),
        reversed(&stored[6..8]),
        number(&stored[8..10]),
        number(&stored[10..])
    )
}

/// The tree `zpool create`'s command line `said` lays out, the oracle's
/// form: `mirror` or `raidz<n>` and every partition after it as one
/// device, else each partition alone.
fn laid(said: Vec<String>) -> Tree {
    let mut said = said.into_iter();
    let Some(first) = said.next() else {
        return Tree { top: Vec::new() };
    };
    let rest: Vec<String> = said.collect();
    let top = if first == "mirror" {
        vec![Top::Mirror(rest)]
    } else if let Some(parity) = first.strip_prefix("raidz") {
        vec![Top::Raidz {
            parity: parity.parse().expect("a parity"),
            members: rest,
        }]
    } else {
        std::iter::once(first)
            .chain(rest)
            .map(Top::Partition)
            .collect()
    };
    Tree { top }
}

/// What `arguments` ask on `machine`, nothing noticed, as the units'
/// words said it before the creation was an act -- the oracle's form:
/// `<pool> <disks> <layout> <carried>` the creation, its answer
/// `recorded <guid> <device>...`, `made <guid>` or `create <tree>`;
/// the same and a GUID, the GUID kept, `recorded <guid>`; and the
/// claim's question.
pub(crate) fn answered(
    arguments: &[String],
    machine: &Machine,
    until: Instant,
) -> Result<String, Unanswered> {
    let mut noticed = super::Noticed::default();
    let answered = match arguments.len() {
        4 => {
            let pool = Pool::of(arguments)?;
            super::creation(&pool, machine, (until, &mut |_| false), &mut noticed).map(|creation| {
                match creation {
                    Creation::Recorded(guid, devices) => super::recorded(guid, &devices),
                    Creation::Made(guid) => format!("made {guid}"),
                    Creation::Create(tree) => format!("create {}", tree.words().join(" ")),
                    Creation::Stopped => "stopped".to_owned(),
                }
            })
        }
        5 => {
            let pool = Pool::of(&arguments[..4])?;
            let guid = arguments[4].parse().expect("a GUID");
            super::kept(machine, &pool.name, guid).map(|()| format!("recorded {guid}"))
        }
        _ => super::answered(arguments, machine),
    };
    assert_eq!(noticed, super::Noticed::default());
    answered
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn whatever_a_disk_holds_is_read_without_a_panic(
        bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..4096),
        number in 0u32..40,
        size in 0u32..300,
    ) {
        let _ = entry(&bytes, size, number);
        let _ = content(&[(0, &bytes), (LABEL, &bytes[bytes.len() / 2..])]);
        let _ = member_of(&String::from_utf8_lossy(&bytes));
    }

    #[test]
    fn every_member_s_name_reads_back_as_its_pool_and_number(
        pool in "[a-z][a-z0-9-]{0,31}",
        number in 1u32..=64,
    ) {
        let name = member(&pool, number);
        proptest::prop_assert!(name.encode_utf16().count() <= 36);
        proptest::prop_assert_eq!(member_of(&name), Some((pool.as_str(), number)));
    }
}

#[test]
fn the_member_type_is_stored_as_a_gpt_stores_its_guid() {
    assert_eq!(
        atomos_init::esp::guid(MEMBER_TYPE),
        Some(MEMBER_TYPE_STORED)
    );
}

#[test]
fn this_machine_shows_its_disks_where_the_kernel_does() {
    let machine = Machine::this();
    assert_eq!(machine.block, Path::new("/sys/class/block"));
    assert_eq!(machine.dev, Path::new("/dev"));
}

#[test]
fn a_name_that_is_no_member_s_is_read_as_none() {
    for name in [
        "data", "data:", ":1", "data:0", "data:01", "data:x", "data:+1",
    ] {
        assert_eq!(member_of(name), None, "{name}");
    }
    assert_eq!(member_of("a:b:2"), Some(("a:b", 2)));
}

/// A GPT entry of `kind`, named `name`.
pub(crate) fn written_entry(kind: [u8; 16], name: &str) -> Vec<u8> {
    let mut entry = vec![0u8; 128];
    entry[..16].copy_from_slice(&kind);
    for (index, unit) in name.encode_utf16().enumerate() {
        entry[56 + index * 2..58 + index * 2].copy_from_slice(&unit.to_le_bytes());
    }
    entry
}

#[test]
fn an_entry_is_read_by_its_number_counted_from_one() {
    let mut entries = written_entry([1; 16], "first");
    entries.extend(vec![0u8; 128]);
    let mut third = written_entry(MEMBER_TYPE_STORED, "data:1");
    third[16..32].copy_from_slice(&[9; 16]);
    entries.extend(third);
    assert_eq!(
        entry(&entries, 128, 3),
        Some(Entry {
            kind: MEMBER_TYPE_STORED,
            partition: [9; 16],
            name: "data:1".to_owned()
        })
    );
    assert_eq!(
        entry(&entries, 128, 1).map(|entry| entry.name),
        Some("first".to_owned())
    );
    // Unused, past the end, nought, too small an entry, a name that is
    // no UTF-16.
    assert_eq!(entry(&entries, 128, 2), None);
    assert_eq!(entry(&entries, 128, 4), None);
    assert_eq!(entry(&entries, 128, 0), None);
    assert_eq!(entry(&entries, 64, 1), None);
    let mut broken = written_entry([1; 16], "");
    broken[56..58].copy_from_slice(&0xD800u16.to_le_bytes());
    assert_eq!(entry(&broken, 128, 1), None);
}

#[test]
fn the_labels_are_two_at_the_start_and_two_at_the_whole_end() {
    let mib = 1 << 20;
    assert_eq!(
        label_places(64 * mib + 1000),
        Some([0, LABEL, 64 * mib - 2 * LABEL, 64 * mib - LABEL])
    );
    assert_eq!(
        label_places(4 * LABEL),
        Some([0, LABEL, 2 * LABEL, 3 * LABEL])
    );
    assert_eq!(label_places(4 * LABEL - 1), None);
}

/// A string as XDR writes one: its length, its bytes, noughts to four.
fn xdr(text: &str) -> Vec<u8> {
    let mut out = u32::try_from(text.len())
        .expect("short")
        .to_be_bytes()
        .to_vec();
    out.extend(text.as_bytes());
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

/// One pair of a packed list, as `nvlist_pack` writes it in XDR: its
/// sizes, its name, its type, one element, and the value.
fn pair(name: &str, kind: u32, value: &[u8]) -> Vec<u8> {
    let mut body = xdr(name);
    body.extend(kind.to_be_bytes());
    body.extend(1u32.to_be_bytes());
    body.extend(value);
    let mut out = (u32::try_from(body.len()).expect("short") + 8)
        .to_be_bytes()
        .to_vec();
    out.extend(0u32.to_be_bytes());
    out.extend(body);
    out
}

/// A `uint64` pair, `DATA_TYPE_UINT64`.
fn number(name: &str, value: u64) -> Vec<u8> {
    pair(name, 8, &value.to_be_bytes())
}

/// A list of `pairs`, unique by name, closed by two noughts.
fn list(pairs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = [0u32.to_be_bytes(), 1u32.to_be_bytes()].concat();
    out.extend(pairs.concat());
    out.extend([0u8; 8]);
    out
}

/// The configuration `zpool create` writes in a member's label on the
/// test's machine: the pool `data`, active, its transaction group `txg`
/// -- nought before the first one synced it -- and the disk's own tree.
fn configuration(txg: u64) -> Vec<u8> {
    configured(&ours(), txg)
}

/// The configuration of a member of the pool `whose`, of `txg`.
fn configured(whose: &Identity, txg: u64) -> Vec<u8> {
    let tree = list(&[
        pair("type", 9, &xdr("disk")),
        number("id", 0),
        number("guid", 0x5555),
        pair("path", 9, &xdr("/dev/vdb1")),
        number("whole_disk", 0),
        number("ashift", 12),
        number("asize", 1 << 30),
        number("create_txg", 4),
    ]);
    let mut out = vec![1, 1, 0, 0];
    let mut pairs = vec![
        number("version", 5000),
        pair("name", 9, &xdr(&whose.name)),
        number("state", 0),
        number("txg", txg),
        number("pool_guid", whose.guid),
        number("errata", 0),
    ];
    if let Some(hostid) = whose.hostid {
        pairs.push(number("hostid", hostid));
        pairs.push(pair("hostname", 9, &xdr("box")));
    }
    pairs.extend([
        number("top_guid", 0x5555),
        number("guid", 0x5555),
        pair("vdev_tree", 19, &tree),
        number("create_txg", 4),
    ]);
    out.extend(list(&pairs));
    out
}

/// `block`, the block at `at` on its device, with ZFS's embedded
/// checksum at its end, written as a machine of either byte order
/// writes it.
fn embedded(block: &mut [u8], at: u64, little: bool) {
    let ordered = |word: u64| {
        if little {
            word.to_le_bytes()
        } else {
            word.to_be_bytes()
        }
    };
    let end = block.len() - 40;
    block[end..end + 8].copy_from_slice(&ordered(0x0210_da7a_b10c_7a11));
    block[end + 8..end + 16].copy_from_slice(&ordered(at));
    block[end + 16..].fill(0);
    let sum = atomos_cryptography::digest::sha256(block);
    for (index, word) in sum.as_chunks::<8>().0.iter().enumerate() {
        let from = end + 8 + index * 8;
        block[from..from + 8].copy_from_slice(&ordered(u64::from_be_bytes(*word)));
    }
}

/// The label `zpool create` writes at `at` before the pool commits --
/// `vdev_label_init`: nothing where ZFS writes nothing, its boot
/// environment noughts and checksummed, its configuration of `txg`
/// checksummed, and its ring the uberblock of no transaction group,
/// checksummed whole.
fn uncommitted(at: u64, txg: u64, little: bool) -> Vec<u8> {
    uncommitted_of(at, &configuration(txg), little)
}

/// [`uncommitted`], its configuration `written`.
fn uncommitted_of(at: u64, written: &[u8], little: bool) -> Vec<u8> {
    let ordered = |word: u64| {
        if little {
            word.to_le_bytes()
        } else {
            word.to_be_bytes()
        }
    };
    let mut label = vec![0u8; usize::try_from(LABEL).expect("a label's size")];
    let (environment, configured, ring) = (8 << 10, 16 << 10, 128 << 10);
    embedded(&mut label[environment..configured], at + 8192, little);
    label[configured..configured + written.len()].copy_from_slice(written);
    embedded(&mut label[configured..ring], at + 16384, little);
    label[ring..ring + 8].copy_from_slice(&ordered(0x00ba_b10c));
    label[ring + 8..ring + 16].copy_from_slice(&ordered(5000));
    embedded(&mut label[ring..], at + 131_072, little);
    label
}

/// The four labels of a member of `bytes` a creation cut short left,
/// each at its place: their configuration of `txg`.
pub(crate) fn cut_short(bytes: u64, txg: u64) -> Vec<(u64, Vec<u8>)> {
    cut_short_of(bytes, &ours(), txg)
}

/// [`cut_short`], of the pool `whose`.
fn cut_short_of(bytes: u64, whose: &Identity, txg: u64) -> Vec<(u64, Vec<u8>)> {
    label_places(bytes)
        .expect("room for four")
        .into_iter()
        .map(|at| (at, uncommitted_of(at, &configured(whose, txg), true)))
        .collect()
}

/// The four labels of a member of `bytes` of the pool `whose`, one of
/// them committed.
pub(crate) fn committed_of(bytes: u64, whose: &Identity) -> Vec<(u64, Vec<u8>)> {
    let mut labels = cut_short_of(bytes, whose, 4);
    let place = labels[0].0;
    synced(&mut labels[0].1, place, (4, 4), true);
    labels
}

/// The uberblock of the transaction group `txg` in the slot `slot` of
/// `label`'s ring, the label at `place`, as a pool's sync writes one: a
/// slot of 4 KiB, checksummed at its end, by a machine of either order.
fn synced(label: &mut [u8], place: u64, (slot, txg): (usize, u64), little: bool) {
    let at = (128 << 10) + slot * 4096;
    let ordered = |word: u64| {
        if little {
            word.to_le_bytes()
        } else {
            word.to_be_bytes()
        }
    };
    label[at..at + 4096].fill(0);
    label[at..at + 8].copy_from_slice(&ordered(0x00ba_b10c));
    label[at + 16..at + 24].copy_from_slice(&ordered(txg));
    embedded(&mut label[at..at + 4096], place + at as u64, little);
}

/// What `labels` hold, as the checker reads them.
fn read(labels: &[(u64, Vec<u8>)]) -> Content {
    let labels: Vec<(u64, &[u8])> = labels
        .iter()
        .map(|(at, label)| (*at, label.as_slice()))
        .collect();
    content(&labels)
}

#[test]
fn what_a_member_holds_is_told_by_its_labels_and_their_checksums() {
    let bytes = 80 * MIB;
    let nothing = vec![0u8; usize::try_from(LABEL).expect("a label's size")];
    let places = label_places(bytes).expect("room");
    let empty: Vec<(u64, Vec<u8>)> = places.iter().map(|at| (*at, nothing.clone())).collect();
    assert_eq!(read(&empty), Content::Empty);
    assert_eq!(read(&[]), Content::Empty);
    // What `zpool create` wrote, cut short before the pool committed --
    // its configuration synced once or never -- at every place or at
    // some: a creation cut short.
    let unfinished = cut_short(bytes, 4);
    assert_eq!(read(&unfinished), Content::Unfinished);
    assert_eq!(read(&cut_short(bytes, 0)), Content::Unfinished);
    let half: Vec<(u64, Vec<u8>)> = unfinished
        .iter()
        .enumerate()
        .map(|(index, (at, label))| {
            (
                *at,
                if index % 2 == 0 {
                    label.clone()
                } else {
                    nothing.clone()
                },
            )
        })
        .collect();
    assert_eq!(read(&half), Content::Unfinished);
    // Written by a machine of the other byte order, and by a ZFS that
    // left its boot environment noughts.
    let big = vec![(0, uncommitted(0, 4, false))];
    assert_eq!(read(&big), Content::Unfinished);
    let mut older = unfinished.clone();
    older[0].1[8 << 10..16 << 10].fill(0);
    assert_eq!(read(&older), Content::Unfinished);

    // A label whose magic is there and whose checksums hold, with
    // anything else in its place -- where ZFS writes nothing, or in the
    // ring past the uberblock -- is something else.
    let changed = |at: usize, byte: u8| {
        let mut labels = unfinished.clone();
        labels[1].1[at] ^= byte;
        read(&labels)
    };
    assert_eq!(changed(100, 0x53), Content::Other(None));
    assert_eq!(changed((200 << 10) + 7, 0x01), Content::Other(None));
    // A checksum that does not hold: the configuration changed, the
    // checksum itself, the boot environment, or a label moved to
    // another place than the one it was written for.
    assert_eq!(changed((16 << 10) + 40, 0x01), Content::Other(None));
    assert_eq!(changed((128 << 10) - 1, 0x80), Content::Other(None));
    assert_eq!(changed((8 << 10) + 3, 0x01), Content::Other(None));
    assert_eq!(read(&[(0, unfinished[1].1.clone())]), Content::Other(None));
    // The magic alone, data beside a label, a piece too short to hold
    // one: something else.
    let mut magic = nothing.clone();
    let end = (128 << 10) - 40;
    magic[end..end + 8].copy_from_slice(&0x0210_da7a_b10c_7a11_u64.to_le_bytes());
    assert_eq!(read(&[(0, magic)]), Content::Other(None));
    let mut beside = unfinished.clone();
    beside[3].1 = vec![0x53; 2048];
    assert_eq!(read(&beside), Content::Other(None));
    let mut short = vec![0u8; 10 << 10];
    short[9 << 10] = 1;
    assert_eq!(read(&[(0, short)]), Content::Other(None));

    // An uberblock past the first transaction group, in a label whose
    // configuration's checksum holds: a pool -- in either byte order.
    let mut committed = unfinished.clone();
    let place = committed[2].0;
    synced(&mut committed[2].1, place, (5, 5), true);
    assert_eq!(read(&committed), Content::Pool(ours()));
    let mut committed_big = uncommitted(0, 4, false);
    synced(&mut committed_big, 0, (1, 9), false);
    assert_eq!(read(&[(0, committed_big.clone())]), Content::Pool(ours()));
    // Torn -- its checksum not holding -- it committed nothing.
    committed_big[(128 << 10) + 4096 + 512] ^= 1;
    assert_eq!(read(&[(0, committed_big)]), Content::Other(None));
    // One in a place whose configuration does not hold: something
    // else, not a pool.
    let mut stray = nothing.clone();
    synced(&mut stray, 0, (3, 7), true);
    assert_eq!(read(&[(0, stray.clone())]), Content::Other(None));
    let mut stray_beside = unfinished.clone();
    stray_beside[0].1 = stray;
    assert_eq!(read(&stray_beside), Content::Other(None));
    // Two committed labels that say two pools, and one whose
    // configuration says no pool's: something else.
    let theirs = Identity {
        name: "data".to_owned(),
        guid: 7,
        hostid: None,
    };
    let mut two = committed.clone();
    two[3].1 = uncommitted_of(two[3].0, &configured(&theirs, 4), true);
    let place = two[3].0;
    synced(&mut two[3].1, place, (2, 6), true);
    assert_eq!(read(&two[3..]), Content::Pool(theirs));
    assert_eq!(read(&two), Content::Other(None));
    let mut nameless = uncommitted_of(0, &[1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0], true);
    synced(&mut nameless, 0, (2, 6), true);
    assert_eq!(read(&[(0, nameless)]), Content::Other(None));
}

/// The words a unit hands the program, owned as it reads them: shared
/// with the labels' tests, which ask the program as a unit does.
pub(crate) fn arguments(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

#[test]
fn the_pool_is_asked_about_by_name_disks_layout_and_the_disks_it_may_be_on() {
    assert_eq!(
        Pool::of(&arguments(&["data", "2", "1", "external"])),
        Ok(Pool {
            name: "data".to_owned(),
            disks: 2,
            survives: 1,
            external: true,
        })
    );
    assert_eq!(
        Pool::of(&arguments(&["data", "1", "0", "internal"]))
            .map(|pool| (pool.survives, pool.external)),
        Ok((0, false))
    );
    // Every number a layout of its disks keeps, and no other: the
    // boundaries of one less than the disks, and of three.
    for (disks, most) in [("1", 0), ("2", 1), ("3", 2), ("4", 3), ("64", 3)] {
        for survives in 0..=4u8 {
            let asked = arguments(&["data", disks, &survives.to_string(), "internal"]);
            assert_eq!(
                Pool::of(&asked).is_ok(),
                survives <= most,
                "{disks} {survives}"
            );
        }
    }
    let long = "l".repeat(33);
    for refused in [
        vec!["data", "2", "0"],
        vec!["pools", "data", "2", "0", "internal"],
        vec!["data", "two", "0", "internal"],
        vec!["data", "0", "0", "internal"],
        vec!["data", "65", "0", "internal"],
        vec!["data", "2", "raidz", "internal"],
        vec!["data", "2", "01", "internal"],
        vec!["data", "2", "+1", "internal"],
        vec!["data", "2", "mirrored", "internal"],
        vec!["data", "2", "0", "usb"],
        vec!["", "2", "0", "internal"],
        vec!["da:ta", "2", "0", "internal"],
        vec![&long, "2", "0", "internal"],
    ] {
        let asked = arguments(&refused);
        assert_eq!(Pool::of(&asked), Err(Unasked(asked.clone())), "{refused:?}");
    }
    assert!(
        Unasked(Vec::new())
            .to_string()
            .contains("`create <name> <disks> <survives> <internal|external>`")
    );
}

#[test]
fn the_arc_s_unit_writes_its_most_or_says_why_not() {
    let faked = Faked::new();
    let machine = faked.machine();
    let (asked, until) = (arguments(&["arc"]), Instant::now());
    // No share: OpenZFS's own most, said.
    let unread = atomos_error::said(&answered(&asked, &machine, until).expect_err("none"));
    let read = format!("{} could not be read", machine.arc_share.display());
    assert!(unread.starts_with(&format!("the ARC's most is OpenZFS's own: {read}")));
    std::fs::create_dir_all(machine.arc_share.parent().expect("a directory")).expect("made");
    std::fs::write(&machine.arc_share, "44\n").expect("written");
    let said = answered(&asked, &machine, until).expect("written");
    assert!(said.starts_with("the ARC holds "), "{said}");
    assert!(machine.arc_parameter.exists());
    // The word alone, as the unit says it.
    for refused in [vec!["arc", "now"], vec!["ARC"]] {
        let asked = arguments(&refused);
        assert!(
            matches!(
                answered(&asked, &machine, until),
                Err(Unanswered::Unasked(_))
            ),
            "{refused:?}"
        );
    }
}

/// The pool `data` of `disks` disks that survives `survives` of them,
/// internal: shared with the labels' tests, which create one.
pub(crate) fn pool(disks: u32, survives: u8) -> Pool {
    Pool {
        name: "data".to_owned(),
        disks,
        survives,
        external: false,
    }
}

/// The same, its members allowed on disks anybody can take out.
fn outside(disks: u32, survives: u8) -> Pool {
    Pool {
        external: true,
        ..pool(disks, survives)
    }
}

fn one(number: u32, device: &str, bytes: u64, content: Content) -> Seen {
    Seen {
        number,
        device: device.to_owned(),
        bytes,
        content,
    }
}

const GIB: u64 = 1 << 30;

#[test]
fn a_pool_is_created_only_on_every_member_empty_and_of_its_size() {
    let both = [
        one(2, "vdc1", GIB, Content::Empty),
        one(1, "vdb1", GIB + (8 << 20), Content::Empty),
    ];
    assert_eq!(
        verdict(&pool(2, 1), HOSTID, &both),
        Verdict::Create(laid(vec![
            "mirror".to_owned(),
            "/dev/vdb1".to_owned(),
            "/dev/vdc1".to_owned()
        ]))
    );
    // One there: waited for. One a pool already: made.
    assert_eq!(
        verdict(&pool(2, 1), HOSTID, &both[..1]),
        Verdict::Waiting(vec![1])
    );
    assert_eq!(
        verdict(
            &pool(2, 1),
            HOSTID,
            &[one(1, "vdb1", GIB, Content::Pool(ours())), both[0].clone()]
        ),
        Verdict::Made(GUID)
    );
    // Something else on one, two marked as one, one too small, a mirror
    // of two sizes: refused, each saying which.
    let refused = |seen: &[Seen], survives: u8| match verdict(&pool(2, survives), HOSTID, seen) {
        Verdict::Refused(why) => why,
        other => panic!("{other:?}"),
    };
    let why = refused(&[one(1, "vdb1", GIB, Content::Other(None))], 1);
    assert!(
        why.starts_with("/dev/vdb1 is marked as the member 1"),
        "{why}"
    );
    let why = refused(
        &[
            one(1, "vdb1", GIB, Content::Empty),
            one(1, "vdd1", GIB, Content::Empty),
        ],
        1,
    );
    assert!(why.starts_with("/dev/vdb1 and /dev/vdd1 are both"), "{why}");
    let why = refused(&[one(1, "vdb1", 1 << 20, Content::Empty)], 1);
    assert!(why.starts_with("/dev/vdb1 is 1048576 bytes"), "{why}");
    let apart = [
        one(1, "vdb1", GIB, Content::Empty),
        one(2, "vdc1", 2 * GIB, Content::Empty),
    ];
    assert!(refused(&apart, 1).contains("are 1073741824 to 2147483648 bytes"));
    // Surviving none, two sizes are two disks of the pool.
    assert_eq!(
        verdict(&pool(2, 0), HOSTID, &apart),
        Verdict::Create(laid(vec!["/dev/vdb1".to_owned(), "/dev/vdc1".to_owned()]))
    );
}

#[test]
fn the_members_are_laid_out_in_one_device_that_survives_what_is_asked() {
    // Each class of layout, every member in it and none a spare.
    let devices: Vec<String> = (1..=5).map(|n| format!("/dev/d{n}")).collect();
    for (members, survives, said) in [
        (1, 0, "/dev/d1"),
        (3, 0, "/dev/d1 /dev/d2 /dev/d3"),
        (2, 1, "mirror /dev/d1 /dev/d2"),
        (3, 2, "mirror /dev/d1 /dev/d2 /dev/d3"),
        (3, 1, "raidz1 /dev/d1 /dev/d2 /dev/d3"),
        (4, 2, "raidz2 /dev/d1 /dev/d2 /dev/d3 /dev/d4"),
        (5, 3, "raidz3 /dev/d1 /dev/d2 /dev/d3 /dev/d4 /dev/d5"),
    ] {
        let tree = layout(&devices[..members as usize], Layout::of(members, survives));
        assert_eq!(tree.words().join(" "), said);
        assert_eq!(laid(tree.words()), tree);
    }
}

/// A machine of the test's own: a disk `disk` with a GPT of 512-byte
/// blocks whose entries are `entries`, and a partition of it per
/// `(name, number, bytes, labels)`, its labels' places holding those.
pub(crate) struct Faked {
    directory: tempfile::TempDir,
}

impl Faked {
    /// A machine of nothing yet, in a directory of the test's own: shared
    /// with the labels' tests, which lay their members in one.
    pub(crate) fn new() -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        for place in ["sys", "dev", "etc", "efi/EFI/atomos"] {
            std::fs::create_dir_all(directory.path().join(place)).expect("made");
        }
        std::fs::write(directory.path().join("etc/hostid"), HOSTID.to_ne_bytes()).expect("written");
        std::fs::write(directory.path().join("efi/EFI/atomos/members.id"), "").expect("written");
        Self { directory }
    }

    /// The line of the list for `member` saying it is carried so: as the
    /// one who marked it saw it.
    fn carried(&self, member: &str, transport: &str) {
        let path = self.machine().members;
        let text: String = std::fs::read_to_string(&path)
            .expect("read")
            .lines()
            .map(|line| match line.strip_prefix(&format!("{member} ")) {
                Some(rest) => {
                    let guid = rest.split(' ').next().expect("a GUID");
                    format!("{member} {guid} {transport}\n")
                }
                None => format!("{line}\n"),
            })
            .collect();
        std::fs::write(path, text).expect("written");
    }

    /// `line` added to the list of members on the ESP.
    fn list(&self, line: &str) {
        let path = self.machine().members;
        let mut text = std::fs::read_to_string(&path).expect("read");
        text.push_str(line);
        text.push('\n');
        std::fs::write(path, text).expect("written");
    }

    /// The partition GUID the `index`th entry of `disk` is given.
    fn partition_guid(disk: &str, index: usize) -> [u8; 16] {
        let mut out = [0x5a; 16];
        for (at, byte) in disk.bytes().take(12).enumerate() {
            out[at] = byte;
        }
        out[15] = u8::try_from(index).expect("few");
        out
    }

    /// The machine whose places are this one's: shared with the labels'
    /// tests, which ask the program of it.
    pub(crate) fn machine(&self) -> Machine {
        Machine {
            block: self.directory.path().join("sys"),
            dev: self.directory.path().join("dev"),
            hostid: self.directory.path().join("etc/hostid"),
            record: self.directory.path().join("efi/EFI/atomos/pools.id"),
            members: self.directory.path().join("efi/EFI/atomos/members.id"),
            arc_share: self.directory.path().join("etc/atomos/zfs-arc-share"),
            arc_parameter: self.directory.path().join("zfs_arc_max"),
            run: self.directory.path().join("run"),
        }
    }

    /// What the machine keeps of the pools it created.
    fn recorded(&self) -> String {
        std::fs::read_to_string(self.machine().record).unwrap_or_default()
    }

    /// The partition `name` with `labels` written at their places.
    pub(crate) fn labelled(&self, name: &str, labels: &[(u64, Vec<u8>)]) {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(self.device(name))
            .expect("opened");
        for (at, label) in labels {
            std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(*at)).expect("sought");
            std::io::Write::write_all(&mut file, label).expect("written");
        }
    }

    /// The disk `disk` with `entries`, each a partition GUID of its own,
    /// every member it marks listed on the ESP -- but one of a member
    /// listed already -- as the build lists what it marks.
    pub(crate) fn disk(&self, disk: &str, entries: &[Vec<u8>]) {
        self.disk_under(disk, None, entries);
    }

    /// [`Faked::disk`], its device in sysfs under `above` where it hangs
    /// off one -- a port of the bus named, its subsystem that -- as the
    /// kernel nests it, and linked where the kernel lists block devices.
    fn disk_under(&self, disk: &str, above: Option<(&str, &str)>, entries: &[Vec<u8>]) {
        let listed = self.directory.path().join("sys").join(disk);
        let sys = match above {
            Some((above, bus)) => {
                let devices = self.directory.path().join("devices");
                let port = devices.join(above);
                std::fs::create_dir_all(&port).expect("made");
                let subsystem = devices.join("bus").join(bus);
                std::fs::create_dir_all(&subsystem).expect("made");
                std::os::unix::fs::symlink(&subsystem, port.join("subsystem")).expect("linked");
                let real = port.join("host6/block").join(disk);
                std::fs::create_dir_all(&real).expect("made");
                std::os::unix::fs::symlink(&real, &listed).expect("linked");
                real
            }
            None => listed,
        };
        std::fs::create_dir_all(sys.join("queue")).expect("made");
        std::fs::write(sys.join("queue/logical_block_size"), "512\n").expect("written");
        std::fs::write(sys.join("queue/physical_block_size"), "512\n").expect("written");
        let mut bytes = vec![0u8; 512];
        let mut header = vec![0u8; 512];
        header[..8].copy_from_slice(b"EFI PART");
        header[72..80].copy_from_slice(&2u64.to_le_bytes());
        header[80..84].copy_from_slice(&4u32.to_le_bytes());
        header[84..88].copy_from_slice(&128u32.to_le_bytes());
        bytes.extend(header);
        for index in 0..4 {
            let mut entry = entries
                .get(index)
                .cloned()
                .unwrap_or_else(|| vec![0u8; 128]);
            if entry[..16] != [0; 16] {
                let partition = Self::partition_guid(disk, index);
                entry[16..32].copy_from_slice(&partition);
                let name = super::entry(&entry, 128, 1).map(|one| one.name);
                let marked = name
                    .filter(|name| super::member_of(name).is_some())
                    .filter(|_| entry[..16] == MEMBER_TYPE_STORED);
                let listed = std::fs::read_to_string(self.machine().members).expect("read");
                // As the marker saw it carried: by the bus it hangs off.
                let carried = match above {
                    Some((_, "usb" | "mmc" | "thunderbolt" | "firewire" | "ieee1394")) => {
                        "external"
                    }
                    _ => "internal",
                };
                if let Some(name) = marked
                    && !listed
                        .lines()
                        .any(|line| line.starts_with(&format!("{name} ")))
                {
                    self.list(&format!("{name} {} {carried}", written_guid(partition)));
                }
            }
            bytes.extend(entry);
        }
        std::fs::write(self.directory.path().join("dev").join(disk), bytes).expect("written");
    }

    /// A partition laid on this machine, as the labels' tests lay their
    /// members: shared with them.
    pub(crate) fn partition(
        &self,
        disk: &str,
        (name, number): (&str, u32),
        bytes: u64,
        first: &[u8],
    ) {
        let sys = self.directory.path().join("sys");
        let real = std::fs::canonicalize(sys.join(disk))
            .unwrap_or_else(|_| sys.join(disk))
            .join(name);
        std::fs::create_dir_all(&real).expect("made");
        std::fs::write(real.join("partition"), format!("{number}\n")).expect("written");
        std::fs::write(real.join("size"), format!("{}\n", bytes / 512)).expect("written");
        std::os::unix::fs::symlink(&real, sys.join(name)).expect("linked");
        let device = self.directory.path().join("dev").join(name);
        std::fs::write(&device, first).expect("written");
        std::fs::OpenOptions::new()
            .write(true)
            .open(&device)
            .and_then(|file| file.set_len(bytes))
            .expect("sized");
    }

    /// Where the device `name` of this machine is: shared with the labels'
    /// tests, which read and write it.
    pub(crate) fn device(&self, name: &str) -> std::path::PathBuf {
        self.directory.path().join("dev").join(name)
    }
}

/// A mebibyte, in bytes: shared with the labels' tests, which size their
/// members by it.
pub(crate) const MIB: u64 = 1 << 20;

#[test]
fn the_members_are_the_marked_partitions_of_the_pool_and_no_other() {
    let faked = Faked::new();
    faked.disk(
        "vdb",
        &[
            written_entry([7; 16], "EFI System"),
            written_entry(MEMBER_TYPE_STORED, "data:1"),
            written_entry(MEMBER_TYPE_STORED, "cache:1"),
            written_entry([7; 16], "data:2"),
        ],
    );
    for (name, number) in [("vdb1", 1), ("vdb2", 2), ("vdb3", 3), ("vdb4", 4)] {
        faked.partition("vdb", (name, number), 80 * MIB, &[]);
    }
    // A disk with no GPT, and a partition whose disk is gone.
    faked.disk("vdc", &[]);
    std::fs::write(faked.device("vdc"), b"short").expect("written");
    faked.partition("vdc", ("vdc1", 1), 80 * MIB, &[]);
    // A disk whose second block is no GPT's header, and one whose table
    // runs past its end.
    faked.disk("vdd", &[]);
    std::fs::write(faked.device("vdd"), vec![0u8; 4096]).expect("written");
    faked.partition("vdd", ("vdd1", 1), 80 * MIB, &[]);
    faked.disk("vde", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
    let cut = std::fs::read(faked.device("vde")).expect("read")[..1100].to_vec();
    std::fs::write(faked.device("vde"), cut).expect("written");
    faked.partition("vde", ("vde1", 1), 80 * MIB, &[]);
    let found = seen(&faked.machine(), &pool(2, 1)).expect("seen");
    assert_eq!(found, [one(1, "vdb2", 80 * MIB, Content::Empty)]);
    // A machine that shows no disks shows no members.
    let nowhere = Machine {
        block: Path::new("/nonexistent/sys").to_owned(),
        dev: Path::new("/nonexistent/dev").to_owned(),
        hostid: Path::new("/nonexistent/hostid").to_owned(),
        record: Path::new("/nonexistent/pools.id").to_owned(),
        members: Path::new("/nonexistent/members.id").to_owned(),
        arc_share: Path::new("/nonexistent/zfs-arc-share").to_owned(),
        arc_parameter: Path::new("/nonexistent/zfs_arc_max").to_owned(),
        run: Path::new("/nonexistent/run").to_owned(),
    };
    assert_eq!(seen(&nowhere, &pool(1, 0)).expect("seen"), []);
}

#[test]
fn a_creation_cut_short_is_cleared_and_created_again_and_a_pool_is_made() {
    let faked = Faked::new();
    faked.disk(
        "vdb",
        &[
            written_entry(MEMBER_TYPE_STORED, "data:1"),
            written_entry(MEMBER_TYPE_STORED, "data:2"),
        ],
    );
    faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
    faked.labelled("vdb1", &cut_short(80 * MIB, 4));
    faked.partition("vdb", ("vdb2", 2), 80 * MIB, &[]);
    let past = Instant::now();
    assert_eq!(
        decided(&faked.machine(), &pool(2, 1), past).expect("decided"),
        Decided::Create(laid(vec![
            "mirror".to_owned(),
            "/dev/vdb1".to_owned(),
            "/dev/vdb2".to_owned()
        ]))
    );
    assert!(
        super::labels::tests::readied(&faked.device("vdb1")),
        "cleared and marked"
    );
    assert_eq!(
        answered(
            &arguments(&["data", "2", "1", "internal"]),
            &faked.machine(),
            past
        )
        .ok(),
        Some("create mirror /dev/vdb1 /dev/vdb2".to_owned())
    );
    // Committed once, its GUID not kept: made, never cleared, and its
    // GUID kept now -- and asked again, kept, nothing looked at.
    let committed = committed_of(80 * MIB, &ours());
    faked.labelled("vdb1", &committed);
    let asked = arguments(&["data", "2", "1", "internal"]);
    assert_eq!(
        answered(&asked, &faked.machine(), past).ok(),
        Some(format!("made {GUID}"))
    );
    assert_eq!(
        std::fs::read(faked.device("vdb1")).expect("read")[..committed[0].1.len()],
        committed[0].1[..]
    );
    assert_eq!(faked.recorded(), format!("data {GUID}\n"));
    assert_eq!(
        answered(&asked, &faked.machine(), past).ok(),
        Some(format!("recorded {GUID} /dev/vdb1 /dev/vdb2"))
    );
    // A member the kernel shows and that cannot be read: never taken as
    // one that holds nothing.
    std::fs::remove_file(faked.device("vdb1")).expect("removed");
    let why = answered(&asked, &faked.machine(), past).expect_err("unread");
    assert!(matches!(why, Unanswered::Unread { .. }), "{why:?}");
}

#[test]
fn a_stop_ends_the_wait_for_a_member_and_never_a_clearing() {
    // Member 1 carries labels a creation cut short left, member 2 is on
    // no disk: asked to stop, the wait ends at its first round, nothing
    // cleared; with both there, the question is never asked.
    let faked = Faked::new();
    let entries = [1, 2].map(|n| written_entry(MEMBER_TYPE_STORED, &format!("data:{n}")));
    faked.disk("vdb", &entries);
    faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
    let labels = cut_short(80 * MIB, 4);
    faked.labelled("vdb1", &labels);
    let pool = pool(2, 1);
    let asked = std::cell::Cell::new(0);
    let missing = std::cell::RefCell::new(Vec::new());
    let stopped = || {
        let started = Instant::now();
        let mut ask = |waited: &[u32]| {
            missing.borrow_mut().push(waited.to_vec());
            asked.replace(asked.get() + 1) < u32::MAX
        };
        let waited = (
            started + super::PATIENCE,
            &mut ask as &mut dyn FnMut(&[u32]) -> bool,
        );
        let noticed = &mut super::Noticed::default();
        let created = super::creation(&pool, &faked.machine(), waited, noticed);
        (created.expect("decided"), started.elapsed())
    };
    let (created, took) = stopped();
    assert_eq!((created, asked.take()), (Creation::Stopped, 1));
    // Handed the member waited for, which the act says at the notice
    // level.
    assert_eq!(missing.take(), [vec![2]]);
    assert_eq!(
        super::waits_for("data", &[2]),
        "the pool data waits for its member 2, which is on no disk this machine has yet: put in \
         the disk marked data:2"
    );
    assert_eq!(
        super::waits_for("data", &[3, 4]),
        "the pool data waits for its members 3, 4, which are on no disk this machine has yet: \
         put in the disk marked data:3"
    );
    assert!(took < AGAIN, "never slept a round");
    let still = std::fs::read(faked.device("vdb1")).expect("read");
    assert!(still.starts_with(&labels[0].1), "nothing cleared");
    faked.partition("vdb", ("vdb2", 2), 80 * MIB, &[]);
    let (created, _) = stopped();
    assert!(matches!(created, Creation::Create(_)), "{created:?}");
    assert_eq!(asked.get(), 0, "never asked while nothing is waited for");
    assert_eq!(missing.take(), Vec::<Vec<u32>>::new());
}

#[test]
fn a_member_with_a_signature_beside_its_labels_is_never_cleared_nor_taken() {
    let faked = Faked::new();
    faked.disk(
        "vdb",
        &[
            written_entry(MEMBER_TYPE_STORED, "data:1"),
            written_entry(MEMBER_TYPE_STORED, "data:2"),
        ],
    );
    // Cut short on both; past the last whole label of the other, an md
    // RAID member's superblock, 1.0, which is at its end.
    faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
    let first = cut_short(80 * MIB, 4);
    faked.labelled("vdb1", &first);
    let bytes = 80 * MIB + (100 << 10);
    faked.partition("vdb", ("vdb2", 2), bytes, &[]);
    let raid = cut_short(bytes, 4);
    faked.labelled("vdb2", &raid);
    let superblock = (bytes - (8 << 10)) / 4096 * 4096;
    faked.labelled("vdb2", &[(superblock, vec![0xfc, 0x4e, 0x2b, 0xa9])]);
    let found = seen(&faked.machine(), &pool(2, 0)).expect("seen");
    assert_eq!(
        found
            .iter()
            .map(|one| one.content.clone())
            .collect::<Vec<_>>(),
        [
            Content::Unfinished,
            Content::Other(Some("a Linux RAID member (md 1.0)"))
        ]
    );
    let why = answered(
        &arguments(&["data", "2", "0", "internal"]),
        &faked.machine(),
        Instant::now(),
    )
    .expect_err("refused")
    .to_string();
    assert!(
        why.starts_with(
            "/dev/vdb2 is marked as the member 2 of the pool data, and holds a Linux RAID \
             member (md 1.0), by its signature: it is never written over"
        ),
        "{why}"
    );
    // Nothing cleared on either.
    let still = std::fs::read(faked.device("vdb1")).expect("read");
    assert_eq!(still[..first[0].1.len()], first[0].1[..]);
    let still = std::fs::read(faked.device("vdb2")).expect("read");
    assert_eq!(still[..raid[0].1.len()], raid[0].1[..]);
    // The superblock gone: both cleared, and created on.
    faked.labelled("vdb2", &[(superblock, vec![0; 4])]);
    assert_eq!(
        decided(&faked.machine(), &pool(2, 0), Instant::now()).expect("decided"),
        Decided::Create(laid(vec!["/dev/vdb1".to_owned(), "/dev/vdb2".to_owned()]))
    );
    for device in ["vdb1", "vdb2"] {
        assert!(
            super::labels::tests::readied(&faked.device(device)),
            "{device}"
        );
    }
    // An empty member with a signature where no label is: something
    // else too.
    faked.labelled("vdb2", &[(superblock, vec![0xfc, 0x4e, 0x2b, 0xa9])]);
    let found = seen(&faked.machine(), &pool(2, 0)).expect("seen");
    assert_eq!(
        found[1].content,
        Content::Other(Some("a Linux RAID member (md 1.0)"))
    );
}

/// A machine whose disk `vdb` holds the member 1 of the pool `data`,
/// 80 MiB, its labels `labels`.
fn with_one_member(labels: &[(u64, Vec<u8>)]) -> Faked {
    let faked = Faked::new();
    faked.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
    faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
    faked.labelled("vdb1", labels);
    faked
}

#[test]
fn a_pool_of_another_machine_or_name_is_never_made_nor_cleared() {
    // A foreign host ID, none, another name: refused, each named, and
    // nothing kept or written.
    let foreign = [
        (
            Identity {
                hostid: Some(0x0a0b_0c0d),
                ..ours()
            },
            "holds the pool data, which the machine of the host ID 0a0b0c0d had last, not \
             this one, e5f60718: it is never imported nor written over",
        ),
        (
            Identity {
                hostid: None,
                ..ours()
            },
            "holds the pool data, which a machine without a host ID had last",
        ),
        (
            Identity {
                name: "tank".to_owned(),
                ..ours()
            },
            "holds the pool tank, which this machine had last",
        ),
    ];
    let single = arguments(&["data", "1", "0", "internal"]);
    for (whose, said) in foreign {
        let labels = committed_of(80 * MIB, &whose);
        let faked = with_one_member(&labels);
        let why = answered(&single, &faked.machine(), Instant::now())
            .expect_err("refused")
            .to_string();
        assert!(
            why.starts_with("/dev/vdb1 is marked as the member 1 of the pool data, and ")
                && why.contains(said),
            "{why}"
        );
        assert_eq!(faked.recorded(), "");
        let still = std::fs::read(faked.device("vdb1")).expect("read");
        assert_eq!(still[..labels[0].1.len()], labels[0].1[..]);
    }
    // Two members of two pools of this machine's of the name: refused.
    let faked = Faked::new();
    faked.disk(
        "vdb",
        &[
            written_entry(MEMBER_TYPE_STORED, "data:1"),
            written_entry(MEMBER_TYPE_STORED, "data:2"),
        ],
    );
    faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
    faked.partition("vdb", ("vdb2", 2), 80 * MIB, &[]);
    faked.labelled("vdb1", &committed_of(80 * MIB, &ours()));
    let again = Identity { guid: 9, ..ours() };
    faked.labelled("vdb2", &committed_of(80 * MIB, &again));
    let why = answered(
        &arguments(&["data", "2", "1", "internal"]),
        &faked.machine(),
        Instant::now(),
    )
    .expect_err("refused")
    .to_string();
    assert!(
        why.starts_with("/dev/vdb2 holds the pool data with the GUID 9, and another member"),
        "{why}"
    );
    // A machine without a host ID creates and takes nothing.
    let faked = with_one_member(&[]);
    std::fs::write(faked.machine().hostid, [0u8; 4]).expect("written");
    let why = answered(&single, &faked.machine(), Instant::now()).expect_err("no host ID");
    assert!(matches!(why, Unanswered::NoHostId { .. }), "{why:?}");
    assert!(
        why.to_string()
            .starts_with("this machine has no host ID in "),
        "{why}"
    );
}

/// A machine of eight disks, each with the member of `data` its number
/// is: on USB, an MMC card, Thunderbolt, IEEE 1394 under both its names,
/// behind a PCI port the firmware calls external, removable itself, and
/// fixed in the machine.
fn on_every_transport() -> Faked {
    let faked = Faked::new();
    let marked = |number: u32| vec![written_entry(MEMBER_TYPE_STORED, &member("data", number))];
    for (disk, number, bus) in [
        ("sda", 1, ("pci0000:00/0000:00:14.0/usb2/2-1", "usb")),
        ("mmcblk0", 2, ("mmc_host/mmc0/mmc0:0001", "mmc")),
        ("sdc", 3, ("domain0/0-0/0-1", "thunderbolt")),
        ("sdd", 4, ("fw0/fw0.0", "firewire")),
        ("sde", 5, ("fw1/fw1.0", "ieee1394")),
    ] {
        faked.disk_under(disk, Some(bus), &marked(number));
        faked.partition(disk, (&format!("{disk}p1"), 1), 80 * MIB, &[]);
    }
    // An NVMe disk behind a port the firmware calls external -- a
    // Thunderbolt tunnel's PCI device says it is removable -- and a disk
    // that is removable itself.
    faked.disk_under(
        "nvme0n1",
        Some(("pci0000:00/0000:00:1c.0", "pci")),
        &marked(6),
    );
    std::fs::write(
        faked
            .directory
            .path()
            .join("devices/pci0000:00/0000:00:1c.0/removable"),
        "removable\n",
    )
    .expect("written");
    faked.partition("nvme0n1", ("nvme0n1p1", 1), 80 * MIB, &[]);
    faked.disk("sdf", &marked(7));
    std::fs::write(faked.directory.path().join("sys/sdf/removable"), "1\n").expect("written");
    faked.partition("sdf", ("sdf1", 1), 80 * MIB, &[]);
    // Both listed as external, as whoever marked them saw them.
    faked.carried("data:6", "external");
    faked.carried("data:7", "external");
    // And one of the machine's own, whose PCI device is fixed.
    faked.disk_under("vdb", Some(("pci0000:00/0000:00:04.0", "pci")), &marked(8));
    std::fs::write(
        faked
            .directory
            .path()
            .join("devices/pci0000:00/0000:00:04.0/removable"),
        "fixed\n",
    )
    .expect("written");
    std::fs::write(faked.directory.path().join("sys/vdb/removable"), "0\n").expect("written");
    faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
    faked
}

#[test]
fn a_listed_member_on_any_transport_of_an_external_pool_is_taken_and_said() {
    // The list decides which, and the pool's configuration whether
    // external (Q-370): listed, every one, as a member of `data`, a pool
    // that says external, on a bus anybody can put a disk on, behind a
    // port the firmware calls external, removable, or fixed -- taken,
    // each, and all but the fixed one said at the notice level, by what
    // carries it.
    let faked = on_every_transport();
    let eight = outside(8, 0);
    let found = super::seen(
        &faked.machine(),
        &eight,
        &listed_on(&faked.machine(), &eight),
    )
    .expect("seen");
    let taken: Vec<(u32, &str)> = found
        .members
        .iter()
        .map(|seen| (seen.number, seen.device.as_str()))
        .collect();
    assert_eq!(
        taken,
        [
            (2, "mmcblk0p1"),
            (6, "nvme0n1p1"),
            (1, "sdap1"),
            (3, "sdcp1"),
            (4, "sddp1"),
            (5, "sdep1"),
            (7, "sdf1"),
            (8, "vdb1"),
        ]
    );
    assert_eq!(found.passed, []);
    let how: Vec<(&str, &str)> = found
        .transported
        .iter()
        .map(|one| (one.device.as_str(), one.how))
        .collect();
    assert_eq!(
        how,
        [
            ("mmcblk0p1", "its disk is an MMC or SD card"),
            (
                "nvme0n1p1",
                "its disk is behind a port the firmware says is external"
            ),
            ("sdap1", "its disk is on USB"),
            ("sdcp1", "its disk is on Thunderbolt"),
            ("sddp1", "its disk is on FireWire"),
            ("sdep1", "its disk is on FireWire"),
            ("sdf1", "its disk is removable"),
        ]
    );
    // The pool is created on all eight, and each member anybody can put
    // in said once, at the notice level.
    let mut noticed = super::Noticed::default();
    let answered = super::creation(
        &Pool::of(&arguments(&["data", "8", "0", "external"])).expect("a pool"),
        &faked.machine(),
        (Instant::now(), &mut |_| false),
        &mut noticed,
    )
    .expect("decided");
    assert!(matches!(answered, Creation::Create(_)), "{answered:?}");
    assert_eq!(noticed.passed, BTreeSet::new());
    let noticed: Vec<String> = noticed.transported.into_iter().collect();
    assert_eq!(noticed.len(), 7, "{noticed:?}");
    assert_eq!(
        noticed[2],
        "/dev/sdap1 is the member 1 of the pool data, and its disk is on USB: it is taken as \
         the list on the ESP names it"
    );
    let mut told = super::acts::Told::default();
    told.noticed(&super::Noticed {
        passed: BTreeSet::new(),
        transported: BTreeSet::from([noticed[2].clone()]),
    });
    assert_eq!(told.lines(), [(Priority::Notice, noticed[2].clone())]);
}

#[test]
fn a_partition_passed_over_is_said_by_its_device_its_number_and_why() {
    let found = super::Found {
        passed: vec![Passed {
            number: 1,
            device: "vdb1".to_owned(),
        }],
        ..super::Found::default()
    };
    assert_eq!(
        found.passed[0].said("data"),
        "/dev/vdb1 is marked as the member 1 of the pool data, and it is not on the list of \
         this machine's members on its ESP: it is never a member -- a pool is created on and \
         imported from the partitions atomos gave the machine alone, never one anybody can \
         put in"
    );
}

#[test]
fn a_member_listed_as_internal_and_found_on_usb_is_refused_and_never_read() {
    // Q-370: a GUID is in the disk's table and on the ESP for anybody
    // who holds the disk to copy -- so a member listed as fixed in the
    // machine and found on USB is a copy: the pool refused, naming both,
    // and the partition never read.
    let faked = Faked::new();
    faked.disk_under(
        "sda",
        Some(("pci0000:00/0000:00:14.0/usb2/2-1", "usb")),
        &[written_entry(MEMBER_TYPE_STORED, "data:1")],
    );
    faked.partition("sda", ("sdap1", 1), 80 * MIB, &[]);
    faked.labelled("sdap1", &committed_of(80 * MIB, &ours()));
    faked.carried("data:1", "internal");
    let found = super::seen(
        &faked.machine(),
        &outside(1, 0),
        &listed_on(&faked.machine(), &outside(1, 0)),
    )
    .expect("seen");
    assert_eq!((found.members, found.transported), (vec![], vec![]));
    assert_eq!(
        found.unlike,
        [
            "/dev/sdap1 is listed as the member 1 of the pool data on a disk internal, and is \
          found on one external: a copy of a member's GUID on another disk is no member, and \
          it is never read -- which is meant is a person's to say"
        ]
    );
    let why = answered(
        &arguments(&["data", "1", "0", "external"]),
        &faked.machine(),
        Instant::now(),
    )
    .expect_err("refused");
    assert!(matches!(why, Unanswered::Refused(_)), "{why:?}");
    assert_eq!(faked.recorded(), "");
    // And one listed as external found fixed in the machine, the same.
    let fixed = Faked::new();
    fixed.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
    fixed.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
    fixed.carried("data:1", "external");
    let why = answered(
        &arguments(&["data", "1", "0", "external"]),
        &fixed.machine(),
        Instant::now(),
    )
    .expect_err("refused")
    .to_string();
    assert!(
        why.starts_with(
            "/dev/vdb1 is listed as the member 1 of the pool data on a disk external, and \
             is found on one internal"
        ),
        "{why}"
    );
}

#[test]
fn a_member_on_usb_of_a_pool_that_does_not_say_external_is_refused_whatever_the_list_says() {
    // Q-370: the list on the ESP is anybody's who can write the ESP, and
    // says external of the stick they put in; the pool's configuration,
    // signed with the image, says whether a member may be there at all
    // -- refused, the reason named, the partition never read, at the
    // first start and at every import. Where it says external, taken.
    let faked = Faked::new();
    faked.disk_under(
        "sda",
        Some(("pci0000:00/0000:00:14.0/usb2/2-1", "usb")),
        &[written_entry(MEMBER_TYPE_STORED, "data:1")],
    );
    faked.partition("sda", ("sdap1", 1), 80 * MIB, &[]);
    assert!(
        std::fs::read_to_string(faked.machine().members)
            .expect("listed")
            .ends_with(" external\n")
    );
    let found = super::seen(
        &faked.machine(),
        &pool(1, 0),
        &listed_on(&faked.machine(), &pool(1, 0)),
    )
    .expect("seen");
    assert_eq!((found.members, found.transported), (vec![], vec![]));
    let said = "/dev/sdap1 is listed as the member 1 of the pool data, and its disk is on \
                USB: the pool's configuration, which the image carries signed, keeps its \
                members on the machine's own disks, whatever the list on the ESP says -- it \
                is never read; a pool whose disks may be ones anybody can take out says \
                external: true";
    assert_eq!(found.unlike, [said]);
    let internal = arguments(&["data", "1", "0", "internal"]);
    let why = answered(&internal, &faked.machine(), Instant::now()).expect_err("refused");
    assert_eq!(why.to_string(), said);
    assert_eq!(faked.recorded(), "");
    let mut journal = Vec::new();
    let (_, code) = crate::acts::told(Err(why), &mut journal);
    let error = String::from_utf8_lossy(&journal).into_owned();
    assert_eq!((error, code), (format!("<3>atomos-pools: {said}\n"), 1));
    // Created already, by an image that said external: imported by none
    // that does not.
    std::fs::write(faked.machine().record, "data 17\n").expect("written");
    for asked in [internal, arguments(&["recorded", "data", "internal"])] {
        let why = answered(&asked, &faked.machine(), Instant::now()).expect_err("refused");
        assert_eq!(why.to_string(), said);
    }
    // Said external, the same member is the pool's.
    assert_eq!(
        answered(
            &arguments(&["recorded", "data", "external"]),
            &faked.machine(),
            Instant::now()
        )
        .ok(),
        Some("recorded 17 /dev/sdap1".to_owned())
    );
    std::fs::write(faked.machine().record, "").expect("written");
    let mut noticed = super::Noticed::default();
    let created = super::creation(
        &Pool::of(&arguments(&["data", "1", "0", "external"])).expect("a pool"),
        &faked.machine(),
        (Instant::now(), &mut |_| false),
        &mut noticed,
    )
    .expect("decided");
    assert!(matches!(created, Creation::Create(_)), "{created:?}");
    assert_eq!(noticed.transported.len(), 1, "{noticed:?}");
}

#[test]
fn a_listed_guid_on_two_partitions_is_a_copy_and_neither_is_created_nor_imported() {
    // One of them is a clone: named, both, never picked between -- at the
    // first start, and at the import of a pool created already.
    let faked = Faked::new();
    faked.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
    faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
    faked.disk("vdc", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
    faked.partition("vdc", ("vdc1", 1), 80 * MIB, &[]);
    // The second disk's table, the first's GUID: a copy of it.
    let mut copy = std::fs::read(faked.device("vdb")).expect("read");
    copy.truncate(1024 + 128);
    let mut table = std::fs::read(faked.device("vdc")).expect("read");
    table[1024..1024 + 128].copy_from_slice(&copy[1024..1024 + 128]);
    std::fs::write(faked.device("vdc"), table).expect("written");
    let said = "the GUID listed for the member 1 of the pool data is on /dev/vdb1 and \
                /dev/vdc1: one of them is a copy, and the pool is neither created nor \
                imported on either -- which is the machine's is a person's to say";
    let single = arguments(&["data", "1", "0", "internal"]);
    let why = answered(&single, &faked.machine(), Instant::now()).expect_err("refused");
    assert_eq!(why.to_string(), said);
    assert_eq!(faked.recorded(), "");
    std::fs::write(faked.machine().record, "data 17\n").expect("written");
    for asked in [single, arguments(&["recorded", "data", "internal"])] {
        let why = answered(&asked, &faked.machine(), Instant::now()).expect_err("refused");
        assert_eq!(why.to_string(), said);
    }
    // The copy gone, the pool kept is imported again, from its member
    // alone.
    std::fs::remove_file(faked.directory.path().join("sys/vdc1")).expect("removed");
    assert_eq!(
        answered(
            &arguments(&["recorded", "data", "internal"]),
            &faked.machine(),
            Instant::now()
        )
        .ok(),
        Some("recorded 17 /dev/vdb1".to_owned())
    );
}

#[test]
fn a_partition_beside_the_members_that_carries_the_pool_is_never_imported_beside_them() {
    // ZFS, looking at every device, would take into the pool any that
    // carries its labels: a member copied onto a stick under another
    // partition GUID, or onto a whole disk with no table. The import
    // names the members alone, and is refused while such a copy is there.
    let faked = with_one_member(&committed_of(80 * MIB, &ours()));
    std::fs::write(faked.machine().record, format!("data {GUID}\n")).expect("written");
    let import = arguments(&["recorded", "data", "internal"]);
    let asked = |faked: &Faked| answered(&import, &faked.machine(), Instant::now());
    assert_eq!(
        asked(&faked).ok(),
        Some(format!("recorded {GUID} /dev/vdb1"))
    );
    // Another pool's labels, an empty drive, a partition too small for
    // any: none of them the pool's.
    faked.disk("vdc", &[written_entry([7; 16], "other")]);
    faked.partition("vdc", ("vdc1", 1), 80 * MIB, &[]);
    faked.labelled(
        "vdc1",
        &committed_of(
            80 * MIB,
            &Identity {
                guid: GUID + 1,
                ..ours()
            },
        ),
    );
    // Too small to hold the four labels at all.
    faked.partition("vdc", ("vdc2", 2), MIB / 2, &[]);
    let empty = faked.directory.path().join("sys/sr0");
    std::fs::create_dir_all(&empty).expect("made");
    std::fs::write(empty.join("size"), "0\n").expect("written");
    assert_eq!(
        asked(&faked).ok(),
        Some(format!("recorded {GUID} /dev/vdb1"))
    );
    // The pool's own labels on a partition that is no member.
    faked.disk("sdx", &[written_entry([7; 16], "stick")]);
    faked.partition("sdx", ("sdx1", 1), 80 * MIB, &[]);
    faked.labelled("sdx1", &committed_of(80 * MIB, &ours()));
    let why = asked(&faked).expect_err("refused");
    assert_eq!(
        why.to_string(),
        format!(
            "/dev/sdx1 carries the labels of the pool data, {GUID}, and is none of its \
             members: a copy of one, which ZFS would take into the pool -- the pool is not \
             imported while it is there, and which is the machine's is a person's to say"
        )
    );
    // And on a whole disk with no partition.
    std::fs::remove_file(faked.directory.path().join("sys/sdx1")).expect("removed");
    std::fs::remove_dir_all(faked.directory.path().join("sys/sdx")).expect("removed");
    let whole = faked.directory.path().join("sys/sdy");
    std::fs::create_dir_all(&whole).expect("made");
    std::fs::write(whole.join("size"), format!("{}\n", 80 * MIB / 512)).expect("written");
    std::fs::File::create(faked.device("sdy"))
        .and_then(|file| file.set_len(80 * MIB))
        .expect("sized");
    faked.labelled("sdy", &committed_of(80 * MIB, &ours()));
    let why = asked(&faked).expect_err("refused").to_string();
    assert!(
        why.starts_with("/dev/sdy carries the labels of the pool data"),
        "{why}"
    );
    // One the unit may not open is one ZFS in it cannot open either:
    // passed.
    std::fs::set_permissions(
        faked.device("sdy"),
        std::os::unix::fs::PermissionsExt::from_mode(0o000),
    )
    .expect("closed");
    if std::fs::File::open(faked.device("sdy")).is_err() {
        assert_eq!(
            asked(&faked).ok(),
            Some(format!("recorded {GUID} /dev/vdb1"))
        );
    }
    // One that cannot be read is never taken for one that holds nothing.
    std::fs::remove_file(faked.device("sdy")).expect("removed");
    let why = asked(&faked).expect_err("unread");
    assert!(matches!(why, Unanswered::Unread { .. }), "{why:?}");
    std::fs::remove_dir_all(&whole).expect("removed");
    assert_eq!(
        asked(&faked).ok(),
        Some(format!("recorded {GUID} /dev/vdb1"))
    );
    // A disk whose logical block sysfs does not say, or says as no
    // number: its table is never read at a guessed 512.
    let sectors = faked
        .directory
        .path()
        .join("sys/vdb/queue/logical_block_size");
    std::fs::remove_file(&sectors).expect("removed");
    let why = asked(&faked).expect_err("unread");
    let said = atomos_error::said(&why);
    assert!(
        matches!(&why, Unanswered::Unread { .. })
            && said.contains("sys/vdb/queue/logical_block_size: No such file or directory"),
        "{said}"
    );
    std::fs::write(&sectors, "many\n").expect("written");
    let said = atomos_error::said(&asked(&faked).expect_err("unread"));
    assert!(
        said.ends_with("sys/vdb/queue/logical_block_size: \"many\" is no number of bytes"),
        "{said}"
    );
    std::fs::write(&sectors, "512\n").expect("written");
    assert_eq!(
        asked(&faked).ok(),
        Some(format!("recorded {GUID} /dev/vdb1"))
    );
    // A machine that shows no disks: no member to take the pool from,
    // and none looked for anywhere else.
    std::fs::remove_dir_all(faked.directory.path().join("sys")).expect("removed");
    assert_eq!(asked(&faked).ok(), Some(format!("recorded {GUID}")));
}

#[test]
fn a_list_without_the_transport_creates_and_imports_nothing() {
    let faked = Faked::new();
    faked.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
    faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
    let line = format!("data:1 {}", written_guid(Faked::partition_guid("vdb", 0)));
    std::fs::write(faked.machine().members, format!("{line}\n")).expect("written");
    let why = answered(
        &arguments(&["data", "1", "0", "internal"]),
        &faked.machine(),
        Instant::now(),
    )
    .expect_err("old");
    assert!(
        matches!(
            &why,
            Unanswered::ListMalformed {
                source: super::members::Malformed::Line(old),
                ..
            } if *old == line
        ),
        "{why:?}"
    );
    std::fs::write(faked.machine().record, "data 17\n").expect("written");
    let why = answered(
        &arguments(&["recorded", "data", "internal"]),
        &faked.machine(),
        Instant::now(),
    )
    .expect_err("old");
    assert!(matches!(why, Unanswered::ListMalformed { .. }), "{why:?}");
}

#[test]
fn a_marked_partition_not_listed_is_passed_over_and_a_listed_one_unlike_its_line_refused() {
    // Marked as the member 1 of `data`, and not listed: passed over,
    // never read -- its labels a pool of this machine's, and still no
    // member.
    let faked = Faked::new();
    faked.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
    faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
    faked.labelled("vdb1", &committed_of(80 * MIB, &ours()));
    std::fs::write(faked.machine().members, "").expect("emptied");
    let one_disk = pool(1, 0);
    let found = super::seen(&faked.machine(), &one_disk, &[]).expect("seen");
    assert_eq!(found.members, []);
    assert_eq!(
        found.passed,
        [Passed {
            number: 1,
            device: "vdb1".to_owned(),
        }]
    );
    // Listed under another number than it is marked as, or of another
    // type: refused, naming it, nothing read or written.
    let partition = Faked::partition_guid("vdb", 0);
    let listed = super::members::Listed {
        pool: "data".to_owned(),
        number: 2,
        partition,
        transport: super::members::Transport::Internal,
    };
    let found = super::seen(&faked.machine(), &pool(2, 0), &[listed]).expect("seen");
    assert_eq!(found.members, []);
    assert!(
        found.unlike[0].starts_with(
            "/dev/vdb1 is listed as the member 2 of the pool data, and its table says it is \
             of atomos's member type, named \"data:1\""
        ),
        "{:?}",
        found.unlike
    );
    let other = Faked::new();
    other.disk("vdb", &[written_entry([7; 16], "data:1")]);
    other.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
    other.list(&format!("data:1 {} internal", written_guid(partition)));
    let why = answered(
        &arguments(&["data", "1", "0", "internal"]),
        &other.machine(),
        Instant::now(),
    )
    .expect_err("refused")
    .to_string();
    assert!(
        why.starts_with(
            "/dev/vdb1 is listed as the member 1 of the pool data, and its table says it is \
             of another type, named \"data:1\": a member is of atomos's member type and named \
             data:1"
        ),
        "{why}"
    );
    assert_eq!(other.recorded(), "");
    // A list that names no member of a number the pool has: refused at
    // once.
    let why = answered(
        &arguments(&["data", "2", "0", "internal"]),
        &other.machine(),
        Instant::now(),
    )
    .expect_err("refused")
    .to_string();
    assert!(
        why.starts_with("the list of this machine's members on its ESP names no data:2"),
        "{why}"
    );
    // No list: nothing created.
    std::fs::remove_file(other.machine().members).expect("removed");
    let why = answered(
        &arguments(&["data", "1", "0", "internal"]),
        &other.machine(),
        Instant::now(),
    )
    .expect_err("no list");
    assert!(matches!(why, Unanswered::NoList { .. }), "{why:?}");
    assert!(
        why.to_string()
            .contains("is not there: the machine was not given the list"),
        "{why}"
    );
    // A list that is not one, or cannot be read.
    std::fs::write(other.machine().members, "nonsense\n").expect("written");
    let why = answered(
        &arguments(&["data", "1", "0", "internal"]),
        &other.machine(),
        Instant::now(),
    )
    .expect_err("unreadable");
    assert!(
        atomos_error::said(&why).ends_with(
            "lists no members a pool is created on: \"nonsense\" is no member, its \
             partition's GUID and what carries its disk, listed once"
        ),
        "{}",
        atomos_error::said(&why)
    );
    std::fs::remove_file(other.machine().members).expect("removed");
    std::fs::create_dir(other.machine().members).expect("made");
    let why = answered(
        &arguments(&["data", "1", "0", "internal"]),
        &other.machine(),
        Instant::now(),
    )
    .expect_err("unread");
    assert!(matches!(why, Unanswered::ListUnread { .. }), "{why:?}");
}

#[test]
fn a_pool_s_guid_is_kept_once_created_and_said_to_its_import() {
    let faked = with_one_member(&[]);
    let machine = faked.machine();
    // Asked by the import before it was ever created: none imported.
    let why = answered(
        &arguments(&["recorded", "data", "internal"]),
        &machine,
        Instant::now(),
    )
    .expect_err("never created");
    assert!(
        why.to_string()
            .starts_with("the pool data is not among the pools this machine created, in "),
        "{why}"
    );
    let single = arguments(&["data", "1", "0", "internal"]);
    assert_eq!(
        answered(&single, &machine, Instant::now()).ok(),
        Some("create /dev/vdb1".to_owned())
    );
    // Created: its GUID kept, and said to the import.
    let created = arguments(&["data", "1", "0", "internal", "17"]);
    assert_eq!(
        answered(&created, &machine, Instant::now()).ok(),
        Some("recorded 17".to_owned())
    );
    assert_eq!(faked.recorded(), "data 17\n");
    // Said to the import with the one device it is taken from.
    assert_eq!(
        answered(
            &arguments(&["recorded", "data", "internal"]),
            &machine,
            Instant::now()
        )
        .ok(),
        Some("recorded 17 /dev/vdb1".to_owned())
    );
    // Kept, it is never created again, whatever its member holds now --
    // nothing, or no member at all.
    assert_eq!(
        answered(&single, &machine, Instant::now()).ok(),
        Some("recorded 17 /dev/vdb1".to_owned())
    );
    std::fs::remove_file(faked.device("vdb")).expect("removed");
    // A disk the kernel shows and that cannot be read: not imported,
    // as no copy of a member can be ruled out on it.
    let why = answered(
        &arguments(&["recorded", "data", "internal"]),
        &machine,
        Instant::now(),
    )
    .expect_err("unread");
    assert!(matches!(why, Unanswered::Unread { .. }), "{why:?}");
    std::fs::remove_file(faked.directory.path().join("sys/vdb1")).expect("removed");
    std::fs::remove_dir_all(faked.directory.path().join("sys/vdb")).expect("removed");
    assert_eq!(
        answered(&single, &machine, Instant::now()).ok(),
        Some("recorded 17".to_owned())
    );
    // Never kept over with another GUID.
    let why = answered(
        &arguments(&["data", "1", "0", "internal", "18"]),
        &machine,
        Instant::now(),
    )
    .expect_err("kept already");
    assert!(matches!(why, Unanswered::Unrecorded(_)), "{why:?}");
    // Without the ESP, nothing is created, kept or said.
    std::fs::remove_dir_all(faked.directory.path().join("efi")).expect("removed");
    for asked in [
        &single,
        &created,
        &arguments(&["recorded", "data", "internal"]),
    ] {
        let why = answered(asked, &machine, Instant::now()).expect_err("no ESP");
        assert!(
            atomos_error::said(&why).contains("so the ESP the machine booted from is not at /efi"),
            "{why}"
        );
    }
}

#[test]
fn a_member_missing_past_the_patience_or_unreadable_is_refused_loudly() {
    // Listed, the first and the third on no disk the machine has.
    let faked = Faked::new();
    faked.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:2")]);
    faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
    faked.list(&format!("data:1 {} internal", written_guid([1; 16])));
    faked.list(&format!("data:3 {} internal", written_guid([3; 16])));
    let asked = arguments(&["data", "3", "2", "internal"]);
    let why = answered(&asked, &faked.machine(), Instant::now())
        .expect_err("missing")
        .to_string();
    assert!(
        why.starts_with("the member 1, 3 of the pool data is on no disk")
            && why.ends_with("put in the disk marked data:1"),
        "{why}"
    );
    // Looked for again until the patience is past.
    let started = Instant::now();
    assert!(answered(&asked, &faked.machine(), started + AGAIN).is_err());
    assert!(started.elapsed() >= AGAIN);
    // Arguments that ask about no pool, a refusal, and a disk that is
    // not there to read.
    let unasked = answered(&arguments(&["pools", "data"]), &faked.machine(), started)
        .expect_err("no pool asked about");
    assert!(
        unasked
            .to_string()
            .starts_with("asked [\"pools\", \"data\"]"),
        "{}",
        atomos_error::said(&unasked)
    );
    let small = Faked::new();
    small.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
    small.partition("vdb", ("vdb1", 1), MIB / 2, &[]);
    let why = answered(
        &arguments(&["data", "1", "0", "internal"]),
        &small.machine(),
        started,
    )
    .expect_err("too small")
    .to_string();
    assert!(why.contains("is 524288 bytes"), "{why}");
    std::fs::remove_file(faked.device("vdb")).expect("removed");
    let why = answered(&asked, &faked.machine(), started).expect_err("unread");
    assert!(matches!(why, super::Unanswered::Unread { .. }), "{why:?}");
    let said = atomos_error::said(&why);
    assert!(
        said.starts_with("the disks of the pool data could not be read: "),
        "{said}"
    );
}

/// Verifies: D-20261225-0413-3, REQ-VAULT-343. Technique: state transition
/// over the imports of one boot -- the first and each run again, whatever
/// becomes of it -- crossed with the pool created by this kernel or loaded
/// from its disks, and an import directory that cannot be written. Oracle:
/// specification (decision 0033 as amended 2026-12-27, the coordinator's
/// ruling of 2026-12-27: the mark is laid by the boot's first import of a
/// pool this kernel created alone, and never again within the boot).
#[test]
fn the_mark_of_a_pool_created_at_this_start_is_laid_by_the_boot_s_first_import_alone() {
    let faked = Faked::new();
    let machine = faked.machine();
    let directory = machine.run.join(super::import_directory("data"));
    let mark = machine.run.join(super::created_mark("data"));
    assert_eq!(
        mark.parent(),
        Some(directory.as_path()),
        "the mark is in the import's own directory"
    );
    // No directory: not the first -- nothing is taken for created that is
    // not known to be -- said as an error.
    assert!(super::first_import(&machine, "data").is_err());
    std::fs::create_dir_all(&directory).expect("made");
    // The boot's first import of a pool this kernel created lays it, once
    // it is imported.
    assert!(super::first_import(&machine, "data").expect("looked"));
    assert!(super::created_marked(&machine, "data", false).expect("marked"));
    assert!(mark.is_file());
    assert_eq!(std::fs::read(&mark).expect("read"), b"");
    // Run again within the boot -- the pool still held, never loaded --:
    // taken away as it begins, whether or not it gets as far as the mark,
    // and never laid again, however often it runs.
    for _ in 0..2 {
        assert!(!super::first_import(&machine, "data").expect("looked"));
        assert!(!mark.exists());
    }
    // A boot whose first import loaded the pool from its disks: none.
    std::fs::remove_dir_all(&directory).expect("removed");
    std::fs::create_dir_all(&directory).expect("made");
    assert!(super::first_import(&machine, "data").expect("looked"));
    assert!(!super::created_marked(&machine, "data", true).expect("looked"));
    assert!(!mark.exists());
    // Nor where it ended before the mark, and one after it found the pool
    // its kernel created: that one is not the first.
    std::fs::remove_dir_all(&directory).expect("removed");
    std::fs::create_dir_all(&directory).expect("made");
    assert!(super::first_import(&machine, "data").expect("looked"));
    assert!(!super::first_import(&machine, "data").expect("looked"));
    assert!(!mark.exists());
    // Another pool's mark is its own.
    let other = machine.run.join(super::import_directory("srv"));
    std::fs::create_dir_all(&other).expect("made");
    assert!(super::first_import(&machine, "srv").expect("looked"));
    assert!(super::created_marked(&machine, "srv", false).expect("marked"));
    assert!(!mark.exists());
}
