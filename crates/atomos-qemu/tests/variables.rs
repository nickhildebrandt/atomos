// SPDX-License-Identifier: Apache-2.0

//! OVMF's variable store, read and written as edk2 lays it out: stores this
//! file lays out byte by byte itself, every way one can be wrong, Debian's
//! own stores as its `ovmf` ships them, and the snakeoil store edk2 itself
//! enrolled, which a store atomos enrols holds to variable by variable.

use atomos_qemu::variables::{
    AUTHENTICATED_KEYS, BOOT, CERTIFICATE_X509, CUSTOM_MODE_ENABLE, Enrolment, Error,
    GLOBAL_VARIABLE, Guid, IMAGE_SECURITY_DATABASE, OWNER, SECURE_BOOT_ENABLE_DISABLE, SETTING,
    SecureBoot, State, enrolled, read,
};
use proptest::prelude::*;

/// Where a store laid out here starts its variables: a volume header of 56
/// bytes with one block and the map's end, then the store's own 28.
const FIRST: usize = 100;

/// What follows a store laid out here: as a fault-tolerant write's working
/// block does, some bytes that are not erased flash.
const REST: [u8; 8] = [0x2b, 0x29, 0x58, 0x9e, 0xff, 0xff, 0x00, 0x01];

/// A variable as the store lays it out: its header, its name in UTF-16 with
/// the nought, its data, and erased flash up to four bytes.
struct Laid<'a> {
    name: &'a [u16],
    vendor: [u8; 16],
    attributes: u32,
    state: u8,
    count: u64,
    timestamp: [u8; 16],
    key_index: u32,
    data: &'a [u8],
}

impl Laid<'_> {
    fn bytes(&self) -> Vec<u8> {
        let mut bytes = vec![0xaa, 0x55, self.state, 0];
        bytes.extend(self.attributes.to_le_bytes());
        bytes.extend(self.count.to_le_bytes());
        bytes.extend(self.timestamp);
        bytes.extend(self.key_index.to_le_bytes());
        bytes.extend(
            u32::try_from(self.name.len() * 2)
                .expect("small")
                .to_le_bytes(),
        );
        bytes.extend(u32::try_from(self.data.len()).expect("small").to_le_bytes());
        bytes.extend(self.vendor);
        bytes.extend(self.name.iter().flat_map(|unit| unit.to_le_bytes()));
        bytes.extend(self.data);
        while bytes.len() % 4 != 0 {
            bytes.push(0xff);
        }
        bytes
    }
}

/// A name, in UTF-16 with its nought.
fn utf16(name: &str) -> Vec<u16> {
    name.encode_utf16().chain([0]).collect()
}

/// A variable called `name` of `vendor`, in `state`, holding `data`.
fn laid<'a>(name: &'a [u16], vendor: Guid, state: u8, data: &'a [u8]) -> Laid<'a> {
    Laid {
        name,
        vendor: vendor.bytes(),
        attributes: 0x07,
        state,
        count: 0,
        timestamp: [0; 16],
        key_index: 0,
        data,
    }
}

/// A volume as edk2 lays one out, its store `size` bytes with its header,
/// holding `variables` laid end to end, erased flash after them, and
/// [`REST`] after the store.
fn volume(size: usize, variables: &[u8]) -> Vec<u8> {
    let total = 72 + size + REST.len();
    let mut volume = vec![0; 16];
    // EFI_SYSTEM_NV_DATA_FV_GUID, fff12b8d-7696-4c8b-a985-2747075b4f50.
    volume.extend(
        Guid::new(
            0xfff1_2b8d,
            0x7696,
            0x4c8b,
            [0xa9, 0x85, 0x27, 0x47, 0x07, 0x5b, 0x4f, 0x50],
        )
        .bytes(),
    );
    volume.extend((total as u64).to_le_bytes());
    volume.extend(b"_FVH");
    volume.extend(0x0004_feff_u32.to_le_bytes());
    volume.extend(72_u16.to_le_bytes());
    volume.extend([0, 0, 0, 0, 0, 2]);
    volume.extend(1_u32.to_le_bytes());
    volume.extend(u32::try_from(total).expect("small").to_le_bytes());
    volume.extend([0; 8]);
    checksummed(&mut volume);
    // gEfiAuthenticatedVariableGuid, aaf32c78-947b-439a-a180-2e144ec37792.
    volume.extend(
        Guid::new(
            0xaaf3_2c78,
            0x947b,
            0x439a,
            [0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92],
        )
        .bytes(),
    );
    volume.extend(u32::try_from(size).expect("small").to_le_bytes());
    volume.extend([0x5a, 0xfe, 0, 0, 0, 0, 0, 0]);
    volume.extend(variables);
    volume.resize(72 + size, 0xff);
    volume.extend(REST);
    volume
}

/// The volume header's checksum, made to hold over its first 72 bytes.
fn checksummed(volume: &mut [u8]) {
    volume[50..52].copy_from_slice(&[0, 0]);
    let sum = volume[..72].chunks(2).fold(0_u16, |sum, word| {
        sum.wrapping_add(u16::from_le_bytes([word[0], word[1]]))
    });
    volume[50..52].copy_from_slice(&0_u16.wrapping_sub(sum).to_le_bytes());
}

/// A certificate's stand-in: the store holds bytes, whatever they are.
const CERTIFICATE: &[u8] = b"0\x82\x01\x0aa certificate in DER, as far as the store is concerned";

/// The stand-ins of a platform key's and a key exchange key's certificates,
/// each another key's than [`CERTIFICATE`]'s.
const PLATFORM: &[u8] = b"0\x82\x01\x0aa platform key's certificate";
const KEY_EXCHANGE: &[u8] = b"0\x82\x01\x0aa key exchange key's certificate";

/// An enrolment of [`PLATFORM`], [`KEY_EXCHANGE`] and `allowed` in db.
fn enrolment<'a>(allowed: &'a [&'a [u8]]) -> Enrolment<'a> {
    Enrolment {
        pk: PLATFORM,
        kek: KEY_EXCHANGE,
        db: allowed,
    }
}

/// The signature list edk2 holds `certificate` in, owned by `owner`.
fn listed(certificate: &[u8], owner: Guid) -> Vec<u8> {
    let mut list = CERTIFICATE_X509.bytes().to_vec();
    list.extend(
        u32::try_from(44 + certificate.len())
            .expect("small")
            .to_le_bytes(),
    );
    list.extend(0_u32.to_le_bytes());
    list.extend(
        u32::try_from(16 + certificate.len())
            .expect("small")
            .to_le_bytes(),
    );
    list.extend(owner.bytes());
    list.extend(certificate);
    list
}

#[test]
fn a_guid_is_laid_down_with_its_first_three_groups_little_endian() {
    assert_eq!(
        GLOBAL_VARIABLE.bytes(),
        [
            0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03,
            0x2b, 0x8c
        ]
    );
}

#[test]
fn an_empty_store_reads_and_writes_back_byte_for_byte() {
    let blank = volume(4096, &[]);
    let store = read(&blank).expect("a store");
    assert_eq!(
        store.variables(),
        &[] as &[atomos_qemu::variables::Variable]
    );
    assert_eq!(store.bytes(), blank);
}

#[test]
fn a_store_with_variables_in_every_state_reads_back_whole() {
    let (boot, order, gone) = (utf16("Boot0000"), utf16("BootOrder"), utf16("Gone"));
    let mut variables = Vec::new();
    let mut replacing = laid(&order, GLOBAL_VARIABLE, 0x3e, &[0, 0]);
    replacing.attributes = 0x27;
    replacing.count = 7;
    replacing.timestamp = [0xea, 0x07, 1, 4, 18, 19, 29, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    replacing.key_index = 3;
    for variable in [
        laid(&boot, GLOBAL_VARIABLE, 0x7f, &[1, 2, 3]),
        replacing,
        laid(&order, GLOBAL_VARIABLE, 0x3c, &[1, 0, 2, 0, 3]),
        laid(&gone, GLOBAL_VARIABLE, 0x3d, &[]),
        laid(&boot, GLOBAL_VARIABLE, 0x3f, &[9]),
    ] {
        variables.extend(variable.bytes());
    }
    let input = volume(1024, &variables);
    let store = read(&input).expect("a store");
    let states: Vec<State> = store
        .variables()
        .iter()
        .map(|variable| variable.state)
        .collect();
    assert_eq!(
        states,
        [
            State::Unfinished,
            State::Replacing,
            State::Replaced,
            State::Deleted,
            State::Added
        ]
    );
    let second = &store.variables()[1];
    assert_eq!(
        (second.name.as_str(), second.vendor, second.attributes),
        ("BootOrder", GLOBAL_VARIABLE, 0x27)
    );
    assert_eq!(
        (
            second.count,
            second.timestamp[..7].to_vec(),
            second.key_index
        ),
        (7, vec![0xea, 0x07, 1, 4, 18, 19, 29], 3)
    );
    assert_eq!(second.data, [0, 0]);
    // What the firmware reads: the copy added, else the one being
    // replaced; nothing for a name it does not hold or another vendor's.
    assert_eq!(
        store.find("Boot0000", GLOBAL_VARIABLE).expect("added").data,
        [9]
    );
    assert_eq!(
        store
            .find("BootOrder", GLOBAL_VARIABLE)
            .expect("replacing")
            .data,
        [0, 0]
    );
    assert!(store.find("Gone", GLOBAL_VARIABLE).is_none());
    assert!(store.find("Boot0000", IMAGE_SECURITY_DATABASE).is_none());
    assert_eq!(store.bytes(), input);
}

#[test]
fn enrolling_writes_three_keys_apart_into_pk_kek_and_db_and_turns_secure_boot_on() {
    // Requirement: crypto-policy section 3.6, "PK, KEK and db separate"
    // (roadmap M4.26). Technique: partition of the three variables by the
    // certificate each is given. Oracle: UEFI 2.11 section 32.3 (PK and KEK
    // one signature list of one certificate; db a list per certificate it
    // allows) and edk2's store layout.
    let blank = volume(4096, &[]);
    let written = enrolled(&blank, &enrolment(&[CERTIFICATE])).expect("room for it");
    assert_eq!(written.len(), blank.len());
    // The volume around the store, and what follows it, as they were.
    assert_eq!(written[..FIRST], blank[..FIRST]);
    assert_eq!(written[written.len() - REST.len()..], REST);
    let store = read(&written).expect("what was written reads");
    for (name, vendor, certificate) in [
        ("PK", GLOBAL_VARIABLE, PLATFORM),
        ("KEK", GLOBAL_VARIABLE, KEY_EXCHANGE),
        ("db", IMAGE_SECURITY_DATABASE, CERTIFICATE),
    ] {
        let variable = store.find(name, vendor).expect(name);
        assert_eq!(variable.data, listed(certificate, OWNER), "{name}");
        assert_eq!(variable.attributes, AUTHENTICATED_KEYS, "{name}");
        assert_eq!(variable.timestamp, [0; 16], "{name}: unstamped");
        assert_eq!(
            (variable.count, variable.key_index),
            (0, 0),
            "{name}: no count, no key"
        );
    }
    let enabled = store
        .find("SecureBootEnable", SECURE_BOOT_ENABLE_DISABLE)
        .expect("SecureBootEnable");
    assert_eq!(
        (enabled.attributes, enabled.data.as_slice()),
        (SETTING, [1].as_slice())
    );
    let custom = store
        .find("CustomMode", CUSTOM_MODE_ENABLE)
        .expect("CustomMode");
    assert_eq!(
        (custom.attributes, custom.data.as_slice()),
        (SETTING, [0].as_slice())
    );
    assert_eq!(store.variables().len(), 5);
    // The same certificates, the same bytes.
    assert_eq!(
        enrolled(&blank, &enrolment(&[CERTIFICATE])).expect("again"),
        written
    );
    // And several certificates in db, a list each, in their order; PK and
    // KEK as they were.
    let several =
        enrolled(&blank, &enrolment(&[CERTIFICATE, b"a second", b"a third"])).expect("room");
    let store = read(&several).expect("what was written reads");
    assert_eq!(
        store.find("db", IMAGE_SECURITY_DATABASE).expect("db").data,
        [
            listed(CERTIFICATE, OWNER),
            listed(b"a second", OWNER),
            listed(b"a third", OWNER)
        ]
        .concat()
    );
    for (name, certificate) in [("PK", PLATFORM), ("KEK", KEY_EXCHANGE)] {
        assert_eq!(
            store.find(name, GLOBAL_VARIABLE).expect(name).data,
            listed(certificate, OWNER),
            "{name} holds its one certificate"
        );
    }
}

#[test]
fn enrolling_again_replaces_what_was_enrolled_and_keeps_everything_else() {
    let (pk, db, boot) = (utf16("PK"), utf16("db"), utf16("Boot0000"));
    let mut variables = laid(&boot, GLOBAL_VARIABLE, 0x3f, &[1]).bytes();
    variables.extend(laid(&pk, GLOBAL_VARIABLE, 0x3f, b"another key").bytes());
    variables.extend(laid(&db, IMAGE_SECURITY_DATABASE, 0x3c, b"a db replaced").bytes());
    // A PK of another vendor is another variable.
    variables.extend(laid(&pk, IMAGE_SECURITY_DATABASE, 0x3f, b"not the PK").bytes());
    let input = volume(4096, &variables);
    let mut store = read(&input).expect("a store");
    store.enrol(&enrolment(&[CERTIFICATE])).expect("room");
    let names: Vec<(&str, Guid)> = store
        .variables()
        .iter()
        .map(|variable| (variable.name.as_str(), variable.vendor))
        .collect();
    assert_eq!(
        names,
        [
            ("Boot0000", GLOBAL_VARIABLE),
            ("PK", IMAGE_SECURITY_DATABASE),
            ("PK", GLOBAL_VARIABLE),
            ("KEK", GLOBAL_VARIABLE),
            ("db", IMAGE_SECURITY_DATABASE),
            ("SecureBootEnable", SECURE_BOOT_ENABLE_DISABLE),
            ("CustomMode", CUSTOM_MODE_ENABLE),
        ]
    );
    let once = store.bytes();
    store.enrol(&enrolment(&[CERTIFICATE])).expect("room");
    assert_eq!(store.bytes(), once, "enrolled twice is enrolled once");
}

#[test]
fn a_boot_entry_and_the_boot_order_are_written_as_the_firmware_writes_its_own() {
    // Decision 0061: what `atomos test` gives the firmware a disk installed
    // beside another system starts in. Laid out byte for byte as a variable
    // of no authenticated kind is in edk2's store -- added, its count, time
    // stamp and key index noughts -- after what the store held, and the
    // copy before it taken out.
    let (boot, order) = (utf16("Boot0000"), utf16("BootOrder"));
    let mut variables = laid(&order, GLOBAL_VARIABLE, 0x3f, &[1, 0]).bytes();
    variables.extend(laid(&boot, GLOBAL_VARIABLE, 0x3c, b"replaced").bytes());
    let mut store = read(&volume(4096, &variables)).expect("a store");
    store
        .set("Boot0000", GLOBAL_VARIABLE, BOOT, b"an entry")
        .expect("room");
    store
        .set("BootOrder", GLOBAL_VARIABLE, BOOT, &[0, 0, 1, 0])
        .expect("room");
    let mut expected = laid(&boot, GLOBAL_VARIABLE, 0x3f, b"an entry").bytes();
    expected.extend(laid(&order, GLOBAL_VARIABLE, 0x3f, &[0, 0, 1, 0]).bytes());
    assert_eq!(store.bytes(), volume(4096, &expected));
    let again = read(&store.bytes()).expect("read again");
    let entry = again.find("Boot0000", GLOBAL_VARIABLE).expect("the entry");
    assert_eq!(
        (entry.attributes, entry.state, entry.data.as_slice()),
        (BOOT, State::Added, b"an entry".as_slice())
    );
    // No room for it: refused, the store as it was.
    let mut small = read(&volume(128, &[])).expect("a store");
    let before = small.clone();
    assert!(matches!(
        small.set("Boot0000", GLOBAL_VARIABLE, BOOT, &[0; 100]),
        Err(Error::Full { room: 100, .. })
    ));
    assert_eq!(small, before);
}

#[test]
fn a_store_says_whether_its_firmware_enforces_secure_boot_as_edk2_decides_it() {
    // Requirement: every machine starts under Secure Boot (decision 0063),
    // unless a test of a machine whose owner switched it off says so
    // (decision 0102); the harness holds each machine's kernel to what its
    // store says. Technique: partition of the stores by the two variables
    // edk2 decides by -- a platform key or none, `SecureBootEnable` 1, 0 or
    // absent. Oracle: UEFI 2.10 section 32.3 and edk2's AuthVariableLib
    // (user mode with a PK, `SecureBootEnable` written as enabled there
    // where it is missing).
    let (pk, enable) = (utf16("PK"), utf16("SecureBootEnable"));
    let with = |variables: &[Laid<'_>]| {
        let laid: Vec<u8> = variables.iter().flat_map(Laid::bytes).collect();
        read(&volume(4096, &laid)).expect("a store").secure_boot()
    };
    let key = || laid(&pk, GLOBAL_VARIABLE, 0x3f, b"a signature list");
    let enabled = |data| laid(&enable, SECURE_BOOT_ENABLE_DISABLE, 0x3f, data);
    assert_eq!(with(&[]), SecureBoot::SetupMode, "an empty store");
    assert_eq!(
        with(&[enabled(&[1])]),
        SecureBoot::SetupMode,
        "enabled, and no key"
    );
    assert_eq!(
        with(&[key()]),
        SecureBoot::Enforced,
        "a key, enable unwritten"
    );
    assert_eq!(with(&[key(), enabled(&[1])]), SecureBoot::Enforced);
    assert_eq!(with(&[key(), enabled(&[0])]), SecureBoot::SwitchedOff);
    // A key deleted, or written empty, is none.
    let deleted = laid(&pk, GLOBAL_VARIABLE, 0x3d, b"a signature list");
    assert_eq!(with(&[deleted]), SecureBoot::SetupMode);
    let emptied = laid(&pk, GLOBAL_VARIABLE, 0x3f, &[]);
    assert_eq!(with(&[emptied]), SecureBoot::SetupMode);
    // What `enrolled` writes is enforced, and switched off where a test
    // switches it off as an owner does.
    let written = enrolled(&volume(4096, &[]), &enrolment(&[CERTIFICATE])).expect("room");
    let mut store = read(&written).expect("a store");
    assert_eq!(store.secure_boot(), SecureBoot::Enforced);
    store
        .set(
            "SecureBootEnable",
            SECURE_BOOT_ENABLE_DISABLE,
            SETTING,
            &[0],
        )
        .expect("room");
    assert_eq!(store.secure_boot(), SecureBoot::SwitchedOff);
}

#[test]
fn a_store_without_room_is_refused_and_left_as_it_was() {
    let boot = utf16("Boot0000");
    let input = volume(256, &laid(&boot, GLOBAL_VARIABLE, 0x3f, &[1]).bytes());
    let mut store = read(&input).expect("a store");
    let before = store.clone();
    let large: &[u8] = &[0x30; 200];
    let error = store.enrol(&enrolment(&[large])).expect_err("no room");
    assert!(
        matches!(error, Error::Full { needed, room: 228 } if needed > 228),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error
            .to_string()
            .starts_with("the variable store holds 228 bytes of variables"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(store, before);
    assert_eq!(
        enrolled(&input, &enrolment(&[large])).map_err(|error| error.to_string()),
        Err(error.to_string())
    );
}

/// Where `input` is refused, and what is said of it.
fn refused(input: &[u8]) -> (usize, String) {
    match read(input) {
        Err(Error::Malformed { at, what }) => (at, what.to_owned()),
        other => panic!("not refused as malformed: {other:?}"),
    }
}

#[test]
fn a_volume_that_is_not_one_of_variables_is_refused_saying_where_and_what() {
    let blank = volume(256, &[]);
    let changed = |at: usize, bytes: &[u8], checksum: bool| {
        let mut changed = blank.clone();
        changed[at..at + bytes.len()].copy_from_slice(bytes);
        if checksum {
            checksummed(&mut changed);
        }
        changed
    };
    let cases: Vec<(Vec<u8>, usize, &str)> = vec![
        (blank[..10].to_vec(), 0, "it ends inside a header"),
        (
            changed(3, &[1], true),
            0,
            "its first sixteen bytes are not noughts",
        ),
        (
            changed(16, &[0], true),
            16,
            "it is no volume of non-volatile data",
        ),
        (
            changed(32, &[1], true),
            32,
            "the length it gives is not its own",
        ),
        (
            changed(40, b"_FVX", true),
            40,
            "it has no firmware volume's signature",
        ),
        (changed(52, &[8], true), 52, "it has an extended header"),
        (changed(55, &[1], true), 55, "its revision is not 2"),
        (
            changed(48, &[64], false),
            64,
            "its map of blocks runs past its header",
        ),
        (
            changed(48, &[80], false),
            48,
            "its header does not end where its map of blocks does",
        ),
        (
            changed(56, &[2], true),
            56,
            "its blocks do not add up to its length",
        ),
        (
            changed(56, &[0xff; 16], false),
            64,
            "its blocks add up to more than any volume holds",
        ),
        (
            changed(44, &[0], false),
            50,
            "its header's checksum does not hold",
        ),
        (
            changed(72, &[0], true),
            72,
            "its store is not one of authenticated variables",
        ),
        (
            changed(88, &[27, 0, 0, 0], true),
            88,
            "its store is smaller than its own header",
        ),
        (
            changed(88, &[0, 2, 0, 0], true),
            88,
            "its store runs past the volume",
        ),
        (changed(92, &[0x5b], true), 92, "its store is not formatted"),
        (changed(93, &[0xff], true), 93, "its store is not healthy"),
        (
            changed(99, &[1], true),
            94,
            "its store's reserved bytes are not noughts",
        ),
        (
            changed(200, &[0], true),
            FIRST,
            "it has bytes after its last variable",
        ),
    ];
    for (input, at, what) in cases {
        let (found_at, said) = refused(&input);
        assert!(said.starts_with(what), "{what}: {said}");
        assert_eq!(found_at, at, "{what}");
    }
    let error = read(&blank[..10]).expect_err("cut short");
    assert_eq!(
        error.to_string(),
        "not an OVMF variable store: at byte 0, it ends inside a header"
    );
}

#[test]
fn a_variable_that_is_not_one_is_refused_saying_where_and_what() {
    let name = utf16("Name");
    let good = laid(&name, GLOBAL_VARIABLE, 0x3f, &[1, 2, 3]);
    let with = |variable: &Laid<'_>| volume(256, &variable.bytes());
    let bytes_changed = |at: usize, bytes: &[u8]| {
        let mut changed = with(&good);
        changed[at..at + bytes.len()].copy_from_slice(bytes);
        changed
    };
    let odd: Vec<u16> = vec![u16::from(b'A'), 0];
    let mut odd_sized = with(&laid(&odd, GLOBAL_VARIABLE, 0x3f, &[]));
    odd_sized[FIRST + 36] = 3;
    let unended = [u16::from(b'A'), u16::from(b'B')];
    let inner = [u16::from(b'A'), 0, u16::from(b'B'), 0];
    let surrogate = [0xd800, 0];
    // A header that does not fit in a store of 40 bytes of variables.
    let short = volume(68, &[0xaa, 0x55]);
    // A store whose end is not four-byte aligned, the variable's padding
    // running past it.
    let unaligned = volume(28 + 60 + 4 + 1, &{
        let mut bytes = laid(&[u16::from(b'A'), 0], GLOBAL_VARIABLE, 0x3f, &[7]).bytes();
        bytes.truncate(60 + 4 + 1);
        bytes
    });
    let cases: Vec<(Vec<u8>, usize, &str)> = vec![
        (short, FIRST, "a variable's header runs past the store"),
        (
            bytes_changed(FIRST + 2, &[0x12]),
            FIRST + 2,
            "a variable's state is none edk2 writes",
        ),
        (
            bytes_changed(FIRST + 3, &[1]),
            FIRST + 3,
            "a variable's reserved byte is not nought",
        ),
        (
            bytes_changed(FIRST + 40, &[0xff, 0xff, 0, 0]),
            FIRST + 36,
            "a variable runs past the store",
        ),
        (
            with(&laid(&unended, GLOBAL_VARIABLE, 0x3f, &[])),
            FIRST + 60,
            "a variable's name is not UTF-16",
        ),
        (
            with(&laid(&inner, GLOBAL_VARIABLE, 0x3f, &[])),
            FIRST + 60,
            "a variable's name is not UTF-16",
        ),
        (
            with(&laid(&surrogate, GLOBAL_VARIABLE, 0x3f, &[])),
            FIRST + 60,
            "a variable's name is not UTF-16",
        ),
        (
            with(&laid(&[], GLOBAL_VARIABLE, 0x3f, &[])),
            FIRST + 60,
            "a variable's name is not UTF-16",
        ),
        (odd_sized, FIRST + 60, "a variable's name is not UTF-16"),
        (
            unaligned,
            FIRST + 65,
            "a variable's padding runs past the store",
        ),
        (
            bytes_changed(FIRST + 60 + 10 + 3, &[0]),
            FIRST + 73,
            "a variable's padding is not erased flash",
        ),
    ];
    for (input, at, what) in cases {
        let (found_at, said) = refused(&input);
        assert!(said.starts_with(what), "{what}: {said}");
        assert_eq!(found_at, at, "{what}");
    }
    read(&with(&good)).expect("the variable unchanged reads");
}

/// One of Debian's stores, as its `ovmf` installs it: the build machine
/// has them (`ci/host-setup.sh`).
fn debian_s(name: &str) -> Vec<u8> {
    let path = format!("/usr/share/OVMF/{name}");
    std::fs::read(&path)
        .unwrap_or_else(|why| panic!("{path}: {why}; ci/host-setup.sh installs Debian's ovmf"))
}

#[test]
fn debian_s_own_variable_stores_read_and_write_back_unchanged() {
    let blank = debian_s("OVMF_VARS_4M.fd");
    assert_eq!(
        atomos_qemu::VARIABLES,
        "/usr/share/OVMF/OVMF_VARS_4M.fd",
        "the store read here is the one every machine's store is enrolled from"
    );
    let store = read(&blank).expect("Debian's empty store");
    assert!(store.variables().is_empty(), "it enrols nothing");
    // Setup mode: a machine started on it as Debian ships it enforces
    // nothing, which is why none is (decision 0063).
    assert_eq!(store.secure_boot(), SecureBoot::SetupMode);
    assert_eq!(store.bytes(), blank);
    // The ones edk2 itself enrolled, booted by Debian's build: each with
    // every variable it ever wrote, deleted ones among them.
    for name in ["OVMF_VARS_4M.snakeoil.fd", "OVMF_VARS_4M.ms.fd"] {
        let enrolled = debian_s(name);
        let store = read(&enrolled).unwrap_or_else(|why| panic!("{name}: {why}"));
        assert_eq!(store.bytes(), enrolled, "{name}");
        // edk2 booted it into user mode with Secure Boot on.
        assert_eq!(store.secure_boot(), SecureBoot::Enforced, "{name}");
        let pk = store.find("PK", GLOBAL_VARIABLE).expect("a PK");
        assert_eq!(pk.attributes, AUTHENTICATED_KEYS, "{name}");
        assert_eq!(
            store
                .find("SecureBootEnable", SECURE_BOOT_ENABLE_DISABLE)
                .expect("SecureBootEnable")
                .data,
            [1],
            "{name}"
        );
        assert!(
            store
                .variables()
                .iter()
                .any(|variable| variable.state == State::Replaced),
            "{name}: what edk2 replaced is still there, and read"
        );
    }
}

#[test]
fn a_store_enrolled_here_holds_what_edk2_enrolled_for_the_same_key() {
    // Debian's snakeoil store was enrolled by edk2's own EnrollDefaultKeys,
    // booted: the same certificate in PK, KEK and db. Enrolled here from
    // Debian's empty store, each holds the same signature list -- but for
    // who it says owns it -- under the same attributes, and Secure Boot is
    // enabled the same way.
    let theirs = read(&debian_s("OVMF_VARS_4M.snakeoil.fd")).expect("the snakeoil store");
    let their_pk = &theirs.find("PK", GLOBAL_VARIABLE).expect("a PK").data;
    assert_eq!(&their_pk[..16], CERTIFICATE_X509.bytes().as_slice());
    let certificate = &their_pk[44..];
    let blank = debian_s("OVMF_VARS_4M.fd");
    let ours = enrolled(
        &blank,
        &Enrolment {
            pk: certificate,
            kek: certificate,
            db: &[certificate],
        },
    )
    .expect("room");
    let store = read(&ours).expect("what was written reads");
    for (name, vendor) in [
        ("PK", GLOBAL_VARIABLE),
        ("KEK", GLOBAL_VARIABLE),
        ("db", IMAGE_SECURITY_DATABASE),
    ] {
        let (mine, edk2) = (
            store.find(name, vendor).expect(name),
            theirs.find(name, vendor).expect(name),
        );
        let mut owned = edk2.data.clone();
        owned[28..44].copy_from_slice(&OWNER.bytes());
        assert_eq!(mine.data, owned, "{name}");
        assert_eq!(mine.attributes, edk2.attributes, "{name}");
    }
    let enable = |store: &atomos_qemu::variables::Store| {
        let variable = store
            .find("SecureBootEnable", SECURE_BOOT_ENABLE_DISABLE)
            .expect("SecureBootEnable");
        (variable.attributes, variable.data.clone())
    };
    assert_eq!(enable(&store), enable(&theirs));
    // The volume and what follows the store are Debian's, untouched.
    let store_end = 72 + 0x3_ffb8;
    assert_eq!(ours[..FIRST], blank[..FIRST]);
    assert_eq!(ours[store_end..], blank[store_end..]);
}

/// A variable for the property below: its name, state, attributes, count,
/// time stamp, key's index and data.
fn any_variable() -> impl Strategy<Value = (String, u8, u32, u64, [u8; 16], u32, Vec<u8>)> {
    (
        "[A-Za-z0-9]{1,12}",
        prop::sample::select(vec![0x7f_u8, 0x3f, 0x3e, 0x3d, 0x3c]),
        any::<u32>(),
        any::<u64>(),
        any::<[u8; 16]>(),
        any::<u32>(),
        prop::collection::vec(any::<u8>(), 0..40),
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_store_of_variables_reads_back_as_it_was_laid_out(
        variables in prop::collection::vec(any_variable(), 0..8),
    ) {
        let names: Vec<Vec<u16>> = variables.iter().map(|variable| utf16(&variable.0)).collect();
        let mut laid_out = Vec::new();
        for (variable, name) in variables.iter().zip(&names) {
            laid_out.extend(Laid {
                name,
                vendor: IMAGE_SECURITY_DATABASE.bytes(),
                attributes: variable.2,
                state: variable.1,
                count: variable.3,
                timestamp: variable.4,
                key_index: variable.5,
                data: &variable.6,
            }.bytes());
        }
        let input = volume(2048, &laid_out);
        let store = read(&input).expect("a store");
        prop_assert_eq!(store.variables().len(), variables.len());
        for (read, variable) in store.variables().iter().zip(&variables) {
            prop_assert_eq!(&read.name, &variable.0);
            prop_assert_eq!((read.attributes, read.count, read.key_index), (variable.2, variable.3, variable.5));
            prop_assert_eq!(read.timestamp, variable.4);
            prop_assert_eq!(&read.data, &variable.6);
        }
        prop_assert_eq!(store.bytes(), input);
    }

    #[test]
    fn a_store_with_any_byte_changed_is_read_whole_or_refused(
        at in 0_usize..336,
        value in any::<u8>(),
    ) {
        let name = utf16("Boot0000");
        let mut input = volume(256, &laid(&name, GLOBAL_VARIABLE, 0x3f, &[1, 2, 3]).bytes());
        input[at] = value;
        if let Ok(store) = read(&input) {
            prop_assert_eq!(store.bytes(), input);
        }
    }
}
