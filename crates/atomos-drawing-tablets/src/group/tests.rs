// SPDX-License-Identifier: Apache-2.0

//! The group of an input device, as libinput 1.33.1's
//! `libinput-device-group` built with libwacom writes it, over devices of
//! the test's own and over a sysfs and a udev database laid in a
//! directory.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use proptest::prelude::*;

use super::{Devices, Sysfs, group, made_safe, say, told};
use crate::database::{Database, assemble, carried};

/// Devices of a test's own: each by its path, its parent by its path's
/// directory where that is a device too.
#[derive(Debug, Default)]
struct Planted {
    /// Each device's attributes.
    attributes: BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>,
    /// Each device's properties.
    properties: BTreeMap<PathBuf, BTreeMap<String, String>>,
}

impl Planted {
    /// The devices with `path` among them, and with the attribute `name`
    /// of `value` where a name is given.
    fn device(mut self, path: &str, name: Option<(&str, &[u8])>) -> Self {
        let attributes = self.attributes.entry(PathBuf::from(path)).or_default();
        if let Some((name, value)) = name {
            attributes.insert(name.to_owned(), value.to_owned());
        }
        self
    }

    /// The devices, `path`'s property `name` `value`.
    fn property(mut self, path: &str, name: &str, value: &str) -> Self {
        self.properties
            .entry(PathBuf::from(path))
            .or_default()
            .insert(name.to_owned(), value.to_owned());
        self
    }
}

impl Devices for Planted {
    fn attribute(&self, device: &Path, name: &str) -> Option<Vec<u8>> {
        self.attributes.get(device)?.get(name).cloned()
    }

    fn parent(&self, device: &Path) -> Option<PathBuf> {
        device
            .ancestors()
            .skip(1)
            .find(|each| self.attributes.contains_key(*each))
            .map(Path::to_owned)
    }

    fn property(&self, device: &Path, name: &str) -> Option<String> {
        self.properties.get(device)?.get(name).cloned()
    }

    fn inputs(&self) -> Vec<PathBuf> {
        self.attributes
            .keys()
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("input"))
            })
            .cloned()
            .collect()
    }
}

/// A database of a pen paired with its touch, `056a:00f4` with `056a:00f6`,
/// the touch no tablet of its own (as libwacom's Cintiq 22HDT's).
fn paired() -> Database {
    assemble(
        &[("s.stylus", "[0x802]\nName=Pen\nType=General\n")],
        &[(
            "pen.tablet",
            "[Device]\nName=Pen\nDeviceMatch=usb|056a|00f4;\nPairedID=usb|056a|00f6\nStyli=0x802;\n",
        )],
    )
    .expect("assembled")
}

/// The group of the event device `event` beneath the input device
/// `input`, whose `phys` and `PRODUCT` are given, in `paired`'s database.
fn of(phys: &[u8], product: Option<&str>) -> Option<String> {
    let mut devices = Planted::default()
        .device("/d/usb/input5", Some(("phys", phys)))
        .device("/d/usb/input5/event5", None);
    if let Some(product) = product {
        devices = devices.property("/d/usb/input5", "PRODUCT", product);
    }
    group(&devices, &paired(), Path::new("/d/usb/input5/event5"))
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// Verifies: REQ-COMPOSITOR-19. Technique: decision-table (a device not
/// Wacom's, Wacom's of a pairing and of none; identifiers that read and
/// that do not; no `PRODUCT`; `phys` with `/input`, with a `.` after its
/// last `-`, before it, and with no `-`; the line said whole, and to a
/// stream that takes four bytes). Oracle: specification (libinput 1.33.1's
/// `udev/libinput-device-group.c`, `main` and `wacom_handle_paired`).
#[test]
fn a_device_is_grouped_as_libinput_s_helper_groups_it() {
    let phys = b"usb-0000:00:14.0-6.3.1/input0";
    assert_eq!(
        of(phys, Some("3/256c/6d/111")).as_deref(),
        Some("3/256c/6d:usb-0000:00:14.0-6.3"),
        "another's: its own identifiers, cut at /input and at the last port's dot"
    );
    assert_eq!(
        of(b"usb-0000:00:14.0-6.3.0/input0", Some("3/56a/f4/110")).as_deref(),
        Some("3/56a/f6:usb-0000:00:14.0-6.3"),
        "the pen takes its touch's identifiers"
    );
    assert_eq!(
        of(phys, Some("3/56a/f6/110")).as_deref(),
        Some("3/56a/f6:usb-0000:00:14.0-6.3"),
        "and its touch is one group with it"
    );
    assert_eq!(
        of(phys, Some("3/56a/1234/110")).as_deref(),
        Some("3/56a/1234:usb-0000:00:14.0-6.3"),
        "Wacom's, paired with none"
    );
    assert_eq!(
        of(phys, Some("3/56a/1234567/110")).as_deref(),
        Some("3/56a/1234567:usb-0000:00:14.0-6.3"),
        "identifiers no tablet has"
    );
    assert_eq!(
        of(b"usb-0000:00:14.0-6/input0", Some("3/256c/6d/111")).as_deref(),
        Some("3/256c/6d:usb-0000:00:14.0-6"),
        "no dot after the last dash"
    );
    assert_eq!(
        of(b"isa0060.serio0", Some("11/1/1/ab41")).as_deref(),
        Some("11/1/1:isa0060"),
        "no dash at all: cut at the last dot"
    );
    assert_eq!(
        of(b"phys/input1", None).as_deref(),
        Some("0/0/0:phys"),
        "no PRODUCT: all zero"
    );
    for unread in ["3/56a", "3/56a/f6/", "3/56a/zz/1", "x/56a/f6/1"] {
        assert_eq!(
            of(b"p", Some(unread)).as_deref(),
            Some(format!("{unread}:p").as_str()),
            "{unread} does not read: as written"
        );
    }
    assert_eq!(
        of(b"p", Some("3/56a\n/f6/1%")).as_deref(),
        Some("3/56a?/f6/1%%:p"),
        "a PRODUCT that does not read is made safe as phys is: no line of its own"
    );
    assert_eq!(
        of(b"", Some("3/1/2/3")).as_deref(),
        Some("3/1/2:"),
        "an empty phys is one"
    );
    let none = Planted::default().device("/d/event5", None);
    assert_eq!(group(&none, &paired(), Path::new("/d/event5")), None);
    assert_eq!(
        told(b"3/1/2:p"),
        b"LIBINPUT_DEVICE_GROUP=3/1/2:p\n".to_vec()
    );
    let mut said = Vec::new();
    assert_eq!(say(&mut said, b"3/1/2:p"), 0);
    assert_eq!(said, told(b"3/1/2:p"));
    let mut full: &mut [u8] = &mut [0; 4];
    assert_eq!(say(&mut full, b"3/1/2:p"), 1, "a line not written whole");
}

/// Verifies: REQ-COMPOSITOR-19. Technique: scenario (an Express Key Remote
/// beside Wacom tablets, one farther and two equally near, another remote,
/// a device of another vendor, one without identifiers and one in no tree
/// of the remote's; a remote alone).
/// Oracle: specification (libinput 1.33.1's `wacom_handle_ekr` and
/// `find_tree_distance`).
#[test]
fn a_remote_is_grouped_with_the_nearest_wacom_device() {
    let devices = Planted::default()
        .device("/d", None)
        .device("/d/hub", None)
        .device("/d/hub/remote/input1", Some(("phys", b"usb-r/input0")))
        .device("/d/hub/remote/input1/event1", None)
        .property("/d/hub/remote/input1", "PRODUCT", "3/56a/331/1")
        .property("/d/hub/remote/input1", "ID_VENDOR_ID", "056a")
        .property("/d/hub/remote/input1", "ID_MODEL_ID", "0331")
        .device("/d/hub/remote/input9", Some(("phys", b"usb-r2/input0")))
        .property("/d/hub/remote/input9", "ID_VENDOR_ID", "056a")
        .property("/d/hub/remote/input9", "ID_MODEL_ID", "0331")
        .device("/d/hub/near/input2", Some(("phys", b"usb-near.1/input0")))
        .property("/d/hub/near/input2", "ID_VENDOR_ID", "056a")
        .property("/d/hub/near/input2", "ID_MODEL_ID", "0x00f4")
        .device("/d/hub/onward/input8", Some(("phys", b"usb-onward/input0")))
        .property("/d/hub/onward/input8", "ID_VENDOR_ID", "056a")
        .property("/d/hub/onward/input8", "ID_MODEL_ID", "00b9")
        .device("/d/far/x/input3", Some(("phys", b"usb-far/input0")))
        .property("/d/far/x/input3", "ID_VENDOR_ID", "056a")
        .property("/d/far/x/input3", "ID_MODEL_ID", "00f4")
        .device("/d/hub/other/input4", Some(("phys", b"usb-other/input0")))
        .property("/d/hub/other/input4", "ID_VENDOR_ID", "256c")
        .property("/d/hub/other/input4", "ID_MODEL_ID", "006d")
        .device("/d/hub/bare/input6", Some(("phys", b"usb-bare/input0")))
        .device("/e/input7", Some(("phys", b"usb-e/input0")))
        .property("/e/input7", "ID_VENDOR_ID", "056a")
        .property("/e/input7", "ID_MODEL_ID", "00b9");
    let found = group(
        &devices,
        &paired(),
        Path::new("/d/hub/remote/input1/event1"),
    )
    .expect("grouped");
    assert_eq!(
        String::from_utf8_lossy(&found),
        "3/56a/f6:usb-near",
        "the first nearest tablet's phys, its pairing followed"
    );
    let alone = Planted::default()
        .device("/d/remote/input1", Some(("phys", b"usb-r/input0")))
        .property("/d/remote/input1", "PRODUCT", "3/56a/331/1");
    let found = group(&alone, &paired(), Path::new("/d/remote/input1")).expect("grouped");
    assert_eq!(String::from_utf8_lossy(&found), "3/56a/331:usb-r");
}

/// Verifies: REQ-COMPOSITOR-19. Technique: boundary (512 bytes of `phys`
/// and more; a group of 1023 bytes and more) and partition (`%`, control
/// bytes, DEL, a NUL, bytes above 127). Oracle: specification (libinput's
/// `str_sanitize` and `char group[1024]`).
#[test]
fn a_hostile_phys_stays_one_value_of_bounded_length() {
    assert_eq!(made_safe(b"a%b\nc\x7fd\x01"), b"a%%b?c?d?".to_vec());
    assert_eq!(made_safe(b"ab\0cd"), b"ab".to_vec());
    assert_eq!(made_safe(&[0xff, 0xfe]), vec![0xff, 0xfe]);
    assert_eq!(made_safe(&[b'x'; 600]).len(), 512);
    let long = of(&[b'%'; 600], Some("3/1/2/3")).expect("grouped");
    assert_eq!(
        long.len(),
        1023,
        "512 bytes doubled, held to the group's 1023"
    );
    let line = of(b"usb-1\nLIBINPUT_DEVICE_GROUP=x", Some("3/1/2/3")).expect("grouped");
    assert!(!line.contains('\n'), "{line}");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-COMPOSITOR-19. Technique: property (any `phys` and
    /// any `PRODUCT`). Oracle: specification (what udev reads of a
    /// program: one line, its property's).
    #[test]
    fn any_phys_is_told_on_one_line_of_bounded_length(
        phys in proptest::collection::vec(any::<u8>(), 0..1200),
        product in "[0-9a-f/x]{0,24}",
    ) {
        let devices = Planted::default()
            .device("/d/input5", Some(("phys", &phys)))
            .property("/d/input5", "PRODUCT", &product);
        let found = group(&devices, carried(), Path::new("/d/input5")).expect("grouped");
        let line = told(&found);
        prop_assert!(found.len() <= 1023);
        prop_assert!(!found.iter().any(|byte| *byte < 0x20 || *byte == 0x7f));
        prop_assert_eq!(
            line.iter().position(|byte| *byte == b'\n'),
            Some(line.len() - 1)
        );
    }
}

/// A directory of the test's own.
fn directory() -> tempfile::TempDir {
    tempfile::tempdir().expect("a directory of the test's own")
}

/// `text` written at `path`, its directories made.
fn laid(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
    std::fs::write(path, text).expect("written");
}

/// Verifies: REQ-COMPOSITOR-19. Technique: scenario (a sysfs and a udev
/// database laid out: an attribute with its newline, one absent; a parent
/// past directories that are no device; a property of the kernel's, one of
/// udev's database by a character device's and by a subsystem's name, one
/// of neither; the input class, its links and what is no input). Oracle:
/// specification (sysfs(5); libudev's reading of an attribute, a parent
/// and udev's database, `/run/udev/data/c<major>:<minor>` and
/// `+<subsystem>:<name>`).
#[test]
fn sysfs_and_udev_s_database_are_read_as_libudev_reads_them() {
    let root = directory();
    let devices = root.path().join("sys/devices");
    let input = devices.join("usb1/1-1/input/input5");
    let event = input.join("event5");
    laid(&devices.join("usb1/uevent"), "DEVTYPE=usb_device\n");
    laid(&input.join("uevent"), "PRODUCT=3/56a/f6/110\nNAME=\"x\"\n");
    laid(&input.join("phys"), "usb-1/input0\r\n");
    laid(
        &event.join("uevent"),
        "MAJOR=13\nMINOR=69\nDEVNAME=input/event5\n",
    );
    let database = root.path().join("run/udev/data");
    laid(&database.join("c13:69"), "E:ID_INPUT=1\nE:ID_SEAT=x\n");
    laid(&database.join("+input:input5"), "E:ID_VENDOR_ID=056a\n");
    std::os::unix::fs::symlink("../../../../../class/input", input.join("subsystem"))
        .expect("linked");
    let class = root.path().join("sys/class/input");
    std::fs::create_dir_all(&class).expect("made");
    std::os::unix::fs::symlink(&input, class.join("input5")).expect("linked");
    std::os::unix::fs::symlink(&event, class.join("event5")).expect("linked");
    std::os::unix::fs::symlink(root.path().join("gone"), class.join("input9")).expect("linked");
    let sysfs = Sysfs {
        class: class.clone(),
        database: database.clone(),
    };
    assert_eq!(
        sysfs.attribute(&input, "phys"),
        Some(b"usb-1/input0".to_vec())
    );
    assert_eq!(sysfs.attribute(&input, "uniq"), None);
    assert_eq!(sysfs.parent(&event), Some(input.clone()));
    assert_eq!(sysfs.parent(&input), Some(devices.join("usb1")));
    assert_eq!(sysfs.parent(&devices.join("usb1")), None);
    assert_eq!(
        sysfs.property(&input, "PRODUCT").as_deref(),
        Some("3/56a/f6/110")
    );
    assert_eq!(sysfs.property(&event, "ID_SEAT").as_deref(), Some("x"));
    assert_eq!(
        sysfs.property(&input, "ID_VENDOR_ID").as_deref(),
        Some("056a")
    );
    assert_eq!(sysfs.property(&input, "ID_MODEL_ID"), None);
    assert_eq!(sysfs.property(&devices.join("usb1"), "ID_MODEL_ID"), None);
    assert_eq!(
        sysfs.inputs(),
        [std::fs::canonicalize(&input).expect("there")]
    );
    let nowhere = Sysfs {
        class: root.path().join("none"),
        database,
    };
    assert_eq!(nowhere.inputs(), Vec::<PathBuf>::new());
    assert_eq!(
        group(&sysfs, &paired(), &event).map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
        Some("3/56a/f6:usb-1".to_owned())
    );
    assert_eq!(Sysfs::system().class, PathBuf::from("/sys/class/input"));
}
