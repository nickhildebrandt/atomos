// SPDX-License-Identifier: Apache-2.0

//! Which cameras the machine has, and the node each is made in the daemon
//! as: the coordinator's ruling of 2026-12-29 on the review of the media
//! policy (finding 1) -- one node of SPA's V4L2 source (`api.v4l2.source`)
//! for each capture device, asked of the daemon's `spa-node-factory`, as
//! WirePlumber's V4L2 monitor makes it (`monitors/v4l2/create-node.lua`).
//! The plugin runs in the daemon; nothing of V4L2's is loaded in the
//! policy, and the policy opens no video device.
//!
//! A video device is there while the kernel has it
//! (`<device>/video4linux/video<N>`), as atomos's one reader of the
//! kernel's announcements hears it come and go
//! (`atomos_syscall::net::netlink::uevent`), and as sysfs lists it
//! (`/sys/class/video4linux`) when the policy starts or announcements were
//! lost -- the way [`crate::cards`] hears a sound card.
//!
//! Whether it is a camera -- a device that captures video, not a UVC
//! function's metadata node, a codec or a gadget's output -- is what udev
//! says of it in its database (`/run/udev/data/c<major>:<minor>`,
//! `ID_V4L_CAPABILITIES` holding `capture`): udev's `v4l_id` asks the
//! device itself (`VIDIOC_QUERYCAP`, its `device_caps`, a capture of one
//! plane or several) as root when the kernel makes it, before logind's
//! `uaccess` grants it to the person. It is the word SPA's own udev monitor
//! reads, which WirePlumber enumerates cameras by, so the policy takes the
//! devices WirePlumber took; and the policy, which may not open a video
//! device (decision 0332: no program but the daemon opens `/dev/video*`),
//! asks none. The names a person reads come from the same database, as SPA's
//! monitor reads them ([`product`]).

use std::collections::BTreeMap;

use atomos_syscall::net::netlink::uevent::{Action, Announcement};

use crate::cards;
use crate::names;

/// The kernel's class of video devices, a directory of sysfs's
/// (`/sys/class/video4linux`) and the subsystem its announcements name.
pub const SUBSYSTEM: &str = "video4linux";

/// A video device's prefix in its class and in `/dev`: `video<N>`.
pub const DEVICE: &str = "video";

/// The daemon's factory a camera's node is asked of: it loads the SPA
/// factory its `factory.name` names, in the daemon.
pub const FACTORY: &str = "spa-node-factory";

/// SPA's V4L2 source, the node a camera is.
pub const SOURCE: &str = "api.v4l2.source";

/// udev's word of a device that captures video, among the words of
/// `ID_V4L_CAPABILITIES` (`:capture:`).
pub const CAPTURES: &str = "capture";

/// A video device of the kernel's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Video {
    /// Its number: the `N` of `/dev/video<N>`.
    pub number: u32,
    /// The kernel's path of its device below `/sys`, its own
    /// `video4linux/videoN` taken off: what [`crate::names::place`] names
    /// it by where udev says no place.
    pub device: String,
}

/// What an announcement says of a video device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The device is there.
    Came(Video),
    /// The device of this number is gone.
    Went(u32),
}

/// What `announcement` says of a video device: none for one of anything
/// but a video device coming or going.
#[must_use]
pub fn change(announcement: &Announcement<'_>) -> Option<Change> {
    if announcement.subsystem() != SUBSYSTEM.as_bytes() {
        return None;
    }
    let devpath = std::str::from_utf8(announcement.devpath()).ok()?;
    let video = of_path(devpath)?;
    match announcement.action() {
        Action::Add => Some(Change::Came(video)),
        Action::Remove => Some(Change::Went(video.number)),
        _ => None,
    }
}

/// The video device at `devpath` below `/sys`:
/// `<device>/video4linux/video<N>`.
#[must_use]
pub fn of_path(devpath: &str) -> Option<Video> {
    let (class, node) = devpath.rsplit_once('/')?;
    let number = cards::number(node.strip_prefix(DEVICE)?)?;
    let device = class.strip_suffix(&format!("/{SUBSYSTEM}"))?;
    Some(Video {
        number,
        device: device.to_owned(),
    })
}

/// The video devices sysfs lists: each name of `/sys/class/video4linux`
/// with the target of its link, `../../devices/.../video4linux/videoN` --
/// a link whose name is not its device's passed over.
#[must_use]
pub fn listed<'a>(entries: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<Video> {
    let mut videos: Vec<Video> = entries
        .into_iter()
        .filter_map(|(name, target)| {
            let below = target.trim_start_matches("../");
            let video = of_path(&format!("/{below}"))?;
            (name.strip_prefix(DEVICE).and_then(cards::number) == Some(video.number))
                .then_some(video)
        })
        .collect();
    videos.sort();
    videos.dedup();
    videos
}

/// The name of udev's file of the character device whose numbers sysfs
/// says in `dev` (`81:3`): `c81:3`.
#[must_use]
pub fn database_name(dev: &str) -> Option<String> {
    let (major, minor) = dev.trim().split_once(':')?;
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    (digits(major) && digits(minor)).then(|| format!("c{major}:{minor}"))
}

/// The properties udev keeps of a device in its database file `text`: its
/// `E:<key>=<value>` lines, every other line -- links, tags, the time it
/// was initialised -- passed over.
#[must_use]
pub fn udev_properties(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| line.strip_prefix("E:")?.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

/// Whether udev says the device of `udev` captures video.
#[must_use]
pub fn captures(udev: &BTreeMap<String, String>) -> bool {
    udev.get("ID_V4L_CAPABILITIES")
        .is_some_and(|words| words.split(':').any(|word| word == CAPTURES))
}

/// The camera's product name, as SPA's udev monitor reads it
/// (`device.product.name`): V4L2's own name of the device (`ID_V4L_PRODUCT`,
/// which `v4l_id` reads from `VIDIOC_QUERYCAP`'s `card`), else the
/// hardware database's model, else the model the device says of itself --
/// its escaped form unescaped -- else its model as udev wrote it.
#[must_use]
pub fn product(udev: &BTreeMap<String, String>) -> Option<String> {
    let said = |key: &str| udev.get(key).filter(|value| !value.is_empty());
    said("ID_V4L_PRODUCT")
        .or_else(|| said("ID_MODEL_FROM_DATABASE"))
        .cloned()
        .or_else(|| said("ID_MODEL_ENC").map(|value| unescaped(value)))
        .or_else(|| said("ID_MODEL").cloned())
}

/// `value` with each of udev's escapes, `\x<two hex digits>`, made the byte
/// it names, by the hardware's one reader of them
/// ([`atomos_hardware::inventory::unescaped`], D-20261226-2249: no second
/// decoder); one that makes no UTF-8 kept as udev wrote it.
fn unescaped(value: &str) -> String {
    String::from_utf8(atomos_hardware::inventory::unescaped(value))
        .unwrap_or_else(|_| value.to_owned())
}

/// The properties of the node the camera `video` is made as, its device
/// file at `path` and udev saying `udev` of it: what SPA's V4L2 device gives
/// its node (`object.path`, `device.api`, `media.class`, `api.v4l2.path`)
/// and its source says of itself (`media.role` `Camera`, which the camera
/// portal shows a camera by), and what WirePlumber 0.5's
/// `monitors/v4l2/name-device.lua` and `name-node.lua` add -- the factory,
/// `v4l2_input.<place>` as its name (udev's `ID_PATH`, else the place
/// [`names::place`] reads from the kernel's path, else the device's number;
/// sanitised, and a second of a name made unique by `.2` to `.99` against
/// `taken` -- the last of them, taken or not, where all are, as WirePlumber
/// leaves it --), its product and `(V4L2)` as its description, its product
/// as its nick, every `:` of the two made a space, `1000` less ten for each
/// number of `/dev/video<N>` as its `priority.session`, and no pause when
/// idle.
#[must_use]
pub fn node(
    video: &Video,
    path: &str,
    udev: &BTreeMap<String, String>,
    taken: impl Fn(&str) -> bool,
) -> Vec<(String, String)> {
    let place = udev
        .get("ID_PATH")
        .filter(|place| !place.is_empty())
        .cloned()
        .or_else(|| names::place(&video.device))
        .unwrap_or_else(|| video.number.to_string());
    let base = format!("v4l2_input.{}", names::sanitised(&place));
    let name =
        names::unique(&base, taken).unwrap_or_else(|| format!("{base}.{}", names::MOST_ALIKE));
    let description = product(udev).unwrap_or_else(|| "Unknown device".to_owned());
    let priority = 1000 - i64::from(video.number) * 10;
    [
        ("factory.name", SOURCE.to_owned()),
        ("object.path", format!("v4l2:{path}")),
        ("device.api", "v4l2".to_owned()),
        ("media.class", "Video/Source".to_owned()),
        ("media.role", "Camera".to_owned()),
        ("api.v4l2.path", path.to_owned()),
        ("node.name", name),
        (
            "node.description",
            format!("{description} (V4L2)").replace(':', " "),
        ),
        ("node.nick", description.replace(':', " ")),
        ("priority.session", priority.to_string()),
        ("node.pause-on-idle", "false".to_owned()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_syscall::net::netlink::uevent::Announcement;
    use proptest::prelude::*;

    use super::{
        Change, Video, captures, change, database_name, listed, node, of_path, product,
        udev_properties, unescaped,
    };

    /// The test laptop's camera's interface, as the kernel names it.
    const CAMERA: &str = "/devices/pci0000:00/0000:00:14.0/usb3/3-6/3-6:1.0";

    /// The announcement the kernel makes of `action` on `devpath`, of the
    /// subsystem `subsystem`.
    fn said(action: &str, devpath: &str, subsystem: &str) -> Vec<u8> {
        format!(
            "{action}@{devpath}\0ACTION={action}\0DEVPATH={devpath}\0SUBSYSTEM={subsystem}\0\
             MAJOR=81\0MINOR=0\0DEVNAME=video0\0SEQNUM=4711\0"
        )
        .into_bytes()
    }

    fn heard(bytes: &[u8]) -> Option<Change> {
        change(&Announcement::read(bytes).expect("the kernel's form"))
    }

    /// udev's properties of the test laptop's camera's capture node, as its
    /// database keeps them.
    fn laptop() -> BTreeMap<String, String> {
        udev_properties(
            "S:v4l/by-id/usb-HP_HD_Camera-video-index0\nI:4711\n\
             E:ID_V4L_CAPABILITIES=:capture:\nE:ID_V4L_PRODUCT=HP HD Camera: HP HD Camera\n\
             E:ID_PATH=pci-0000:00:14.0-usb-0:6:1.0\nE:ID_MODEL=HP_HD_Camera\nG:uaccess\n",
        )
    }

    mod announcements {
        use super::{CAMERA, Change, Video, heard, said};

        /// Verifies: REQ-MEDIAPOLICY-16, REQ-MEDIAPOLICY-19. Technique:
        /// partition, a video device added, removed and changed. Oracle:
        /// specification, the kernel's announcement form.
        #[test]
        fn a_video_device_comes_and_goes_with_its_announcement() {
            let devpath = format!("{CAMERA}/video4linux/video0");
            let video = Video {
                number: 0,
                device: CAMERA.to_owned(),
            };
            assert_eq!(
                heard(&said("add", &devpath, "video4linux")),
                Some(Change::Came(video))
            );
            assert_eq!(
                heard(&said("remove", &devpath, "video4linux")),
                Some(Change::Went(0))
            );
            assert_eq!(heard(&said("change", &devpath, "video4linux")), None);
        }

        /// Verifies: REQ-MEDIAPOLICY-16. Technique: partition, the invalid
        /// classes: another subsystem, a media controller, a sub-device.
        /// Oracle: specification.
        #[test]
        fn other_devices_say_nothing() {
            assert_eq!(
                heard(&said("add", &format!("{CAMERA}/video4linux/video0"), "usb")),
                None
            );
            assert_eq!(
                heard(&said("add", &format!("{CAMERA}/media0"), "media")),
                None
            );
            assert_eq!(
                heard(&said(
                    "add",
                    &format!("{CAMERA}/video4linux/v4l-subdev0"),
                    "video4linux"
                )),
                None
            );
        }
    }

    mod listing {
        use super::{CAMERA, Video, database_name, listed, of_path};

        /// Verifies: REQ-MEDIAPOLICY-16. Technique: partition, paths that
        /// are no video device. Oracle: specification.
        #[test]
        fn a_path_is_a_video_device_only_below_its_class() {
            assert_eq!(of_path(&format!("{CAMERA}/video0")), None);
            assert_eq!(of_path(&format!("{CAMERA}/video4linux/video")), None);
            assert_eq!(of_path(&format!("{CAMERA}/video4linux/video01")), None);
            assert_eq!(of_path("video0"), None);
            assert_eq!(
                of_path("/devices/platform/vivid.0/video4linux/video3"),
                Some(Video {
                    number: 3,
                    device: "/devices/platform/vivid.0".to_owned()
                })
            );
        }

        /// Verifies: REQ-MEDIAPOLICY-16. Technique: partition, the class's
        /// links as sysfs lists them. Oracle: specification.
        #[test]
        fn sysfs_s_list_names_each_video_device_once() {
            let target = |node: &str| {
                format!("../../devices/pci0000:00/0000:00:14.0/usb3/3-6/3-6:1.0/video4linux/{node}")
            };
            let (zero, one) = (target("video0"), target("video1"));
            let videos = listed([
                ("video0", zero.as_str()),
                ("video1", one.as_str()),
                ("video2", zero.as_str()),
                (
                    "media0",
                    "../../devices/pci0000:00/0000:00:14.0/usb3/3-6/3-6:1.0/media0",
                ),
            ]);
            assert_eq!(
                videos,
                vec![
                    Video {
                        number: 0,
                        device: CAMERA.to_owned()
                    },
                    Video {
                        number: 1,
                        device: CAMERA.to_owned()
                    },
                ]
            );
        }

        /// Verifies: REQ-MEDIAPOLICY-16. Technique: partition, a device's
        /// numbers as sysfs writes them and what is none. Oracle:
        /// specification, udev's database's names.
        #[test]
        fn udev_s_file_is_named_by_the_device_s_numbers() {
            assert_eq!(database_name("81:3\n").as_deref(), Some("c81:3"));
            assert_eq!(database_name("81"), None);
            assert_eq!(database_name(":3"), None);
            assert_eq!(database_name("81:x"), None);
        }
    }

    mod capture {
        use super::{BTreeMap, captures, laptop, product, udev_properties, unescaped};

        /// Verifies: REQ-MEDIAPOLICY-16. Technique: partition, udev's words
        /// of a capture node, of a metadata node, of an output and of none.
        /// Oracle: specification, `v4l_id`'s words.
        #[test]
        fn a_camera_is_what_udev_says_captures() {
            assert!(captures(&laptop()));
            for words in [":", ":video_output:", ":capture_mplane:"] {
                let udev = udev_properties(&format!("E:ID_V4L_CAPABILITIES={words}\n"));
                assert!(!captures(&udev), "{words}");
            }
            assert!(!captures(&BTreeMap::new()));
            assert!(captures(&udev_properties(
                "E:ID_V4L_CAPABILITIES=:capture:video_output:\n"
            )));
        }

        /// Verifies: REQ-MEDIAPOLICY-16. Technique: decision table, each of
        /// the four sources of a product's name present or not. Oracle:
        /// specification, SPA's udev monitor's order.
        #[test]
        fn a_product_is_named_as_spa_s_monitor_names_it() {
            assert_eq!(
                product(&laptop()).as_deref(),
                Some("HP HD Camera: HP HD Camera")
            );
            let database = udev_properties(
                "E:ID_V4L_PRODUCT=\nE:ID_MODEL_FROM_DATABASE=Camera of the database\nE:ID_MODEL=Model\n",
            );
            assert_eq!(
                product(&database).as_deref(),
                Some("Camera of the database")
            );
            let encoded =
                udev_properties("E:ID_MODEL_ENC=USB\\x20Camera\\x2\nE:ID_MODEL=USB_Camera\n");
            assert_eq!(product(&encoded).as_deref(), Some("USB Camera\\x2"));
            let model = udev_properties("E:ID_MODEL=USB_Camera\n");
            assert_eq!(product(&model).as_deref(), Some("USB_Camera"));
            assert_eq!(product(&BTreeMap::new()), None);
        }

        /// Verifies: REQ-MEDIAPOLICY-16. Technique: boundary, an escape cut
        /// short, one of no hex digits, and one that makes no UTF-8. Oracle:
        /// specification, udev's escapes.
        #[test]
        fn an_escape_udev_did_not_write_is_kept_as_written() {
            assert_eq!(unescaped("a\\x41b"), "aAb");
            assert_eq!(unescaped("a\\x4"), "a\\x4");
            assert_eq!(unescaped("a\\xzzb"), "a\\xzzb");
            assert_eq!(unescaped("a\\xffb"), "a\\xffb");
        }
    }

    mod named {
        use super::{BTreeMap, CAMERA, Video, laptop, node};

        /// The value of `key` among `properties`.
        fn value<'a>(properties: &'a [(String, String)], key: &str) -> Option<&'a str> {
            properties
                .iter()
                .find(|(held, _)| held == key)
                .map(|(_, value)| value.as_str())
        }

        /// Verifies: REQ-MEDIAPOLICY-16. Technique: scenario, the test
        /// laptop's camera. Oracle: specification, WirePlumber 0.5's
        /// `name-device.lua` and `name-node.lua`, SPA's V4L2 device.
        #[test]
        fn a_camera_s_node_is_named_described_and_ranked_as_wireplumber_does() {
            let video = Video {
                number: 0,
                device: CAMERA.to_owned(),
            };
            let made = node(&video, "/dev/video0", &laptop(), |_| false);
            assert_eq!(
                made,
                [
                    ("factory.name", "api.v4l2.source"),
                    ("object.path", "v4l2:/dev/video0"),
                    ("device.api", "v4l2"),
                    ("media.class", "Video/Source"),
                    ("media.role", "Camera"),
                    ("api.v4l2.path", "/dev/video0"),
                    ("node.name", "v4l2_input.pci-0000_00_14.0-usb-0_6_1.0"),
                    ("node.description", "HP HD Camera  HP HD Camera (V4L2)"),
                    ("node.nick", "HP HD Camera  HP HD Camera"),
                    ("priority.session", "1000"),
                    ("node.pause-on-idle", "false"),
                ]
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
            );
        }

        /// Verifies: REQ-MEDIAPOLICY-16. Technique: partition, a place udev
        /// does not say, a device of no place, a name taken, every name
        /// taken. Oracle: specification, WirePlumber's deduplication
        /// (`name-node.lua`).
        #[test]
        fn a_camera_with_no_place_of_udev_s_is_named_by_its_path_or_number() {
            let platform = Video {
                number: 2,
                device: "/devices/platform/vivid.0".to_owned(),
            };
            let made = node(&platform, "/dev/video2", &BTreeMap::new(), |name| {
                name == "v4l2_input.platform-vivid.0"
            });
            assert_eq!(
                value(&made, "node.name"),
                Some("v4l2_input.platform-vivid.0.2")
            );
            assert_eq!(value(&made, "priority.session"), Some("980"));
            assert_eq!(
                value(&made, "node.description"),
                Some("Unknown device (V4L2)")
            );
            let virtual_device = Video {
                number: 7,
                device: "/devices/virtual".to_owned(),
            };
            let made = node(&virtual_device, "/dev/video7", &BTreeMap::new(), |_| false);
            assert_eq!(value(&made, "node.name"), Some("v4l2_input.7"));
            // Every name taken: the last, as WirePlumber's loop leaves it.
            let made = node(&virtual_device, "/dev/video7", &BTreeMap::new(), |_| true);
            assert_eq!(value(&made, "node.name"), Some("v4l2_input.7.99"));
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-MEDIAPOLICY-16. Technique: property, any path of a
        /// device. Oracle: relation, the path read back.
        /// Whatever path a video device's announcement names, a device read
        /// from it names its own path back.
        #[test]
        fn a_video_device_read_names_its_path_back(devpath in "(/[a-z0-9:.4-]{1,12}){0,6}") {
            if let Some(video) = of_path(&devpath) {
                let named = format!("{}/video4linux/video{}", video.device, video.number);
                prop_assert_eq!(named, devpath);
            }
        }
    }
}
