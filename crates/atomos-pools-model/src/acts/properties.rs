// SPDX-License-Identifier: Apache-2.0

//! What the check of a pool's properties decides (decision 0054, Q-509,
//! zfs-tuning §12.2's `storage:properties`): each property atomos gives the
//! pool read back through ZFS's own libraries -- never `zpool get` or
//! `zfs get` -- and judged here: its role's failure mode, every property of
//! its root dataset, which every dataset of it inherits, and its headroom,
//! whose reservation is the share of the pool's room the machine reads of
//! its members' disks, or the share its configuration writes
//! ([`crate::headroom::share`]), within the room's rounding.

use atomos_journal::Priority;
use atomos_journal::message::pools::{POOL_AS_GIVEN, POOL_PROPERTY_DEPARTED};
use atomos_zfs_model::state::Room;

use super::{Property, Told};

/// What the check read back of a pool through ZFS's libraries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// Its failure mode, as `zpool get failmode` names it; none where it
    /// could not be read.
    pub failmode: Option<String>,
    /// Each property of its root asked, in the order asked, and its value
    /// as ZFS shows it; none where it could not be read.
    pub root: Vec<Option<String>>,
    /// Its headroom's `refreservation`, in bytes; none where the headroom
    /// is not there or could not be read.
    pub headroom: Option<u64>,
    /// The room of its root dataset; none where it could not be read.
    pub room: Option<Room>,
}

/// How ZFS shows the value `value` of the root's property `property` as
/// atomos sets it: by the first name OpenZFS's table of that property gives
/// its value -- `posix` for the ACL type `posixacl` names (zfsprops(7):
/// "posixacl" is the older name of "posix") -- and every other as written.
#[must_use]
pub fn read_back<'a>(property: &str, value: &'a str) -> &'a str {
    match (property, value) {
        ("acltype", "posixacl") => "posix",
        _ => value,
    }
}

/// What the check of the pool `pool`'s properties says of `read`: its
/// failure mode `failmode`, each property of `root` and its headroom of
/// `percent` per cent of the room its datasets have -- its reservation
/// within a hundredth of that room of the share, which the room's rounding
/// and what ZFS's metadata took of it since it was made move. Each
/// property found otherwise is said at the error level, with what it was
/// found and what atomos gives it, and the check fails; otherwise all of
/// it is said as found, at the info level.
#[must_use]
pub fn judged(pool: &str, (failmode, root): (&str, &[Property]), percent: u8, read: &Read) -> Told {
    let mut told = Told::default();
    let departed = |told: &mut Told, what: String| {
        told.fail(&POOL_PROPERTY_DEPARTED, format!("the pool {pool}'s {what}"));
    };
    match read.failmode.as_deref() {
        Some(found) if found == failmode => {}
        found => departed(
            &mut told,
            format!("failmode is {}, not {failmode}", unread(found)),
        ),
    }
    for (index, (name, value)) in root.iter().enumerate() {
        let wanted = read_back(name, value);
        match read.root.get(index).and_then(Option::as_deref) {
            Some(found) if found == wanted => {}
            found => departed(
                &mut told,
                format!("root has {name} {}, not {wanted}", unread(found)),
            ),
        }
    }
    let headroom = match (read.headroom, read.room) {
        (Some(kept), Some(space)) => {
            let whole = space.whole();
            let share = atomos_hardware::headroom::bytes(whole, percent);
            if kept.abs_diff(share) > whole / 100 {
                departed(
                    &mut told,
                    format!(
                        "headroom keeps {kept} bytes, not {percent}% of its room of {whole} \
                         bytes, {share}"
                    ),
                );
            }
            format!("headroom {kept} of {whole} bytes, {percent}%")
        }
        (None, _) => {
            departed(
                &mut told,
                format!(
                    "headroom's reservation cannot be read: it keeps {percent}% of the room its \
                     datasets have"
                ),
            );
            String::new()
        }
        (Some(_), None) => {
            departed(
                &mut told,
                "room cannot be read: its headroom's share of it is not judged".to_owned(),
            );
            String::new()
        }
    };
    if !told.failed() {
        let properties: Vec<String> = root
            .iter()
            .map(|(name, value)| format!("{name}={}", read_back(name, value)))
            .collect();
        told.say(
            Priority::Info,
            &POOL_AS_GIVEN,
            format!(
                "the pool {pool} is as atomos gives it: failmode {failmode}; root {}; {headroom}",
                properties.join(" ")
            ),
        );
    }
    told
}

/// A value found, or that it could not be read.
fn unread(found: Option<&str>) -> String {
    found.map_or_else(|| "unread".to_owned(), ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_zfs_model::state::Room;

    use super::{Read, judged, read_back};

    /// The root's properties a pool is given in the test.
    fn root() -> Vec<(String, String)> {
        [("acltype", "posixacl"), ("setuid", "off")]
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// What a pool as given reads back: `wait`, its root as ZFS shows it,
    /// and a headroom of a tenth of 1000 bytes.
    fn given() -> Read {
        Read {
            failmode: Some("wait".to_owned()),
            root: vec![Some("posix".to_owned()), Some("off".to_owned())],
            headroom: Some(100),
            room: Some(Room {
                used: 300,
                available: 700,
            }),
        }
    }

    /// What `told` said, line by line, each with its level.
    fn said(told: &super::Told) -> Vec<(Priority, String)> {
        told.lines()
            .iter()
            .map(|(priority, _, line)| (*priority, line.clone()))
            .collect()
    }

    /// Verifies: REQ-STORAGE-119, decision 0054, Q-509 and the review of
    /// poolhardening (findings 4 and 7: the pool's properties read back
    /// through ZFS's library, its headroom held to the share of its own
    /// members' medium, not to any share a medium keeps). Technique:
    /// decision table over each property as given and departed -- the
    /// failure mode, a root property, the ACL type by its older name, the
    /// headroom a hundredth off on each side and one byte past it, a
    /// headroom not read. Oracle: specification (zfsprops(7),
    /// zpoolprops(7), Q-509).
    #[test]
    fn a_pool_is_as_given_only_where_each_property_and_its_own_headroom_are() {
        let root = root();
        let held = judged("data", ("wait", &root), 10, &given());
        assert!(!held.failed());
        assert_eq!(
            said(&held),
            [(
                Priority::Info,
                "the pool data is as atomos gives it: failmode wait; root acltype=posix \
                 setuid=off; headroom 100 of 1000 bytes, 10%"
                    .to_owned()
            )]
        );
        // Within a hundredth of the room on each side; a byte past it not.
        for (kept, failed) in [(90, false), (110, false), (89, true), (111, true)] {
            let read = Read {
                headroom: Some(kept),
                ..given()
            };
            assert_eq!(
                judged("data", ("wait", &root), 10, &read).failed(),
                failed,
                "{kept}"
            );
        }
        // A rotational pool kept at flash's share fails: the share is the
        // one read of its own members, not any a medium keeps.
        let flash = Read {
            headroom: Some(50),
            ..given()
        };
        assert_eq!(
            said(&judged("data", ("wait", &root), 10, &flash)),
            [(
                Priority::Error,
                "the pool data's headroom keeps 50 bytes, not 10% of its room of 1000 bytes, 100"
                    .to_owned()
            )]
        );
        assert!(!judged("data", ("wait", &root), 5, &flash).failed());
        let departed = Read {
            failmode: Some("continue".to_owned()),
            root: vec![Some("off".to_owned()), None],
            headroom: None,
            ..given()
        };
        let told = judged("data", ("wait", &root), 10, &departed);
        assert!(told.failed());
        assert_eq!(
            said(&told),
            [
                (
                    Priority::Error,
                    "the pool data's failmode is continue, not wait".to_owned()
                ),
                (
                    Priority::Error,
                    "the pool data's root has acltype off, not posix".to_owned()
                ),
                (
                    Priority::Error,
                    "the pool data's root has setuid unread, not off".to_owned()
                ),
                (
                    Priority::Error,
                    "the pool data's headroom's reservation cannot be read: it keeps 10% of the \
                     room its datasets have"
                        .to_owned()
                ),
            ]
        );
        // A headroom read beside a room that is not: its share is not
        // judged, and the pool is not said to be as given.
        let roomless = Read {
            room: None,
            ..given()
        };
        assert_eq!(
            said(&judged("data", ("wait", &root), 10, &roomless)),
            [(
                Priority::Error,
                "the pool data's room cannot be read: its headroom's share of it is not judged"
                    .to_owned()
            )]
        );
        assert_eq!(read_back("acltype", "posixacl"), "posix");
        assert_eq!(read_back("setuid", "off"), "off");
    }
}
