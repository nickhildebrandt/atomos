// SPDX-License-Identifier: Apache-2.0

//! What the check of a pool's properties decides (decision 0054, Q-509,
//! zfs-tuning §12.2's `storage:properties`): each property atomos gives the
//! pool read back through ZFS's own libraries -- never `zpool get` or
//! `zfs get` -- and judged here: its role's failure mode, every property of
//! its root dataset, which every dataset of it inherits, and its headroom,
//! whose reservation is the share of the pool's room the machine reads of
//! its members' disks, or the share its configuration writes
//! ([`crate::headroom::share`]), within the room's rounding; and each
//! property of its datasets' profiles (roadmap M19.20).
//!
//! And what a start gives of them ([`giving`]): a property is set only
//! where the configuration changed what atomos gives it since it last gave
//! it -- once, said -- and one that departs from what atomos last gave is
//! said and left, never set back (D-20261223-0423-2: atomos detects and
//! warns where the state departs from the plan, and repairs nothing by
//! itself), by the record of what it gave ([`Given`]).

use std::collections::BTreeMap;

use atomos_journal::Priority;
use atomos_journal::message::pools::{POOL_PROPERTY_DEPARTED, POOL_PROPERTY_GIVEN};
use atomos_zfs_model::state::Room;

use super::{Property, Told};
use crate::datasets::Named;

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
    /// Each dataset asked, in the order asked, each of its properties asked
    /// in the order asked and its value as ZFS shows it; none where it
    /// could not be read.
    pub datasets: Vec<Vec<Option<String>>>,
}

/// How ZFS shows the value `value` of the property `property` as atomos
/// sets it: by the first name OpenZFS's table of that property gives its
/// value -- `posix` for the ACL type `posixacl` names (zfsprops(7):
/// "posixacl" is the older name of "posix") --, a record size written in
/// kibibytes or mebibytes (`128K`, `1M`) as its bytes, as ZFS's library
/// answers it literally, and every other as written.
#[must_use]
pub fn read_back<'a>(property: &str, value: &'a str) -> std::borrow::Cow<'a, str> {
    use std::borrow::Cow;
    match (property, value) {
        ("acltype", "posixacl") => Cow::Borrowed("posix"),
        ("recordsize", _) => value
            .strip_suffix('K')
            .map(|count| (count, 1_u64 << 10))
            .or_else(|| value.strip_suffix('M').map(|count| (count, 1 << 20)))
            .and_then(|(count, unit)| count.parse::<u64>().ok()?.checked_mul(unit))
            .map_or(Cow::Borrowed(value), |bytes| Cow::Owned(bytes.to_string())),
        _ => Cow::Borrowed(value),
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
pub fn judged(
    pool: &str,
    (failmode, root, datasets): (&str, &[Property], &[Named]),
    percent: u8,
    read: &Read,
) -> Told {
    let mut told = Told::default();
    let departed = |told: &mut Told, what: String| {
        said_departed(told, Priority::Error, format!("the pool {pool}'s {what}"));
        told.failing();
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
    for (one, said) in departures(datasets, &read.datasets) {
        departed(&mut told, format!("dataset {one} has {said}"));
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
        let profiled = if datasets.is_empty() {
            String::new()
        } else {
            format!("; each of its {} datasets' profile", datasets.len())
        };
        crate::journal::as_given(
            &mut told,
            format!(
                "the pool {pool} is as atomos gives it: failmode {failmode}; root {}; \
                 {headroom}{profiled}",
                properties.join(" ")
            ),
        );
    }
    told
}

/// Each property of `datasets` that `read` -- each dataset's values in its
/// properties' order, none where one could not be read -- holds
/// otherwise: the dataset, and what it has and not.
fn departures(datasets: &[Named], read: &[Vec<Option<String>>]) -> Vec<(String, String)> {
    let mut departed = Vec::new();
    for (index, one) in datasets.iter().enumerate() {
        let found = read.get(index);
        for (at, (name, value)) in one.properties.iter().enumerate() {
            let wanted = read_back(name, value);
            match found
                .and_then(|found| found.get(at))
                .and_then(Option::as_deref)
            {
                Some(found) if found == wanted => {}
                found => departed.push((
                    one.name.clone(),
                    format!("{name} {}, not {wanted}", unread(found)),
                )),
            }
        }
    }
    departed
}

/// What the check of `datasets`' profiles says of `read`, each dataset's
/// values in its properties' order (roadmap M19.20): each property found
/// otherwise said at the error level, and the check failed; otherwise
/// each dataset said as given, at the info level.
#[must_use]
pub fn profiled(datasets: &[Named], read: &[Vec<Option<String>>]) -> Told {
    let mut told = Told::default();
    let departed = departures(datasets, read);
    for (one, said) in &departed {
        said_departed(
            &mut told,
            Priority::Error,
            format!("the dataset {one} has {said}"),
        );
        told.failing();
    }
    if departed.is_empty() {
        for one in datasets {
            let properties: Vec<String> = one
                .properties
                .iter()
                .map(|(name, value)| format!("{name}={}", read_back(name, value)))
                .collect();
            crate::journal::as_given(
                &mut told,
                format!(
                    "the dataset {} is as atomos gives it: {}",
                    one.name,
                    properties.join(" ")
                ),
            );
        }
    }
    told
}

/// A value found, or that it could not be read.
fn unread(found: Option<&str>) -> String {
    found.map_or_else(|| "unread".to_owned(), ToOwned::to_owned)
}

/// The user property of each dataset that records what atomos last gave
/// it, its own entries alone -- a value inherited from a dataset above it
/// names that dataset's entries alone, which [`Given::of`] passes over --
/// so that no record grows with the pool's datasets past what ZFS keeps
/// of a user property ([`LONGEST_RECORD`]).
pub const GIVEN: &str = "atomos:given";

/// The longest value ZFS keeps of a user property, in bytes (zfsprops(7),
/// "User Properties": 8192 bytes).
pub const LONGEST_RECORD: usize = 8192;

/// What atomos last gave a dataset, as its own [`GIVEN`] holds it: each
/// property and the value its configuration gave it -- words
/// `<dataset>@<property>=<value>`, a space between two. One record per
/// dataset, never one over the pool: so it stays within
/// [`LONGEST_RECORD`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Given(BTreeMap<(String, String), String>);

impl Given {
    /// The record [`GIVEN`] holds, `text`: each word of the form read, any
    /// other passed over -- a property it names is then one atomos never
    /// gave, which a start gives where it differs, as a configuration's
    /// change of it.
    #[must_use]
    pub fn read(text: &str) -> Self {
        Self(
            text.split_whitespace()
                .filter_map(|word| {
                    let (dataset, rest) = word.split_once('@')?;
                    let (property, value) = rest.split_once('=')?;
                    let filled = !dataset.is_empty() && !property.is_empty();
                    filled.then(|| ((dataset.to_owned(), property.to_owned()), value.to_owned()))
                })
                .collect(),
        )
    }

    /// The record as [`GIVEN`] holds it, each word in the order of its
    /// dataset and property.
    #[must_use]
    pub fn written(&self) -> String {
        self.0
            .iter()
            .map(|((dataset, property), value)| format!("{dataset}@{property}={value}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The value atomos last gave the dataset `dataset`'s property
    /// `property`: none where it never gave it one.
    #[must_use]
    pub fn of(&self, dataset: &str, property: &str) -> Option<&str> {
        self.0
            .get(&(dataset.to_owned(), property.to_owned()))
            .map(String::as_str)
    }

    /// The record with the dataset `dataset`'s property `property` given
    /// `value`.
    pub fn give(&mut self, dataset: &str, property: &str, value: &str) {
        self.0
            .insert((dataset.to_owned(), property.to_owned()), value.to_owned());
    }
}

/// What a start does with one property of a dataset's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Giving {
    /// ZFS holds what atomos gives it: nothing set.
    Kept,
    /// The configuration gives it otherwise than atomos last gave it, or
    /// atomos never gave it: set, once, and said.
    Given,
    /// atomos gives it as it last gave it, and ZFS holds another value, or
    /// one that cannot be read -- set by hand: said, and left.
    Departed,
}

/// What a start does with the property `property` that atomos gives
/// `value`, last gave `given` and ZFS holds `found` of.
#[must_use]
pub fn giving(property: &str, value: &str, given: Option<&str>, found: Option<&str>) -> Giving {
    if found == Some(read_back(property, value).as_ref()) {
        Giving::Kept
    } else if given == Some(value) {
        Giving::Departed
    } else {
        Giving::Given
    }
}

/// What a start does with each of `properties` of the dataset `dataset`,
/// each name and the value atomos gives it, of which ZFS holds `found`,
/// in their order, by the dataset's own record of what atomos last gave
/// it, `recorded` -- [`GIVEN`] as read, none where it holds none: the
/// record read and each property's [`Giving`]. None where the record
/// could not be read, said at the error level, and nothing of the
/// dataset's profile given: a record taken for none would set every
/// property a person set by hand back, as if the configuration had
/// changed it (D-20261223-0423-2).
pub fn planned(
    dataset: &str,
    properties: &[(String, String)],
    (recorded, found): (Result<Option<&str>, &str>, &[Option<String>]),
    told: &mut Told,
) -> Option<(Given, Vec<Giving>)> {
    let record = match recorded {
        Ok(text) => Given::read(text.unwrap_or_default()),
        Err(why) => {
            said_departed(
                told,
                Priority::Error,
                format!(
                    "the dataset {dataset}'s record of what atomos gave it cannot be read, and \
                     nothing of its profile is given: {why}"
                ),
            );
            return None;
        }
    };
    let gives = properties
        .iter()
        .enumerate()
        .map(|(at, (property, value))| {
            let found = found.get(at).and_then(Option::as_deref);
            giving(property, value, record.of(dataset, property), found)
        })
        .collect();
    Some((record, gives))
}

/// The dataset `dataset`'s own record once a start gave it `properties`:
/// each property's value where ZFS holds it as given, or the start set it
/// (`done` of it [`Giving::Kept`] or [`Giving::Given`]), and what the
/// record `before` held of it otherwise -- one left as a person set it, or
/// one ZFS refused (`done` of it none). Only `properties`: the entries of
/// a property no longer given, or of another dataset, go.
#[must_use]
pub fn rewritten(
    dataset: &str,
    properties: &[(String, String)],
    before: &Given,
    done: &[Option<Giving>],
) -> Given {
    let mut after = Given::default();
    for (at, (property, value)) in properties.iter().enumerate() {
        let kept = match done.get(at).copied().flatten() {
            Some(Giving::Kept | Giving::Given) => Some(value.as_str()),
            Some(Giving::Departed) | None => before.of(dataset, property),
        };
        if let Some(kept) = kept {
            after.give(dataset, property, kept);
        }
    }
    after
}

/// What a start says of the dataset `dataset`'s property `property`, which
/// ZFS held as `found` and atomos gives `value`, as `giving` has it: set,
/// at the notice level, with the value before and after; left, at the
/// warning level, with what atomos gives it.
pub fn said_giving(
    told: &mut Told,
    dataset: &str,
    (property, value, found): (&str, &str, Option<&str>),
    giving: Giving,
) {
    let wanted = read_back(property, value);
    match giving {
        Giving::Kept => {}
        Giving::Given => told.say(
            Priority::Notice,
            &POOL_PROPERTY_GIVEN,
            format!(
                "the dataset {dataset}'s {property} is set from {} to {wanted}, as its \
                 configuration now gives it",
                unread(found)
            ),
        ),
        Giving::Departed => said_departed(
            told,
            Priority::Warning,
            format!(
                "the dataset {dataset} has {property} {}, not {wanted} as atomos gave it: set \
                 otherwise since, it is left as it is",
                unread(found)
            ),
        ),
    }
}

/// Says in `told`, at `priority`, that a property atomos gives a pool or
/// one of its datasets is not as it gives it, `line` saying which, what it
/// was found to be and what atomos gives it: the one place
/// [`POOL_PROPERTY_DEPARTED`] is said (C-WARNINGS-2), by the checks, the
/// import and key units alike. Where that fails the act, its caller fails
/// it ([`Told::failing`]).
#[track_caller]
pub fn said_departed(told: &mut Told, priority: Priority, line: String) {
    told.say(priority, &POOL_PROPERTY_DEPARTED, line);
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_zfs_model::state::Room;

    use super::{
        Given, Giving, LONGEST_RECORD, Read, giving, judged, planned, profiled, read_back,
        rewritten, said_giving,
    };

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
            datasets: Vec::new(),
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
        let held = judged("data", ("wait", &root, &[]), 10, &given());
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
                judged("data", ("wait", &root, &[]), 10, &read).failed(),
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
            said(&judged("data", ("wait", &root, &[]), 10, &flash)),
            [(
                Priority::Error,
                "the pool data's headroom keeps 50 bytes, not 10% of its room of 1000 bytes, 100"
                    .to_owned()
            )]
        );
        assert!(!judged("data", ("wait", &root, &[]), 5, &flash).failed());
        let departed = Read {
            failmode: Some("continue".to_owned()),
            root: vec![Some("off".to_owned()), None],
            headroom: None,
            ..given()
        };
        let told = judged("data", ("wait", &root, &[]), 10, &departed);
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
            said(&judged("data", ("wait", &root, &[]), 10, &roomless)),
            [(
                Priority::Error,
                "the pool data's room cannot be read: its headroom's share of it is not judged"
                    .to_owned()
            )]
        );
        assert_eq!(read_back("acltype", "posixacl"), "posix");
        assert_eq!(read_back("setuid", "off"), "off");
    }

    /// Verifies: roadmap M19.20 (each dataset's profile read back and
    /// judged). Technique: decision table over a dataset's property as
    /// given, departed and unread, and a record size by its spelling.
    /// Oracle: specification (zfsprops(7): `recordsize` a number of bytes,
    /// which `128K` and `1M` write; ZFS's library answers it in bytes).
    #[test]
    fn each_dataset_is_as_given_only_where_each_property_of_its_profile_is() {
        assert_eq!(read_back("recordsize", "128K"), "131072");
        assert_eq!(read_back("recordsize", "1M"), "1048576");
        assert_eq!(read_back("recordsize", "131072"), "131072");
        assert_eq!(read_back("recordsize", "lots"), "lots");
        assert_eq!(read_back("logbias", "latency"), "latency");
        let root = root();
        let named = crate::datasets::Named::all_of(&[
            "data/db",
            "recordsize=32K",
            "logbias=latency",
            "data/srv",
            "compression=lz4",
        ])
        .expect("datasets");
        let read = |db: [Option<&str>; 2], srv: Option<&str>| Read {
            datasets: vec![
                db.iter().map(|one| one.map(str::to_owned)).collect(),
                vec![srv.map(str::to_owned)],
            ],
            ..given()
        };
        let held = judged(
            "data",
            ("wait", &root, &named),
            10,
            &read([Some("32768"), Some("latency")], Some("lz4")),
        );
        assert!(!held.failed());
        assert!(
            said(&held)[0]
                .1
                .ends_with("; each of its 2 datasets' profile")
        );
        let departed = judged(
            "data",
            ("wait", &root, &named),
            10,
            &read([Some("131072"), None], Some("lz4")),
        );
        assert_eq!(
            said(&departed),
            [
                (
                    Priority::Error,
                    "the pool data's dataset data/db has recordsize 131072, not 32768".to_owned()
                ),
                (
                    Priority::Error,
                    "the pool data's dataset data/db has logbias unread, not latency".to_owned()
                ),
            ]
        );
        let unasked = Read {
            datasets: Vec::new(),
            ..given()
        };
        assert!(judged("data", ("wait", &root, &named), 10, &unasked).failed());
    }

    /// Verifies: M19.20 (a dataset's profile judged alone, nothing of its
    /// pool's). Technique: partition -- each property as given, one
    /// otherwise, one unread. Oracle: specification.
    #[test]
    fn a_dataset_s_profile_is_judged_alone() {
        let named =
            crate::datasets::Named::all_of(&["data/db", "recordsize=32K", "logbias=latency"])
                .expect("a dataset");
        let read = |values: [Option<&str>; 2]| {
            vec![values.iter().map(|one| one.map(str::to_owned)).collect()]
        };
        let held = profiled(&named, &read([Some("32768"), Some("latency")]));
        assert!(!held.failed());
        assert_eq!(
            said(&held),
            [(
                Priority::Info,
                "the dataset data/db is as atomos gives it: recordsize=32768 logbias=latency"
                    .to_owned()
            )]
        );
        let departed = profiled(&named, &read([Some("131072"), None]));
        assert!(departed.failed());
        assert_eq!(
            said(&departed),
            [
                (
                    Priority::Error,
                    "the dataset data/db has recordsize 131072, not 32768".to_owned()
                ),
                (
                    Priority::Error,
                    "the dataset data/db has logbias unread, not latency".to_owned()
                ),
            ]
        );
        assert!(profiled(&named, &[]).failed());
    }

    /// Verifies: D-20261223-0423-2 and roadmap M19.20 (a property is set
    /// only where the configuration changed it since atomos last gave it;
    /// one set otherwise since is said and left). Technique: decision
    /// table over what ZFS holds (as given, otherwise, unread) and what
    /// atomos last gave (the same, another value, nothing), the value
    /// read back by OpenZFS's name of it. Oracle: specification (the
    /// coordinator's ruling 1 on poolproperties' review, decision 3).
    #[test]
    fn a_property_is_set_only_where_its_configuration_changed_it_and_a_departure_is_left() {
        use Giving::{Departed, Given as Set, Kept};
        // ZFS answers a record size in bytes: 32K is 32768.
        let rows = [
            // (last given, found, what the start does)
            (Some("32K"), Some("32768"), Kept),
            (None, Some("32768"), Kept),
            (Some("128K"), Some("32768"), Kept),
            (Some("32K"), Some("65536"), Departed),
            (Some("32K"), None, Departed),
            (Some("128K"), Some("131072"), Set),
            (None, Some("131072"), Set),
            (None, None, Set),
        ];
        for (given, found, does) in rows {
            assert_eq!(
                giving("recordsize", "32K", given, found),
                does,
                "{given:?} {found:?}"
            );
        }
        // Read back as OpenZFS names the value: posixacl is shown posix.
        assert_eq!(giving("acltype", "posixacl", None, Some("posix")), Kept);
        assert_eq!(
            giving("acltype", "posixacl", Some("posixacl"), Some("off")),
            Departed
        );
    }

    /// Verifies: D-20261223-0423-2 (a property set is said at the notice
    /// level with its value before and after; one left, at the warning
    /// level with what atomos gives it; one kept, not at all). Technique:
    /// equivalence partitioning, one of each. Oracle: specification.
    #[test]
    fn what_a_start_gives_or_leaves_is_said_with_the_value_before_and_after() {
        let mut told = super::Told::default();
        for giving in [Giving::Given, Giving::Departed, Giving::Kept] {
            said_giving(
                &mut told,
                "data/srv",
                ("recordsize", "32K", Some("131072")),
                giving,
            );
        }
        let lines = told.lines();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(lines[0].0, Priority::Notice);
        assert!(
            lines[0]
                .2
                .contains("data/srv's recordsize is set from 131072 to 32768"),
            "{lines:?}"
        );
        assert_eq!(lines[1].0, Priority::Warning);
        assert!(
            lines[1]
                .2
                .contains("data/srv has recordsize 131072, not 32768"),
            "{lines:?}"
        );
        assert!(!told.failed());
    }

    /// Verifies: roadmap M19.20 (the record of what atomos gave reads back
    /// as it was written, and a word of another form gives nothing).
    /// Technique: round trip, and error guessing on malformed words.
    /// Oracle: invariant.
    #[test]
    fn the_record_of_what_atomos_gave_reads_back_as_written() {
        let mut given = Given::default();
        given.give("data/srv", "recordsize", "32K");
        given.give("data", "acltype", "posixacl");
        given.give("data/srv", "compression", "lz4");
        let written = given.written();
        assert_eq!(
            written,
            "data@acltype=posixacl data/srv@compression=lz4 data/srv@recordsize=32K"
        );
        assert_eq!(Given::read(&written), given);
        assert_eq!(given.of("data/srv", "recordsize"), Some("32K"));
        assert_eq!(given.of("data", "recordsize"), None);
        let read = Given::read("@x=1 data@=1 data noequals@x data/a@b=c");
        assert_eq!(read.written(), "data/a@b=c");
        assert_eq!(Given::read(""), Given::default());
    }

    /// The properties of a dataset's profile as a start is handed them.
    fn profile(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// Verifies: D-20261223-0423-2 (a record that cannot be read gives
    /// nothing: every property set by hand would otherwise be set back, as
    /// if its configuration had changed it). Technique: equivalence
    /// partitioning -- a record read, none, one that cannot be read.
    /// Oracle: specification (the interdiff review of poolproperties,
    /// finding 2).
    #[test]
    fn a_record_that_cannot_be_read_gives_nothing_and_is_said() {
        let given = profile(&[("recordsize", "128K")]);
        let found = [Some("65536".to_owned())];
        let mut told = super::Told::default();
        let read = planned(
            "data/srv",
            &given,
            (Ok(Some("data/srv@recordsize=128K")), &found),
            &mut told,
        );
        assert_eq!(read.map(|(_, gives)| gives), Some(vec![Giving::Departed]));
        let none = planned("data/srv", &given, (Ok(None), &found), &mut told);
        assert_eq!(none.map(|(_, gives)| gives), Some(vec![Giving::Given]));
        assert!(told.lines().is_empty(), "{:?}", told.lines());
        let unread = planned(
            "data/srv",
            &given,
            (Err("the list cannot be read"), &found),
            &mut told,
        );
        assert_eq!(unread, None);
        let lines = told.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].0, Priority::Error);
        assert!(
            lines[0]
                .2
                .contains("data/srv's record of what atomos gave it cannot be read"),
            "{lines:?}"
        );
        // Inherited from the dataset above, the record names that
        // dataset's entries alone, and gives this one nothing recorded.
        let inherited = planned(
            "data/srv",
            &given,
            (Ok(Some("data@recordsize=128K")), &found),
            &mut told,
        );
        assert_eq!(inherited.map(|(_, gives)| gives), Some(vec![Giving::Given]));
    }

    /// Verifies: D-20270101-1950 with D-20261223-0423-2 (a pool whose
    /// creation a cut left unfinished, finished by the next start, has a
    /// root without the record of what atomos gave it, and neither its
    /// root's properties: the import gives it them once, as it gives a
    /// created root's). Technique: equivalence partitioning -- a root
    /// that holds ZFS's own values, as a finish leaves it and as this tree
    /// creates one (the creating act gives the root the datasets' record
    /// alone, and the first import its properties), and a root created
    /// with them already set (the record alone missing); each without a
    /// record. Oracle: specification (the lane note of simpler-r90,
    /// finding simpler-r90-2: a finished root's properties equal a created
    /// root's). Breaker: a root without a record passed over, or its
    /// properties taken as set by hand -- the finished root keeps ZFS's
    /// own values.
    #[test]
    fn a_root_a_finish_leaves_without_its_record_is_given_as_a_created_root_is() {
        let root = profile(&[
            ("canmount", "off"),
            ("mountpoint", "legacy"),
            ("setuid", "off"),
            ("devices", "off"),
            ("dnodesize", "auto"),
            ("redundant_metadata", "all"),
        ]);
        let zfs_s_own = ["on", "/data", "on", "on", "legacy", "all"];
        let as_given = ["off", "legacy", "off", "off", "auto", "all"];
        // One start's import of the root `data`, which ZFS holds `found`
        // of: what it holds after, its record, and how many values it set.
        let start = |found: [&str; 6]| {
            let found: Vec<Option<String>> = found
                .iter()
                .map(|value| Some((*value).to_owned()))
                .collect();
            let mut told = super::Told::default();
            let (before, steps) =
                planned("data", &root, (Ok(None), &found), &mut told).expect("no record is read");
            let held: Vec<Option<String>> = steps
                .iter()
                .zip(&root)
                .zip(&found)
                .map(|((giving, (property, value)), found)| {
                    said_giving(
                        &mut told,
                        "data",
                        (property, value, found.as_deref()),
                        *giving,
                    );
                    match giving {
                        Giving::Given => Some(value.clone()),
                        Giving::Kept | Giving::Departed => found.clone(),
                    }
                })
                .collect();
            let done: Vec<Option<Giving>> = steps.iter().copied().map(Some).collect();
            let record = rewritten("data", &root, &before, &done).written();
            (held, record, told.lines().len())
        };
        let finished = start(zfs_s_own);
        let created_with_them = start(as_given);
        let configured: Vec<Option<String>> = as_given
            .iter()
            .map(|value| Some((*value).to_owned()))
            .collect();
        assert_eq!(
            finished.0, configured,
            "the finished root keeps ZFS's own values"
        );
        assert_eq!(
            (&finished.0, &finished.1),
            (&created_with_them.0, &created_with_them.1)
        );
        assert_eq!(
            finished.1,
            "data@canmount=off data@devices=off data@dnodesize=auto data@mountpoint=legacy \
             data@redundant_metadata=all data@setuid=off"
        );
        // Each value set is said, once; one ZFS already holds is not.
        assert_eq!((finished.2, created_with_them.2), (5, 0));
    }

    /// Verifies: roadmap M19.20 and D-20261223-0423-2 (each dataset's
    /// record holds its own properties alone, those given now, and so
    /// stays within what ZFS keeps of a user property, whatever the pool
    /// held before). Technique: boundary value -- a record of sixty
    /// datasets past the bound, and the longest name and every property
    /// a dataset can be given. Oracle: specification (zfsprops(7): a user
    /// property's value up to 8192 bytes; the interdiff review of
    /// poolproperties, finding 1).
    #[test]
    fn a_dataset_s_record_holds_its_own_properties_given_now_within_the_bound() {
        let mut past = Given::default();
        for n in 0..60 {
            for property in [
                "recordsize",
                "compression",
                "logbias",
                "primarycache",
                "quota",
            ] {
                past.give(
                    &format!("data/service-{n:02}-with-a-long-name"),
                    property,
                    "value",
                );
            }
        }
        past.give("data/srv", "recordsize", "128K");
        past.give("data/srv", "copies", "2");
        assert!(past.written().len() > LONGEST_RECORD);
        let given = profile(&[("recordsize", "32K"), ("compression", "lz4")]);
        let after = rewritten(
            "data/srv",
            &given,
            &past,
            &[Some(Giving::Given), Some(Giving::Kept)],
        );
        // Its own entries alone: no other dataset's, and no `copies`, which
        // it is no longer given.
        assert_eq!(
            after.written(),
            "data/srv@compression=lz4 data/srv@recordsize=32K"
        );
        // One left as a person set it, or refused, keeps what atomos last
        // gave it, or nothing where it never gave it.
        let left = rewritten("data/srv", &given, &past, &[Some(Giving::Departed), None]);
        assert_eq!(left.written(), "data/srv@recordsize=128K");
        // The longest name ZFS takes and every property atomos gives a
        // dataset, each at a long value, fit.
        let longest = format!("data/{}", "d".repeat(250));
        let every: Vec<(String, String)> = [
            "recordsize",
            "compression",
            "logbias",
            "primarycache",
            "secondarycache",
            "dnodesize",
            "redundant_metadata",
            "special_small_blocks",
            "quota",
            "refquota",
            "direct",
            "copies",
            "sync",
            "acltype",
            "xattr",
            "atime",
            "setuid",
            "devices",
            "mountpoint",
            "canmount",
        ]
        .iter()
        .map(|name| ((*name).to_owned(), "18446744073709551615".to_owned()))
        .collect();
        let all = rewritten(
            &longest,
            &every,
            &Given::default(),
            &vec![Some(Giving::Given); every.len()],
        );
        assert!(
            all.written().len() <= LONGEST_RECORD,
            "{}",
            all.written().len()
        );
    }
}
