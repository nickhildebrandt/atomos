// SPDX-License-Identifier: Apache-2.0

//! The leases each network's Kea holds, said at the end of every round: a
//! measured line of each, no claim and no verdict of the daemon's. Whoever
//! runs the machine compares the rounds (the test kit's
//! `atomos_testkit::qemu` judges every run with more than one): a pool
//! that grows from round to round fills, and turns new clients away --
//! the release tier's protection run of 2027-01-01 found the voice
//! network's full by its ninth round, its prober's leases never given
//! back.
//!
//! Read from Kea's own record, its lease file, as the ingress program
//! reads it ([`atomos_ingress_definition::leases`]): the last line of each
//! address is its lease now, never the file's count of lines. Only the
//! leases of the clients the prober makes count ([`of_the_prober`]): a
//! machine a test joins to a network later takes one of its own, which is
//! no lease kept. Each network
//! Kea serves has a configuration of its own, `kea-dhcp4-<network>.conf`
//! ([`atomos_config`]'s `kea_configuration`), which names the network --
//! one whose Kea has written no lease yet holds none.
//!
//! Each line says as well whether that record outlives a start: on a
//! machine without storage Kea's state directory is memory, and the count
//! starts anew at every start.

use std::path::{Path, PathBuf};

use atomos_ingress_definition::leases;

use crate::probe::hardware::of_the_prober;

/// What begins every line, so that whoever compares the rounds finds them
/// among the daemon's.
pub(crate) const MARK: &str = "TESTD leases";

/// The magic number memory's file system is known by to `statfs(2)`:
/// `TMPFS_MAGIC` (`linux/magic.h`).
const MEMORY: i64 = 0x0102_1994;

/// Where a machine's Kea is configured, and where it keeps its leases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Places {
    /// The configurations, `/etc/kea`.
    pub(crate) configuration: PathBuf,
    /// The state directory, `/var/lib/kea`.
    pub(crate) state: PathBuf,
}

impl Places {
    /// The machine's own.
    pub(crate) fn machine() -> Self {
        Self {
            configuration: PathBuf::from("/etc/kea"),
            state: PathBuf::from("/var/lib/kea"),
        }
    }
}

/// The networks whose Kea is configured in `configuration`, in the order
/// of their names: none where nothing is configured.
fn served(configuration: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(configuration) else {
        return Vec::new();
    };
    let mut out: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let network = name.strip_prefix("kea-dhcp4-")?.strip_suffix(".conf")?;
            (!network.is_empty()).then(|| network.to_owned())
        })
        .collect();
    out.sort();
    out
}

/// The lines said at a round's end, at `now`, in seconds since the epoch:
/// `TESTD leases <network> <held> <kept|forgotten>` for each network Kea
/// is configured for in `places`, `held` the leases its record holds of
/// the clients the prober makes ([`of_the_prober`]),
/// `forgotten` where the record is memory (`on_memory`), which a start
/// does not keep.
pub(crate) fn said(places: &Places, now: u64, on_memory: bool) -> Vec<String> {
    let kept = if on_memory { "forgotten" } else { "kept" };
    served(&places.configuration)
        .into_iter()
        .map(|network| {
            let texts = leases::load(&leases::files(&leases::of(&places.state, &network)));
            let held = leases::leases(&texts, now)
                .values()
                .filter(|lease| lease.hardware.is_some_and(of_the_prober))
                .count();
            format!("{MARK} {network} {held} {kept}")
        })
        .collect()
}

/// Whether `state` is memory, as `statfs(2)` says: a directory that is
/// not there, or cannot be asked, is no memory of Kea's.
pub(crate) fn on_memory(state: &Path) -> bool {
    atomos_syscall::fs::statfs(state).is_ok_and(|found| found.f_type == MEMORY)
}

/// The lines the machine's own Kea says now ([`said`]).
pub(crate) fn said_now() -> Vec<String> {
    let places = Places::machine();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    said(&places, now, on_memory(&places.state))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{MEMORY, Places, on_memory, said};

    /// Kea's memfile header (Kea 2.6's `lease4` columns).
    const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,\
                          fqdn_rev,hostname,state,user_context,pool_id\n";

    /// A lease line of `address`, held by `hardware` until `end`, of
    /// `lifetime` seconds, in `state`.
    fn line(address: &str, hardware: &str, (lifetime, end, state): (u64, u64, u8)) -> String {
        format!("{address},{hardware},,{lifetime},{end},1,0,0,,{state},,0\n")
    }

    /// Verifies: each network Kea is configured for says the leases its
    /// record holds -- the last line of each address its lease -- and
    /// whether the record outlives a start. Technique: partition -- a
    /// lease held, one given back after it was held (its lifetime nought),
    /// one ended, one declined, a network whose Kea wrote nothing, and a
    /// file that is no network's. Oracle: Kea 2.6's manual, the memfile
    /// lease database (the last line of an address is its lease).
    #[test]
    fn each_served_network_says_the_leases_its_last_lines_hold() {
        let directory = tempfile::tempdir().expect("a directory");
        let places = Places {
            configuration: directory.path().join("etc"),
            state: directory.path().join("state"),
        };
        std::fs::create_dir(&places.configuration).expect("a directory");
        std::fs::create_dir(&places.state).expect("a directory");
        for name in [
            "kea-dhcp4-voice.conf",
            "kea-dhcp4-private.conf",
            "kea-dhcp4-.conf",
            "kea-ctrl-agent.conf",
        ] {
            std::fs::write(places.configuration.join(name), "{}").expect("a configuration");
        }
        let now = 1_000;
        let mut text = HEADER.to_owned();
        text.push_str(&line(
            "10.30.0.100",
            "02:00:00:00:00:01",
            (43_200, 40_000, 0),
        ));
        text.push_str(&line(
            "10.30.0.101",
            "02:00:00:00:00:02",
            (43_200, 40_000, 0),
        ));
        // Given back: the address's last line, its lifetime nought.
        text.push_str(&line("10.30.0.101", "02:00:00:00:00:02", (0, 1_000, 0)));
        // Ended, and declined.
        text.push_str(&line("10.30.0.102", "02:00:00:00:00:03", (43_200, 999, 0)));
        text.push_str(&line(
            "10.30.0.103",
            "02:00:00:00:00:04",
            (43_200, 40_000, 1),
        ));
        // A machine's card, and a lease of no hardware address: none of
        // the prober's clients.
        text.push_str(&line(
            "10.30.0.105",
            "52:54:00:12:34:56",
            (43_200, 40_000, 0),
        ));
        text.push_str(&line("10.30.0.106", "", (43_200, 40_000, 0)));
        std::fs::write(places.state.join("kea-leases4-voice.csv"), &text).expect("leases");
        assert_eq!(
            said(&places, now, false),
            ["TESTD leases private 0 kept", "TESTD leases voice 1 kept"]
        );
        // One more taken and not given back: one more held.
        text.push_str(&line(
            "10.30.0.104",
            "02:00:00:00:00:05",
            (43_200, 40_000, 0),
        ));
        std::fs::write(places.state.join("kea-leases4-voice.csv"), &text).expect("leases");
        assert_eq!(
            said(&places, now, true),
            [
                "TESTD leases private 0 forgotten",
                "TESTD leases voice 2 forgotten"
            ]
        );
        // Nothing configured: nothing said.
        let bare = Places {
            configuration: directory.path().join("none"),
            state: directory.path().join("none"),
        };
        assert_eq!(said(&bare, now, false), Vec::<String>::new());
    }

    /// Verifies: a directory on memory is said to be so, one on storage or
    /// not there is not. Technique: partition. Oracle: statfs(2),
    /// `linux/magic.h`.
    #[test]
    fn a_state_directory_is_memory_only_where_statfs_says_so() {
        assert!(on_memory(Path::new("/dev/shm")));
        assert!(!on_memory(Path::new("/proc")));
        assert!(!on_memory(Path::new("/nonexistent/atomos-leases")));
        assert_eq!(MEMORY, 0x0102_1994);
    }

    /// Verifies: what the machine's own Kea says now is a line of
    /// [`super::MARK`]'s for each network, whatever Kea this machine has.
    /// Technique: the machine the test runs on. Oracle: the lines' grammar,
    /// docs/boot/testd.md.
    #[test]
    fn the_machine_s_own_kea_is_said_in_lines_of_the_mark() {
        for line in super::said_now() {
            let words: Vec<&str> = line.split(' ').collect();
            assert!(
                matches!(&words[..], ["TESTD", "leases", _, held, "kept" | "forgotten"] if held.parse::<u64>().is_ok()),
                "{line}"
            );
        }
    }
}
