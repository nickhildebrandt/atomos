// SPDX-License-Identifier: Apache-2.0

//! The clients that hold a lease, as Kea's lease file says (decision 0086):
//! what makes a client known to the ingress program, and so held to the
//! budgets of clients with a lease rather than the newcomers'. A client is
//! known once Kea has written its lease, and while the lease lasts; a flood
//! of made-up addresses is known only by what Kea leased it, which the
//! newcomers' budgets bound.
//!
//! Each network has a Kea of its own (`atomos-kea@<network>.service`,
//! decision 0086), and each Kea its own lease file in Kea's state directory
//! ([`of`]). Kea's memfile is a CSV file it appends a line to for every
//! change of a lease, the last line of an address its lease now (Kea's `memfile` lease
//! database): written whole again by its cleanup into `.completed`, with
//! the two it makes that from, `.2` and `.1`, between. They are read in the
//! order Kea reads them at its start, and a lease is held where its state
//! is the default, its lifetime not nought (a released lease's), and its
//! end still to come. [`leases`] reads them, purely, into the leases held,
//! each whole -- what `atomos-lease-names` names -- and [`read`] who holds
//! them, from the same records; the afl target
//! `fuzz/targets/read_kea_leases.rs` feeds both.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// Kea's state directory, where Debian's Kea keeps its leases: each
/// network's Kea its own file there.
pub const STATE: &str = "/var/lib/kea";

/// The name of the lease file of the Kea of the network whose interface is
/// `interface`, in Kea's state directory.
#[must_use]
pub fn file(interface: &str) -> String {
    format!("kea-leases4-{interface}.csv")
}

/// The lease file of the Kea of the network whose interface is
/// `interface`, in Kea's state directory `directory`.
#[must_use]
pub fn of(directory: &Path, interface: &str) -> PathBuf {
    directory.join(file(interface))
}

/// A hardware address, as the program keys a client by it.
pub type Hardware = [u8; 6];

/// The clients that hold a lease, and when the first of those leases ends.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Held {
    /// The hardware addresses that hold a lease, by Kea's number of the
    /// subnet each lease is in.
    pub clients: BTreeMap<u32, BTreeSet<Hardware>>,
    /// When the first of their leases ends, in seconds since the epoch: the
    /// moment a client is no longer known although Kea wrote nothing. None
    /// where nobody holds a lease.
    pub until: Option<u64>,
}

/// The files Kea reads its leases from at its start, `leases` the one it
/// writes to now, in the order it reads them: the file its cleanup made,
/// or the two it makes that from, then `leases` itself -- those of them
/// that are there.
#[must_use]
pub fn files(leases: &Path) -> Vec<PathBuf> {
    let beside = |suffix: &str| {
        let mut name = leases.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    let completed = beside(".completed");
    let mut out = if completed.is_file() {
        vec![completed]
    } else {
        [beside(".2"), beside(".1")]
            .into_iter()
            .filter(|path| path.is_file())
            .collect()
    };
    if leases.is_file() {
        out.push(leases.to_path_buf());
    }
    out
}

/// A lease Kea holds, whole, as its last line says it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lease {
    /// The address leased.
    pub address: Ipv4Addr,
    /// The client's hardware address, where Kea wrote one of six bytes.
    pub hardware: Option<Hardware>,
    /// The host name the client asked for, as Kea wrote it: empty where it
    /// asked for none. The client's words, held to nothing here.
    pub hostname: String,
    /// Kea's number of the subnet the lease is in.
    pub subnet: u32,
    /// When the client was last given it, in seconds since the epoch:
    /// Kea's `expire` less its `valid_lifetime`, its client's last
    /// transmission.
    pub start: u64,
    /// When it ends, in seconds since the epoch: Kea's `expire`.
    pub end: u64,
}

/// The columns a lease is read by, by their places in the header.
struct Columns {
    address: usize,
    hardware: usize,
    hostname: usize,
    lifetime: usize,
    expire: usize,
    subnet: usize,
    state: usize,
    fields: usize,
}

impl Columns {
    /// The places of the columns `header` names, where it names each.
    fn of(header: &str) -> Option<Self> {
        let names: Vec<&str> = header.trim_end_matches('\r').split(',').collect();
        let at = |name: &str| names.iter().position(|each| *each == name);
        Some(Self {
            address: at("address")?,
            hardware: at("hwaddr")?,
            hostname: at("hostname")?,
            lifetime: at("valid_lifetime")?,
            expire: at("expire")?,
            subnet: at("subnet_id")?,
            state: at("state")?,
            fields: names.len(),
        })
    }
}

/// The leases held at `now`, in seconds since the epoch, as the lease files
/// `texts` say, in the order Kea reads them: the last line of an address is
/// its lease, which is held where its state is the default, its lifetime
/// above nought and its end still to come. A file without the columns read
/// here, a line of another number of fields than its header, and a line
/// whose address is none are passed over; a line whose subnet, lifetime or
/// end is no number is an address whose lease is not held.
#[must_use]
pub fn leases(texts: &[String], now: u64) -> BTreeMap<Ipv4Addr, Lease> {
    let mut last: BTreeMap<Ipv4Addr, Option<Lease>> = BTreeMap::new();
    for text in texts {
        let mut lines = text.lines();
        let Some(columns) = lines.next().and_then(Columns::of) else {
            continue;
        };
        for line in lines {
            let fields: Vec<&str> = line.trim_end_matches('\r').split(',').collect();
            if fields.len() != columns.fields {
                continue;
            }
            let Ok(address) = fields[columns.address].parse::<Ipv4Addr>() else {
                continue;
            };
            let number = |at: usize| fields[at].parse::<u64>().ok();
            let lease = match (
                fields[columns.subnet].parse::<u32>().ok(),
                number(columns.lifetime),
                number(columns.expire),
            ) {
                (Some(subnet), Some(lifetime), Some(end))
                    if fields[columns.state] == "0" && lifetime > 0 && end > now =>
                {
                    Some(Lease {
                        address,
                        hardware: hardware(fields[columns.hardware]),
                        hostname: fields[columns.hostname].to_owned(),
                        subnet,
                        start: end.saturating_sub(lifetime),
                        end,
                    })
                }
                _ => None,
            };
            last.insert(address, lease);
        }
    }
    last.into_iter()
        .filter_map(|(address, lease)| lease.map(|lease| (address, lease)))
        .collect()
}

/// Who holds a lease at `now`, in seconds since the epoch, and until when
/// the first of them does: the [`leases`] `texts` hold whose client Kea
/// wrote a hardware address of.
#[must_use]
pub fn read(texts: &[String], now: u64) -> Held {
    let mut out = Held::default();
    for lease in leases(texts, now).into_values() {
        if let Some(hardware) = lease.hardware {
            out.clients
                .entry(lease.subnet)
                .or_default()
                .insert(hardware);
            out.until = Some(out.until.map_or(lease.end, |until| until.min(lease.end)));
        }
    }
    out
}

/// A hardware address as Kea writes one, six bytes in hexadecimal apart by
/// colons; none for anything else.
#[must_use]
pub fn hardware(written: &str) -> Option<Hardware> {
    let mut out = [0_u8; 6];
    let mut parts = written.split(':');
    for byte in &mut out {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// A hardware address written as Kea writes one, and [`hardware`] reads it:
/// six bytes in lower-case hexadecimal apart by colons.
#[must_use]
pub fn written(hardware: &Hardware) -> String {
    hex::encode(hardware)
        .as_bytes()
        .chunks(2)
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join(":")
}

/// The lease files `files` names, loaded: one that cannot be read is
/// passed over, as one Kea has not written yet.
#[must_use]
pub fn load(files: &[PathBuf]) -> Vec<String> {
    files
        .iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{Held, Lease, files, hardware, leases, load, read, written};

    /// Kea's header, as Kea 2.6 writes it.
    const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,\
                          fqdn_rev,hostname,state,user_context,pool_id";

    fn lease(address: &str, hardware: &str, lifetime: u32, expire: u64, state: u8) -> String {
        format!("{address},{hardware},01:{hardware},{lifetime},{expire},3232238080,0,0,,{state},,0")
    }

    /// Verifies: REQ-FIREWALL-141. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_lease_is_held_by_its_last_line_while_it_lasts() {
        let first = [
            HEADER.to_owned(),
            lease("192.168.10.100", "02:00:00:00:00:01", 43200, 2_000, 0),
            lease("192.168.10.101", "02:00:00:00:00:02", 43200, 2_000, 0),
            lease("192.168.10.102", "02:00:00:00:00:03", 43200, 900, 0),
            lease("192.168.10.103", "02:00:00:00:00:04", 43200, 2_000, 1),
            lease("192.168.10.104", "02:00:00:00:00:05", 43200, 2_000, 0),
        ]
        .join("\n");
        // The second file: the first lease released, the fifth's address
        // handed to another client.
        let second = [
            HEADER.to_owned(),
            lease("192.168.10.100", "02:00:00:00:00:01", 0, 2_000, 0),
            lease("192.168.10.104", "02:00:00:00:00:06", 43200, 3_000, 0),
            "192.168.10.105,02:00:00:00:00:07".to_owned(),
            lease("192.168.10.106", "02:00:00:00:00", 43200, 3_000, 0),
        ]
        .join("\r\n");
        let leases = read(&[first, second], 1_000);
        assert_eq!(leases.clients.len(), 1);
        assert_eq!(
            leases.clients[&3_232_238_080],
            BTreeSet::from([[2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 6]])
        );
        // The first of the two held ends at 2,000; the one that ended at
        // 900 and the released one are no one's.
        assert_eq!(leases.until, Some(2_000));
        assert_eq!(read(&[HEADER.to_owned()], 0), Held::default());
    }

    /// Verifies: REQ-FIREWALL-141. Technique: partition. Oracle: specification.
    #[test]
    fn a_lease_is_read_whole_with_the_name_its_client_asked_for() {
        // Kea's columns by their names in its header (Kea's memfile, its
        // CSV header the specification): the address, the card, the host
        // name, the subnet, and from `expire` and `valid_lifetime` when it
        // was given and when it ends.
        let text = [
            HEADER.to_owned(),
            "192.168.10.100,02:00:00:00:00:01,,3600,5000,3232238080,0,0,laptop.,0,,0".to_owned(),
            // No card Kea wrote of six bytes: a lease all the same.
            "192.168.10.101,,01:02,3600,5000,7,0,0,,0,,0".to_owned(),
            // A subnet that is no number: the address is held by nobody,
            // whatever an earlier line said.
            "192.168.10.102,02:00:00:00:00:03,,3600,5000,3232238080,0,0,a,0,,0".to_owned(),
            "192.168.10.102,02:00:00:00:00:03,,3600,5000,three,0,0,a,0,,0".to_owned(),
            // An address that is none: the line passed over.
            "192.168.10,02:00:00:00:00:04,,3600,5000,3232238080,0,0,b,0,,0".to_owned(),
        ]
        .join("\n");
        let read = leases(&[text], 1_000);
        assert_eq!(
            read.into_values().collect::<Vec<_>>(),
            [
                Lease {
                    address: [192, 168, 10, 100].into(),
                    hardware: Some([2, 0, 0, 0, 0, 1]),
                    hostname: "laptop.".to_owned(),
                    subnet: 3_232_238_080,
                    start: 1_400,
                    end: 5_000,
                },
                Lease {
                    address: [192, 168, 10, 101].into(),
                    hardware: None,
                    hostname: String::new(),
                    subnet: 7,
                    start: 1_400,
                    end: 5_000,
                },
            ]
        );
        // A lifetime longer than the time since the epoch begins at it.
        let early = [
            HEADER.to_owned(),
            "192.168.10.100,02:00:00:00:00:01,,3600,60,1,0,0,,0,,0".to_owned(),
        ]
        .join("\n");
        assert_eq!(
            leases(&[early], 0)
                .into_values()
                .map(|lease| (lease.start, lease.end))
                .collect::<Vec<_>>(),
            [(0, 60)]
        );
    }

    #[test]
    fn a_file_without_the_columns_is_passed_over() {
        let without = "address,hwaddr\n192.168.10.100,02:00:00:00:00:01\n".to_owned();
        assert_eq!(read(&[without, String::new()], 0), Held::default());
        let unnumbered = [
            HEADER.to_owned(),
            "192.168.10.100,02:00:00:00:00:01,,43200,2000,ten,0,0,,0,,0".to_owned(),
        ]
        .join("\n");
        assert_eq!(read(&[unnumbered], 0), Held::default());
    }

    #[test]
    fn a_hardware_address_is_six_bytes_apart_by_colons() {
        assert_eq!(
            hardware("0A:1b:2c:3d:4e:5f"),
            Some([10, 27, 44, 61, 78, 95])
        );
        assert_eq!(hardware("0a:1b:2c:3d:4e"), None);
        assert_eq!(hardware("0a:1b:2c:3d:4e:5f:60"), None);
        assert_eq!(hardware("0a:1b:2c:3d:4e:5"), None);
        assert_eq!(hardware("0a:1b:2c:3d:4e:zz"), None);
        assert_eq!(hardware(""), None);
    }

    #[test]
    fn a_hardware_address_is_written_as_it_is_read_in_lower_case() {
        let card = [0x0a, 0x1b, 0, 0xff, 2, 0x30];
        assert_eq!(written(&card), "0a:1b:00:ff:02:30");
        assert_eq!(hardware(&written(&card)), Some(card));
    }

    #[test]
    fn each_network_s_kea_keeps_its_leases_in_a_file_of_its_own() {
        assert_eq!(super::file("guests"), "kea-leases4-guests.csv");
        assert_eq!(
            super::of(std::path::Path::new(super::STATE), "lan"),
            std::path::Path::new("/var/lib/kea/kea-leases4-lan.csv")
        );
    }

    /// Verifies: REQ-FIREWALL-141. Technique: partition. Oracle: specification.
    #[test]
    fn the_files_are_read_in_the_order_kea_reads_them() {
        let directory = tempfile::tempdir().expect("a directory");
        let leases = super::of(directory.path(), "lan");
        assert_eq!(files(&leases), Vec::<std::path::PathBuf>::new());
        for suffix in [".1", ".2", ""] {
            std::fs::write(format!("{}{suffix}", leases.display()), suffix).expect("a file");
        }
        let named: Vec<String> = files(&leases)
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        let base = leases.display().to_string();
        assert_eq!(
            named,
            [format!("{base}.2"), format!("{base}.1"), base.clone()]
        );
        std::fs::write(format!("{base}.completed"), "whole").expect("a file");
        let read_back = load(&files(&leases));
        assert_eq!(read_back, ["whole", ""]);
        assert_eq!(load(&[directory.path().join("none")]), Vec::<String>::new());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_reader_takes_any_input_without_a_panic(
            text in "\\PC{0,200}",
            now in any::<u64>(),
        ) {
            let _ = read(&[format!("{HEADER}\n{text}"), text], now);
        }
    }
}
