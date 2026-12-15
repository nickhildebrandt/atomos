// SPDX-License-Identifier: Apache-2.0

//! The clients that hold a lease, as Kea's lease file says (decision 0086):
//! what makes a client known to the ingress program, and so held to the
//! budgets of clients with a lease rather than the newcomers'. A client is
//! known once Kea has written its lease, and while the lease lasts; a flood
//! of made-up addresses is known only by what Kea leased it, which the
//! newcomers' budgets bound.
//!
//! Kea's memfile is a CSV file it appends a line to for every change of a
//! lease, the last line of an address its lease now (Kea's `memfile` lease
//! database): written whole again by its cleanup into `.completed`, with
//! the two it makes that from, `.2` and `.1`, between. They are read in the
//! order Kea reads them at its start -- the same files `atomos-lease-names`
//! reads -- and a lease is held where its state is the default, its
//! lifetime not nought (a released lease's), and its end still to come.
//! [`read`] reads them, purely; the afl target
//! `fuzz/targets/read_kea_leases.rs` feeds it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Kea's lease file, where Debian's Kea keeps it.
pub const LEASES: &str = "/var/lib/kea/kea-leases4.csv";

/// A hardware address, as the program keys a client by it.
pub type Hardware = [u8; 6];

/// The clients that hold a lease, by Kea's number of the subnet each lease
/// is in.
pub type Held = BTreeMap<u32, BTreeSet<Hardware>>;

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

/// A lease as its last line says it.
struct Lease {
    hardware: Option<Hardware>,
    subnet: Option<u32>,
    lasts: bool,
}

/// The columns a lease is read by, by their places in the header.
struct Columns {
    address: usize,
    hardware: usize,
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
            lifetime: at("valid_lifetime")?,
            expire: at("expire")?,
            subnet: at("subnet_id")?,
            state: at("state")?,
            fields: names.len(),
        })
    }
}

/// Who holds a lease at `now`, in seconds since the epoch, as the lease
/// files `texts` say, in the order Kea reads them: the last line of an
/// address is its lease. A file without the columns read here, or a line of
/// another number of fields than its header, is passed over.
#[must_use]
pub fn read(texts: &[String], now: u64) -> Held {
    let mut leases: BTreeMap<String, Lease> = BTreeMap::new();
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
            let number = |at: usize| fields[at].parse::<u64>().ok();
            let lasts = fields[columns.state] == "0"
                && number(columns.lifetime).is_some_and(|lifetime| lifetime > 0)
                && number(columns.expire).is_some_and(|expire| expire > now);
            leases.insert(
                fields[columns.address].to_owned(),
                Lease {
                    hardware: hardware(fields[columns.hardware]),
                    subnet: fields[columns.subnet].parse().ok(),
                    lasts,
                },
            );
        }
    }
    let mut out = Held::new();
    for lease in leases.into_values().filter(|lease| lease.lasts) {
        if let (Some(hardware), Some(subnet)) = (lease.hardware, lease.subnet) {
            out.entry(subnet).or_default().insert(hardware);
        }
    }
    out
}

/// A hardware address as Kea writes one, six bytes in hexadecimal apart by
/// colons; none for anything else.
fn hardware(written: &str) -> Option<Hardware> {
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

    use super::{files, hardware, load, read};

    /// Kea's header, as Kea 2.6 writes it.
    const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,\
                          fqdn_rev,hostname,state,user_context,pool_id";

    fn lease(address: &str, hardware: &str, lifetime: u32, expire: u64, state: u8) -> String {
        format!("{address},{hardware},01:{hardware},{lifetime},{expire},3232238080,0,0,,{state},,0")
    }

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
        assert_eq!(leases.len(), 1);
        assert_eq!(
            leases[&3_232_238_080],
            BTreeSet::from([[2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 6]])
        );
    }

    #[test]
    fn a_file_without_the_columns_is_passed_over() {
        let without = "address,hwaddr\n192.168.10.100,02:00:00:00:00:01\n".to_owned();
        assert!(read(&[without, String::new()], 0).is_empty());
        let unnumbered = [
            HEADER.to_owned(),
            "192.168.10.100,02:00:00:00:00:01,,43200,2000,ten,0,0,,0,,0".to_owned(),
        ]
        .join("\n");
        assert!(read(&[unnumbered], 0).is_empty());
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
    fn the_files_are_read_in_the_order_kea_reads_them() {
        let directory = tempfile::tempdir().expect("a directory");
        let leases = directory.path().join("kea-leases4.csv");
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
        #[test]
        fn the_reader_takes_any_input_without_a_panic(
            text in "\\PC{0,200}",
            now in any::<u64>(),
        ) {
            let _ = read(&[format!("{HEADER}\n{text}"), text], now);
        }
    }
}
