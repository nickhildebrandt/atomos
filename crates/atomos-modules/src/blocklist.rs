// SPDX-License-Identifier: Apache-2.0

//! `blocklist` -- the kernel modules no atomos machine loads, and no image
//! carries.
//!
//! One list, read three ways:
//!
//! - **Not shipped.** dpkg leaves each module's file out of the kernel's
//!   package as it unpacks it, by a `path-exclude` of [`crate::apt`]'s
//!   (the owner, 2026-12-20): nothing is deleted from what a package laid
//!   (§12a), the files never arrive, and the kernel's own `postinst` lists
//!   the modules that did with `depmod`, so `modules.dep` and its siblings
//!   name no module that is not there.
//! - **Proven not missed.** After the kernel is installed, [`crate::kernel`]
//!   reads every module that stayed for the modules it needs, as the kernel's
//!   build wrote them into its `.modinfo`, and refuses an image in which a
//!   module that stayed needs one that did not: dropping a module never
//!   breaks another.
//! - **Refused by name and by alias**, by `modprobe`, through
//!   [`crate::hardening`]'s file in `/etc/modprobe.d` -- defence in depth
//!   for a module that reaches the image another way.
//!
//! The categories are the owner's (Q-064, Q-074); the names are the Debian
//! kernel's, each root with everything that depends on it.

/// What no atomos machine loads, by category, with the reason each category is
/// here.
///
/// Signed is not the same as wanted: every one of these is a Debian module
/// with a Debian signature, and every one of them is attack surface on a
/// machine that has no use for it. The categories are the owner's (Q-064); the
/// names are the Debian kernel's, each root with everything that depends on it.
pub const BLOCKED: &[(&str, &[&str])] = &[
    (
        "network protocols no atomos machine speaks and no hardware needs, and \
         the drivers that exist only to carry them. CAN, ATM, 802.15.4, NFC, \
         Phonet, L2TP and qrtr are not here: each is also how a real device talks",
        &[
            // Transports nothing here uses, each a history of remote bugs.
            "dccp",
            "dccp_diag",
            "dccp_ipv4",
            "dccp_ipv6",
            "sctp",
            "sctp_diag",
            "rds",
            "rds_rdma",
            "rds_tcp",
            "tipc",
            "tipc_diag",
            "kcm",
            "smc",
            "smc_diag",
            "llc2",
            // AppleTalk, and the 802.2 helpers only it and IPX use. `llc`
            // itself stays: the bridge's spanning tree needs it.
            "appletalk",
            "psnap",
            "p8022",
            // AFS's transport, and the filesystem that is its only user.
            "rxrpc",
            "kafs",
            // Amateur radio, and the drivers that exist only to carry it.
            "ax25",
            "netrom",
            "rose",
            "6pack",
            "baycom_par",
            "baycom_ser_fdx",
            "baycom_ser_hdx",
            "bpqether",
            "hdlcdrv",
            "mkiss",
            "yam",
        ],
    ),
    (
        "FireWire: a bus with direct memory access and no use on these machines. \
         Thunderbolt is not here -- docks and displays use it",
        &[
            "firewire-core",
            "firewire-ohci",
            "firewire-sbp2",
            "firewire-net",
            "sbp_target",
            "firedtv",
            "snd-firewire-lib",
            "snd-bebob",
            "snd-dice",
            "snd-fireface",
            "snd-firewire-digi00x",
            "snd-firewire-motu",
            "snd-firewire-tascam",
            "snd-fireworks",
            "snd-isight",
            "snd-oxfw",
        ],
    ),
    (
        "old filesystems a machine has no reason to mount, and whose parsers are \
         a way in for a crafted disk. squashfs is not here: the image is one. \
         Nor is udf: DVDs, Blu-ray discs and Windows' installation media are \
         UDF, and udisks mounts it read-only alone (Q-636)",
        &[
            // Not built in Debian's kernel today; listed so that it stays out
            // if it ever is.
            "cramfs",
            // Built, and refused: a Mac's HFS and HFS+ among them, which stay
            // blocked (Q-636).
            "freevxfs", "jffs2", "hfs", "hfsplus", "gfs2",
            // And the rest of the exotic ones no atomos machine mounts (Q-074).
            "adfs", "affs", "befs", "bfs", "efs", "hpfs", "minix", "nilfs2", "omfs", "qnx4", "qnx6",
            "romfs", "sysv", "ufs",
        ],
    ),
    (
        "a virtual video device for testing drivers, which has been the way in \
         for more than one privilege escalation",
        &["vivid"],
    ),
];

/// Every name [`BLOCKED`] lists, in its order.
pub fn names() -> impl Iterator<Item = &'static str> {
    BLOCKED
        .iter()
        .flat_map(|(_, modules)| modules.iter().copied())
}

/// A module's name as the kernel and `modprobe` compare it: a `-` and a `_`
/// are one character to both.
#[must_use]
pub fn normalised(name: &str) -> String {
    name.replace('-', "_")
}

/// Whether `name`, spelt with dashes or underscores, is a module
/// [`BLOCKED`] lists.
#[must_use]
pub fn blocked(name: &str) -> bool {
    let name = normalised(name);
    names().any(|blocked| normalised(blocked) == name)
}

#[cfg(test)]
mod tests {
    use super::{BLOCKED, blocked, names, normalised};

    #[test]
    fn a_name_is_blocked_however_its_separators_are_spelt() {
        assert!(blocked("firewire-core"));
        assert!(blocked("firewire_core"));
        assert!(blocked("snd_firewire_lib"));
        assert!(blocked("sbp-target"));
        assert!(!blocked("squashfs"));
        assert!(!blocked("firewire"));
        // UDF is mounted, read-only (Q-636); HFS+ is not.
        assert!(!blocked("udf"));
        assert!(blocked("hfsplus"));
        assert_eq!(normalised("snd-firewire-lib"), "snd_firewire_lib");
    }

    #[test]
    fn every_name_is_listed_once_and_every_category_says_why() {
        let mut seen: Vec<String> = names().map(normalised).collect();
        let listed = seen.len();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), listed, "a module listed twice");
        assert_eq!(
            listed,
            BLOCKED
                .iter()
                .map(|(_, modules)| modules.len())
                .sum::<usize>()
        );
        for (why, modules) in BLOCKED {
            assert!(!why.is_empty() && !modules.is_empty(), "{why}");
        }
    }
}
