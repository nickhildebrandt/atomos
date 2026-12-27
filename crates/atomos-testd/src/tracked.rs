// SPDX-License-Identifier: Apache-2.0

//! How full the kernel's connection table is (`tracked` on the daemon's
//! line, docs/boot/testd.md): asked before and after the prober floods the
//! machine, so that what the flood left in the table is seen where only the
//! machine sees it (measurement 0097).

use std::path::Path;

/// Where the kernel says how full its connection table is, and how large.
pub(crate) const NETFILTER: &str = "/proc/sys/net/netfilter";

/// The connections the table holds, and the most it may.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tracked {
    /// `nf_conntrack_count`.
    pub(crate) count: u64,
    /// `nf_conntrack_max`.
    pub(crate) most: u64,
}

/// The table as `netfilter` -- the kernel's `/proc/sys/net/netfilter` --
/// says it: or why it does not.
pub(crate) fn read(netfilter: &str) -> Result<Tracked, String> {
    let number = |name: &str| {
        let path = Path::new(netfilter).join(name);
        let written = std::fs::read_to_string(&path)
            .map_err(|error| format!("{}: {}", path.display(), atomos_error::said(&error)))?;
        written.trim().parse().map_err(|_| {
            format!(
                "{} says {:?}, which is no count",
                path.display(),
                written.trim()
            )
        })
    };
    Ok(Tracked {
        count: number("nf_conntrack_count")?,
        most: number("nf_conntrack_max")?,
    })
}

/// The line that says `read`'s answer.
pub(crate) fn said(read: Result<Tracked, String>) -> String {
    format!("TESTD {}", words(read))
}

/// What the line says of `read`'s answer after `TESTD `: `tracked` and the
/// two counts, or `tracked failed` and after a tab why -- the words the
/// `network` read-out says it with too.
pub(crate) fn words(read: Result<Tracked, String>) -> String {
    match read {
        Ok(Tracked { count, most }) => format!("tracked {count} {most}"),
        Err(why) => format!("tracked failed\t{why}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{Tracked, read, said};

    #[test]
    fn the_table_is_said_as_how_full_and_how_large() {
        let netfilter = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(netfilter.path().join("nf_conntrack_count"), "212\n").expect("written");
        std::fs::write(netfilter.path().join("nf_conntrack_max"), "167772\n").expect("written");
        let at = netfilter.path().to_string_lossy().into_owned();
        assert_eq!(
            read(&at),
            Ok(Tracked {
                count: 212,
                most: 167_772
            })
        );
        assert_eq!(said(read(&at)), "TESTD tracked 212 167772");
    }

    #[test]
    fn a_table_that_says_nothing_or_no_count_is_said_as_why() {
        let netfilter = tempfile::tempdir().expect("a directory of the test's own");
        let at = netfilter.path().to_string_lossy().into_owned();
        let missing = said(read(&at));
        assert!(
            missing.starts_with("TESTD tracked failed\t") && missing.contains("nf_conntrack_count"),
            "{missing}"
        );
        std::fs::write(netfilter.path().join("nf_conntrack_count"), "many\n").expect("written");
        let unread = said(read(&at));
        assert!(
            unread.contains("says \"many\", which is no count"),
            "{unread}"
        );
    }
}
