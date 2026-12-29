// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/cgroups/gsm-cgroups.c`, `src/cgroups/test.c`; ported
//! to Rust, read from the kernel's file, upstream's cases beside the port's own.
//!
//! `/proc/<pid>/cgroup` (`cgroups(7)`): the control groups a process is
//! in, as upstream's Control Group column names them
//! (`src/cgroups/gsm-cgroups.c`, `extract_name`): each path once, in order,
//! with the controllers of the hierarchies it is in after it -- `/b1 (a1,
//! a2), /b2` -- the root and a line without a path passed over, and a
//! named hierarchy's `name=` taken off. On a machine of cgroup v2 alone,
//! the one line `0::/path` is the path.
//!
//! Every byte string has a meaning, as upstream's reading gives every one
//! (§5d rule 17): this is no parser that can fail.

use std::collections::BTreeMap;

use super::lines;

/// The control groups `written` names, as upstream shows them.
#[must_use]
pub fn name(written: &[u8]) -> String {
    let mut paths: BTreeMap<&[u8], Vec<&[u8]>> = BTreeMap::new();
    for line in lines(written) {
        let mut parts = line.splitn(3, |byte| *byte == b':');
        let (Some(_), Some(controllers), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if path.trim_ascii().is_empty() || path == b"/" {
            continue;
        }
        let controllers = controllers.strip_prefix(b"name=").unwrap_or(controllers);
        let listed = paths.entry(path).or_default();
        if !controllers.is_empty() {
            listed.push(controllers);
        }
    }
    paths
        .into_iter()
        .map(|(path, mut controllers)| {
            let path = String::from_utf8_lossy(path);
            controllers.sort_unstable();
            if controllers.is_empty() {
                return path.into_owned();
            }
            let controllers: Vec<String> = controllers
                .iter()
                .map(|controller| String::from_utf8_lossy(controller).into_owned())
                .collect();
            format!("{path} ({})", controllers.join(", "))
        })
        .collect::<Vec<String>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::{any, prop_assert, proptest};

    use super::name;

    /// Upstream's own cases (`src/cgroups/test.c`), and the port's.
    #[test]
    fn a_control_group_is_named_as_upstream_names_it() {
        for (written, named) in [
            // test.c, test_cgroups_v2.
            ("", ""),
            ("0::/", ""),
            ("0::/\n", ""),
            ("0::/a\n", "/a"),
            // test.c, test_cgroups_v1_one_entry.
            ("0:a1:/b1\n", "/b1 (a1)"),
            ("0:name=a2:/b2\n", "/b2 (a2)"),
            // test.c, test_cgroups_v1_multiple_entry.
            ("1:a1:/b1\n0:a0:/b0\n", "/b0 (a0), /b1 (a1)"),
            // The port's: controllers of one path together, in order; a
            // line without its fields passed over.
            ("2:b:/x\n1:a:/x\n0::/y\n", "/x (a, b), /y"),
            ("garbage\n0:a\n0::  \n", ""),
            (
                "0::/user.slice/user-1000.slice/session-2.scope\n",
                "/user.slice/user-1000.slice/session-2.scope",
            ),
            ("0::/a:b\n", "/a:b"),
        ] {
            assert_eq!(name(written.as_bytes()), named, "{written}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_cgroup_bytes_are_named_without_a_fault(bytes in vec(any::<u8>(), 0..256)) {
            let named = name(&bytes);
            prop_assert!(named.len() <= bytes.len() * 3 + bytes.len() * 4);
        }
    }
}
