// SPDX-License-Identifier: Apache-2.0

//! Whether the kernel still runs the program where it was attached
//! (decision 0086): the loader's own bookkeeping says where it made a link,
//! and only the kernel says whether the link is still on that interface --
//! another process with `CAP_NET_ADMIN` may have detached it
//! (`BPF_LINK_DETACH`), which leaves the link open and its interface none.
//!
//! The kernel says it of each link in the link's file descriptor's
//! information, `/proc/self/fdinfo/<fd>`: its type, its number and, for an
//! XDP link, the interface it is on -- nought once it is detached
//! (`bpf_xdp_link_show_fdinfo`, Linux 5.9). [`read`] reads one, purely;
//! the afl target `fuzz/targets/read_link_fdinfo.rs` feeds it.

use std::collections::BTreeMap;
use std::path::Path;

/// Where the kernel tells a process about its own descriptors.
pub const DESCRIPTORS: &str = "/proc/self/fdinfo";

/// The XDP link a descriptor's information names, by its number, and the
/// interface it is on: nought where it is detached. None for what is no
/// XDP link.
#[must_use]
pub fn read(information: &str) -> Option<(u32, u32)> {
    let field = |name: &str| {
        information.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key == name).then(|| value.trim())
        })
    };
    if field("link_type")? != "xdp" {
        return None;
    }
    Some((
        field("link_id")?.parse().ok()?,
        field("ifindex")?.parse().ok()?,
    ))
}

/// Every XDP link the process holds a descriptor of, as the kernel lists
/// them under `descriptors`, by its number, and the interface each is on.
#[must_use]
pub fn held(descriptors: &Path) -> BTreeMap<u32, u32> {
    let Ok(entries) = std::fs::read_dir(descriptors) else {
        return BTreeMap::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .filter_map(|information| read(&information))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::{held, read};

    /// What Linux 6.12 says of an XDP link on the interface 3.
    const ATTACHED: &str = "pos:\t0\nflags:\t02000002\nmnt_id:\t16\nino:\t2071\nlink_type:\txdp\n\
                            link_id:\t7\nprog_tag:\t3b185187f1855c4c\nprog_id:\t42\nifindex:\t3\n";

    #[test]
    fn an_xdp_link_is_read_by_its_number_and_its_interface() {
        assert_eq!(read(ATTACHED), Some((7, 3)));
        assert_eq!(
            read(&ATTACHED.replace("ifindex:\t3", "ifindex:\t0")),
            Some((7, 0))
        );
        assert_eq!(read(&ATTACHED.replace("xdp", "tcx")), None);
        assert_eq!(read(&ATTACHED.replace("ifindex:\t3\n", "")), None);
        assert_eq!(
            read(&ATTACHED.replace("link_id:\t7", "link_id:\tseven")),
            None
        );
        assert_eq!(read("pos:\t0\nflags:\t02\n"), None);
    }

    #[test]
    fn the_links_held_are_read_from_every_descriptor_s_information() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("3"), ATTACHED).expect("a link");
        std::fs::write(directory.path().join("4"), "pos:\t0\n").expect("a file");
        std::fs::create_dir(directory.path().join("5")).expect("unreadable");
        assert_eq!(held(directory.path()), BTreeMap::from([(7, 3)]));
        assert!(held(&directory.path().join("none")).is_empty());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_reader_takes_any_input_without_a_panic(text in "\\PC{0,200}") {
            let _ = read(&text);
        }
    }
}
