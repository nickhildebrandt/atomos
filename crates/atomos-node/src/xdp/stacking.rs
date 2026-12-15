// SPDX-License-Identifier: Apache-2.0

//! Which port a VLAN's interface is on (decision 0086): every packet tap of
//! a port -- Kea's packet socket among them -- sees a frame tagged for one
//! of its VLANs before the kernel hands it to the VLAN's interface, so the
//! program judges it on the port, as the VLAN's, and the VLAN's own
//! attachment stands aside for what reaches it untagged ([`BY_PARENT`]).
//!
//! The VLAN's number is the configuration's, which the attachment carries
//! ([`super::Attachment::vlan`]): the network declares it, and its claim
//! `networks:vlan` holds the running interface to it. The kernel is asked
//! only which port the interface is on: the index it is linked to,
//! `/sys/class/net/<name>/iflink`, which anyone may read. Its own list of
//! VLANs, `/proc/net/vlan`, is root's alone (mode 0600), and `atomos-node`
//! runs as no user that may read it: the first breaking boot of the
//! gateway found the program told of no VLAN at all, each VLAN's frames
//! judged as its port's.
//!
//! Where the program leaves an interface, what it was told of the VLANs on
//! it leaves in the same step ([`unstacked`]): a VLAN whose interface it
//! left is judged on its port as the port's, and the VLANs of a port it
//! left judge for themselves.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The bit an interface is set to where its port judges its frames
/// (`PROTECT_BY_PARENT` in `ingress.c`).
pub const BY_PARENT: u32 = 8;

/// What the program is told no more of a VLAN once it leaves an interface:
/// what [`unstacked`] decides, and the loader does before the interface's
/// link is closed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Unstacked {
    /// The VLANs' interfaces the interface judged for as their port, which
    /// judge for themselves again ([`BY_PARENT`] taken off): first, so that
    /// none stands aside for frames no port judges any more.
    pub alone: BTreeSet<u32>,
    /// The entries of `vlans` taken away: each that has the interface as
    /// the port, and each that has it as the VLAN's interface -- whose
    /// frames the port then judges as its own, instead of under protections
    /// the loader takes away with the interface, which the program would
    /// read as none (`ingress.c`: a VLAN's interface not protected passes).
    pub entries: BTreeSet<[u32; 2]>,
}

/// What the program leaving the interface `ifindex` takes from `stacked`,
/// the VLANs it judges on their ports -- each by the port's index and the
/// VLAN's number, to the VLAN's interface's index. Taken in the same step
/// as the link, so that no tagged frame passes unjudged between a detach
/// and the next round: neither on a port whose VLAN's interface lost its
/// program, nor on a VLAN's interface whose port lost its own.
#[must_use]
pub fn unstacked(stacked: &BTreeMap<[u32; 2], u32>, ifindex: u32) -> Unstacked {
    let mut out = Unstacked::default();
    for (&[port, vid], &vlan) in stacked {
        if port == ifindex {
            out.alone.insert(vlan);
        }
        if port == ifindex || vlan == ifindex {
            out.entries.insert([port, vid]);
        }
    }
    out
}

/// The index of the port the interface `name` is linked to, as the kernel
/// lists interfaces under `interfaces` -- none for an interface linked to
/// itself, which is a port, or one the kernel does not list.
#[must_use]
pub fn port(interfaces: &Path, name: &str) -> Option<u32> {
    let number = |file: &str| -> Option<u32> {
        std::fs::read_to_string(interfaces.join(name).join(file))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    let parent = number("iflink")?;
    (Some(parent) != number("ifindex")).then_some(parent)
}

/// The interfaces the kernel stacks directly on the interface `name`, as
/// it lists interfaces under `interfaces`: each `upper_<name>` beside its
/// index -- a VLAN's interface on its port among them. The kernel attaches
/// no XDP program to an interface one of whose upper interfaces runs one
/// (`dev_xdp_attach`: "Cannot attach when an upper device already has a
/// program"), so a port is attached before its VLANs' interfaces, and a
/// port attached anew takes theirs off first ([`crate::program::changes`]).
#[must_use]
pub fn uppers(interfaces: &Path, name: &str) -> BTreeSet<String> {
    let Ok(entries) = std::fs::read_dir(interfaces.join(name)) else {
        return BTreeSet::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            entry
                .file_name()
                .to_str()?
                .strip_prefix("upper_")
                .map(str::to_owned)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{Unstacked, port, unstacked, uppers};

    /// Two VLANs on the port 3, at 7 and 8, and one on the port 4, at 9.
    fn stacked() -> BTreeMap<[u32; 2], u32> {
        BTreeMap::from([([3, 30], 7), ([3, 40], 8), ([4, 30], 9)])
    }

    #[test]
    fn a_vlan_s_interface_detached_is_judged_on_its_port_as_the_port_s() {
        // The entry that names it goes, so that the port no longer judges
        // its frames under protections that leave with it; no interface
        // judges for itself anew.
        assert_eq!(
            unstacked(&stacked(), 7),
            Unstacked {
                alone: BTreeSet::new(),
                entries: BTreeSet::from([[3, 30]]),
            }
        );
    }

    #[test]
    fn a_port_detached_leaves_its_vlans_interfaces_judging_for_themselves() {
        assert_eq!(
            unstacked(&stacked(), 3),
            Unstacked {
                alone: BTreeSet::from([7, 8]),
                entries: BTreeSet::from([[3, 30], [3, 40]]),
            }
        );
    }

    #[test]
    fn an_interface_of_no_vlan_takes_nothing_from_the_others() {
        assert_eq!(unstacked(&stacked(), 5), Unstacked::default());
        assert_eq!(unstacked(&BTreeMap::new(), 3), Unstacked::default());
    }

    fn interface(directory: &std::path::Path, name: &str, ifindex: &str, iflink: &str) {
        let at = directory.join(name);
        std::fs::create_dir_all(&at).expect("the interface's directory");
        std::fs::write(at.join("ifindex"), ifindex).expect("its index");
        std::fs::write(at.join("iflink"), iflink).expect("its link");
    }

    #[test]
    fn the_interfaces_stacked_on_a_port_are_its_upper_links() {
        let directory = tempfile::tempdir().expect("a directory");
        interface(directory.path(), "private", "3", "3\n");
        for upper in ["upper_voice", "upper_guest"] {
            std::os::unix::fs::symlink("../voice", directory.path().join("private").join(upper))
                .expect("an upper link");
        }
        std::fs::write(directory.path().join("private").join("uppermost"), "")
            .expect("a file of another name");
        assert_eq!(
            uppers(directory.path(), "private"),
            BTreeSet::from(["guest".to_owned(), "voice".to_owned()])
        );
        assert_eq!(uppers(directory.path(), "gone"), BTreeSet::new());
    }

    #[test]
    fn an_interface_is_on_the_port_it_is_linked_to() {
        let directory = tempfile::tempdir().expect("a directory");
        interface(directory.path(), "private", "3", "3\n");
        interface(directory.path(), "voice", "7", "3\n");
        assert_eq!(port(directory.path(), "voice"), Some(3));
        // Linked to itself: a port.
        assert_eq!(port(directory.path(), "private"), None);
        assert_eq!(port(directory.path(), "gone"), None);
        std::fs::write(directory.path().join("voice").join("iflink"), "three")
            .expect("a link no number");
        assert_eq!(port(directory.path(), "voice"), None);
    }
}
