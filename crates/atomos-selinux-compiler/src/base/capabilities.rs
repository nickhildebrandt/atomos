// SPDX-License-Identifier: Apache-2.0

//! The policy capabilities the base turns on, each with its reason
//! (selinuxhardening §7 point 2, §3 N5): what each makes the kernel judge,
//! or judge otherwise, once the policy is loaded. A capability the kernel
//! does not know is said by it at the load and changes nothing
//! (`security/selinux/ss/services.c`, `security_load_policycaps`): the base
//! is written for the line kernel, Linux 7.3.11, which knows every one
//! turned on here.

use atomos_selinux_policy::{Capability, Invalid, Policy, Statement};

use super::item;

/// Each capability the base turns on, and why: the reason its statement is
/// printed under.
pub const TURNED_ON: [(Capability, &str); 11] = [
    (
        Capability::NetworkPeerControls,
        "network_peer_controls: a packet is judged by its peer's label (peer recv) as the \
         kernel does since 2.6.25, not by the per-port checks before",
    ),
    (
        Capability::OpenPermissions,
        "open_perms: opening a file is a permission of its own, judged apart from reading \
         and writing what is already open",
    ),
    (
        Capability::ExtendedSocketClass,
        "extended_socket_class: every protocol family's sockets have a class of their own \
         (SCTP, ICMP, Bluetooth, vsock and the rest), none falls into socket",
    ),
    (
        Capability::CgroupLabel,
        "cgroup_seclabel: the files of cgroup2 take the labels systemd gives them, so that a \
         service's own control group is its own",
    ),
    (
        Capability::NoNewPrivilegesTransition,
        "nnp_nosuid_transition: a service started with NoNewPrivileges=yes, as every unit of \
         atomos is, enters its own domain by nnp_transition instead of silently staying the \
         caller's",
    ),
    (
        Capability::GenfsLabelSymlinks,
        "genfs_seclabel_symlinks: a symbolic link of proc and the other file systems \
         labelled by path takes its path's label, not the file system's",
    ),
    (
        Capability::IoctlSkipCloseOnExec,
        "ioctl_skip_cloexec: FIOCLEX and FIONCLEX, which only set a descriptor's own flag, \
         are no ioctl to grant",
    ),
    (
        Capability::UserspaceInitialContext,
        "userspace_initial_context: PID 1 is in init_t from the policy's load, by the initial \
         identifier init, not by a transition out of the kernel's domain (N5)",
    ),
    (
        Capability::NetlinkExtendedPermissions,
        "netlink_xperm: each netlink message type is judged by itself, so that a program that \
         reads an interface's state may read and not write it",
    ),
    (
        Capability::MemfdClass,
        "memfd_class: a memory file is judged by a class of its own, so that running code \
         from one (memfd_create and execveat, execution without a file) is a grant of its own",
    ),
    (
        Capability::BpfTokenPermissions,
        "bpf_token_perms: what a BPF token delegates is judged by the token's own \
         permissions, not taken from its maker",
    ),
];

/// Each capability the base leaves off, and why: with [`TURNED_ON`] every
/// capability libsepol 3.12.2 knows, each a choice the base states.
pub const LEFT_OFF: [(Capability, &str); 4] = [
    (
        Capability::GenfsLabelWildcard,
        "the base labels each file system by path whole, by its root, which a prefix matches \
         exactly; turned on with the first genfscon below a root, whose path is then a pattern \
         matched whole, never a prefix that labels whatever begins alike",
    ),
    (
        Capability::AlwaysCheckNetwork,
        "without SECMARK labels every packet would be unlabeled_t, a grant every domain would \
         need and that protects nothing while ports are typed and the firewall works per \
         control group",
    ),
    (
        Capability::InterfaceWildcard,
        "the base labels no network interface by name (netifcon), so there is no pattern to \
         match",
    ),
    (
        Capability::FunctionfsLabel,
        "no image mounts functionfs, the file system of a USB gadget's functions",
    ),
];

/// The capabilities of `turned_on`, each under its reason.
pub(super) fn added(policy: &mut Policy, turned_on: &[(Capability, &str)]) -> Result<(), Invalid> {
    for &(capability, why) in turned_on {
        policy.insert(
            item(&format!("policy capability {why}"))?,
            Statement::PolicyCapability(capability),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_selinux_policy::{Capability, Invalid, Policy};

    use super::{LEFT_OFF, TURNED_ON};

    /// Verifies: M4.327 (every capability libsepol knows is either turned
    /// on with its reason or left off). Technique: partition. Oracle:
    /// libsepol 3.12.2's `polcap_names`, as the model's
    /// [`Capability::ALL`] lists them.
    #[test]
    fn every_capability_is_turned_on_or_left_off_and_never_both() {
        let on: BTreeSet<Capability> = TURNED_ON
            .iter()
            .map(|(capability, _)| *capability)
            .collect();
        let off: BTreeSet<Capability> =
            LEFT_OFF.iter().map(|(capability, _)| *capability).collect();
        assert_eq!(on.len(), TURNED_ON.len(), "a capability turned on twice");
        assert!(on.is_disjoint(&off));
        // What is neither turned on nor said off: none, so that each is a
        // choice the base states.
        let neither: Vec<Capability> = Capability::ALL
            .into_iter()
            .filter(|capability| !on.contains(capability) && !off.contains(capability))
            .collect();
        assert_eq!(neither, []);
        // Each reason names its capability first, as libsepol writes it.
        for (capability, why) in TURNED_ON {
            assert!(
                why.starts_with(&format!("{}: ", capability.word())),
                "{why}"
            );
        }
    }

    /// Verifies: M4.327 (a capability whose reason the model refuses is
    /// refused). Technique: error guessing -- a reason holding a double
    /// quote. Oracle: specification -- `atomos-selinux-policy`'s refusal of
    /// it.
    #[test]
    fn a_reason_the_model_refuses_is_refused_by_the_capabilities() {
        let turned_on = [(Capability::MemfdClass, "memfd_class: \"memory\" files")];
        assert_eq!(
            super::added(&mut Policy::new(), &turned_on).err(),
            Some(Invalid::TextCharacter {
                what: "a phrase",
                character: '"',
            })
        );
    }
}
