// SPDX-License-Identifier: Apache-2.0

//! The kernel's classes and their permissions, as the line kernel defines
//! them: `secclass_map` of Linux 7.3.11's
//! `security/selinux/include/classmap.h`, class by class in its order and
//! each class's permissions in the order the kernel numbers them -- the
//! permissions of the class's common first, as the kernel's `COMMON_*`
//! macros put them first, then its own. Held equal to that header by the
//! test `the_base_s_classes_and_permissions_are_the_line_kernel_s`
//! (`tests/kernel.rs`), which is what makes `(handleunknown reject)` safe:
//! the kernel refuses a policy that lacks a class or a permission it
//! defines, and with this table equal to its header that can only be a
//! build whose kernel and base disagree, never a person's boot
//! (selinuxhardening §1 rule 5). There is one table, the line kernel's:
//! a kernel of another release moves it. What object managers in user
//! space ask beside it is added after the kernel's
//! ([`super::object_managers`]).

use atomos_selinux_policy::{Invalid, NameList, Permissions, Policy, Statement};

use super::object_managers::Asked;
use super::{Vocabulary, item, name};

/// The reason of the kernel's classes and permissions.
pub const WHY: &str = "the kernel's classes and permissions, class by class as Linux 7.3.10 \
                       defines them (classmap.h), so that the kernel finds every one it judges \
                       (handleunknown reject)";

/// The permissions shared by classes, each named after the kernel's macro
/// (`COMMON_FILE_PERMS` as `file`, `COMMON_SOCK_PERMS` as `socket`,
/// `COMMON_IPC_PERMS` as `ipc`, `COMMON_CAP_PERMS` as `cap`,
/// `COMMON_CAP2_PERMS` as `cap2`), its permissions expanded in their order.
pub const COMMONS: [(&str, &[&str]); 5] = [
    (
        "file",
        &[
            "ioctl",
            "read",
            "write",
            "create",
            "getattr",
            "setattr",
            "lock",
            "relabelfrom",
            "relabelto",
            "append",
            "map",
            "unlink",
            "link",
            "rename",
            "execute",
            "quotaon",
            "mounton",
            "audit_access",
            "open",
            "execmod",
            "watch",
            "watch_mount",
            "watch_sb",
            "watch_with_perm",
            "watch_reads",
            "watch_mountns",
        ],
    ),
    (
        "socket",
        &[
            "ioctl",
            "read",
            "write",
            "create",
            "getattr",
            "setattr",
            "lock",
            "relabelfrom",
            "relabelto",
            "append",
            "map",
            "bind",
            "connect",
            "listen",
            "accept",
            "getopt",
            "setopt",
            "shutdown",
            "recvfrom",
            "sendto",
            "name_bind",
        ],
    ),
    (
        "ipc",
        &[
            "create",
            "destroy",
            "getattr",
            "setattr",
            "read",
            "write",
            "associate",
            "unix_read",
            "unix_write",
        ],
    ),
    (
        "cap",
        &[
            "chown",
            "dac_override",
            "dac_read_search",
            "fowner",
            "fsetid",
            "kill",
            "setgid",
            "setuid",
            "setpcap",
            "linux_immutable",
            "net_bind_service",
            "net_broadcast",
            "net_admin",
            "net_raw",
            "ipc_lock",
            "ipc_owner",
            "sys_module",
            "sys_rawio",
            "sys_chroot",
            "sys_ptrace",
            "sys_pacct",
            "sys_admin",
            "sys_boot",
            "sys_nice",
            "sys_resource",
            "sys_time",
            "sys_tty_config",
            "mknod",
            "lease",
            "audit_write",
            "audit_control",
            "setfcap",
        ],
    ),
    (
        "cap2",
        &[
            "mac_override",
            "mac_admin",
            "syslog",
            "wake_alarm",
            "block_suspend",
            "audit_read",
            "perfmon",
            "bpf",
            "checkpoint_restore",
        ],
    ),
];

/// A class of the kernel's: its name, the common whose permissions it
/// takes first, if any, and its own after them, in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Class {
    /// Its name.
    pub name: &'static str,
    /// The common of [`COMMONS`] whose permissions come first.
    pub common: Option<&'static str>,
    /// Its own permissions, in their order.
    pub permissions: &'static [&'static str],
}

/// Every class of the kernel's, in its order.
pub const CLASSES: [Class; 97] = [
    Class {
        name: "security",
        common: None,
        permissions: &[
            "compute_av",
            "compute_create",
            "compute_member",
            "check_context",
            "load_policy",
            "compute_relabel",
            "compute_user",
            "setenforce",
            "setbool",
            "setsecparam",
            "setcheckreqprot",
            "read_policy",
            "validate_trans",
        ],
    },
    Class {
        name: "process",
        common: None,
        permissions: &[
            "fork",
            "transition",
            "sigchld",
            "sigkill",
            "sigstop",
            "signull",
            "signal",
            "ptrace",
            "getsched",
            "setsched",
            "getsession",
            "getpgid",
            "setpgid",
            "getcap",
            "setcap",
            "share",
            "getattr",
            "setexec",
            "setfscreate",
            "noatsecure",
            "siginh",
            "setrlimit",
            "rlimitinh",
            "dyntransition",
            "setcurrent",
            "execmem",
            "execstack",
            "execheap",
            "setkeycreate",
            "setsockcreate",
            "getrlimit",
        ],
    },
    Class {
        name: "process2",
        common: None,
        permissions: &["nnp_transition", "nosuid_transition"],
    },
    Class {
        name: "system",
        common: None,
        permissions: &[
            "ipc_info",
            "syslog_read",
            "syslog_mod",
            "syslog_console",
            "module_request",
            "module_load",
            "firmware_load",
            "kexec_image_load",
            "kexec_initramfs_load",
            "policy_load",
            "x509_certificate_load",
        ],
    },
    Class {
        name: "capability",
        common: Some("cap"),
        permissions: &[],
    },
    Class {
        name: "filesystem",
        common: None,
        permissions: &[
            "mount",
            "remount",
            "unmount",
            "getattr",
            "relabelfrom",
            "relabelto",
            "associate",
            "quotamod",
            "quotaget",
            "watch",
        ],
    },
    Class {
        name: "file",
        common: Some("file"),
        permissions: &["execute_no_trans", "entrypoint"],
    },
    Class {
        name: "dir",
        common: Some("file"),
        permissions: &["add_name", "remove_name", "reparent", "search", "rmdir"],
    },
    Class {
        name: "fd",
        common: None,
        permissions: &["use"],
    },
    Class {
        name: "lnk_file",
        common: Some("file"),
        permissions: &[],
    },
    Class {
        name: "chr_file",
        common: Some("file"),
        permissions: &[],
    },
    Class {
        name: "blk_file",
        common: Some("file"),
        permissions: &[],
    },
    Class {
        name: "sock_file",
        common: Some("file"),
        permissions: &[],
    },
    Class {
        name: "fifo_file",
        common: Some("file"),
        permissions: &[],
    },
    Class {
        name: "socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "tcp_socket",
        common: Some("socket"),
        permissions: &["node_bind", "name_connect"],
    },
    Class {
        name: "udp_socket",
        common: Some("socket"),
        permissions: &["node_bind"],
    },
    Class {
        name: "rawip_socket",
        common: Some("socket"),
        permissions: &["node_bind"],
    },
    Class {
        name: "node",
        common: None,
        permissions: &["recvfrom", "sendto"],
    },
    Class {
        name: "netif",
        common: None,
        permissions: &["ingress", "egress"],
    },
    Class {
        name: "netlink_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "packet_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "key_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "unix_stream_socket",
        common: Some("socket"),
        permissions: &["connectto"],
    },
    Class {
        name: "unix_dgram_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "sem",
        common: Some("ipc"),
        permissions: &[],
    },
    Class {
        name: "msg",
        common: None,
        permissions: &["send", "receive"],
    },
    Class {
        name: "msgq",
        common: Some("ipc"),
        permissions: &["enqueue"],
    },
    Class {
        name: "shm",
        common: Some("ipc"),
        permissions: &["lock"],
    },
    Class {
        name: "ipc",
        common: Some("ipc"),
        permissions: &[],
    },
    Class {
        name: "netlink_route_socket",
        common: Some("socket"),
        permissions: &["nlmsg_read", "nlmsg_write", "nlmsg"],
    },
    Class {
        name: "netlink_tcpdiag_socket",
        common: Some("socket"),
        permissions: &["nlmsg_read", "nlmsg_write", "nlmsg"],
    },
    Class {
        name: "netlink_nflog_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "netlink_xfrm_socket",
        common: Some("socket"),
        permissions: &["nlmsg_read", "nlmsg_write", "nlmsg"],
    },
    Class {
        name: "netlink_selinux_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "netlink_iscsi_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "netlink_audit_socket",
        common: Some("socket"),
        permissions: &[
            "nlmsg_read",
            "nlmsg_write",
            "nlmsg_relay",
            "nlmsg_readpriv",
            "nlmsg_tty_audit",
            "nlmsg",
        ],
    },
    Class {
        name: "netlink_fib_lookup_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "netlink_connector_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "netlink_netfilter_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "netlink_dnrt_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "association",
        common: None,
        permissions: &["sendto", "recvfrom", "setcontext", "polmatch"],
    },
    Class {
        name: "netlink_kobject_uevent_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "netlink_generic_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "netlink_scsitransport_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "netlink_rdma_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "netlink_crypto_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "appletalk_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "packet",
        common: None,
        permissions: &["send", "recv", "relabelto", "forward_in", "forward_out"],
    },
    Class {
        name: "key",
        common: None,
        permissions: &[
            "view", "read", "write", "search", "link", "setattr", "create",
        ],
    },
    Class {
        name: "memprotect",
        common: None,
        permissions: &["mmap_zero"],
    },
    Class {
        name: "peer",
        common: None,
        permissions: &["recv"],
    },
    Class {
        name: "capability2",
        common: Some("cap2"),
        permissions: &[],
    },
    Class {
        name: "kernel_service",
        common: None,
        permissions: &["use_as_override", "create_files_as"],
    },
    Class {
        name: "tun_socket",
        common: Some("socket"),
        permissions: &["attach_queue"],
    },
    Class {
        name: "binder",
        common: None,
        permissions: &["impersonate", "call", "set_context_mgr", "transfer"],
    },
    Class {
        name: "cap_userns",
        common: Some("cap"),
        permissions: &[],
    },
    Class {
        name: "cap2_userns",
        common: Some("cap2"),
        permissions: &[],
    },
    Class {
        name: "sctp_socket",
        common: Some("socket"),
        permissions: &["node_bind", "name_connect", "association"],
    },
    Class {
        name: "icmp_socket",
        common: Some("socket"),
        permissions: &["node_bind"],
    },
    Class {
        name: "ax25_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "ipx_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "netrom_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "atmpvc_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "x25_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "rose_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "decnet_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "atmsvc_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "rds_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "irda_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "pppox_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "llc_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "can_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "tipc_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "bluetooth_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "iucv_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "rxrpc_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "isdn_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "phonet_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "ieee802154_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "caif_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "alg_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "nfc_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "vsock_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "kcm_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "qipcrtr_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "smc_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "infiniband_pkey",
        common: None,
        permissions: &["access"],
    },
    Class {
        name: "infiniband_endport",
        common: None,
        permissions: &["manage_subnet"],
    },
    Class {
        name: "bpf",
        common: None,
        permissions: &[
            "map_create",
            "map_read",
            "map_write",
            "prog_load",
            "prog_run",
            "map_create_as",
            "prog_load_as",
        ],
    },
    Class {
        name: "xdp_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "mctp_socket",
        common: Some("socket"),
        permissions: &[],
    },
    Class {
        name: "perf_event",
        common: None,
        permissions: &["open", "cpu", "kernel", "tracepoint", "read", "write"],
    },
    Class {
        name: "anon_inode",
        common: Some("file"),
        permissions: &[],
    },
    Class {
        name: "io_uring",
        common: None,
        permissions: &["override_creds", "sqpoll", "cmd", "allowed"],
    },
    Class {
        name: "user_namespace",
        common: None,
        permissions: &["create"],
    },
    Class {
        name: "memfd_file",
        common: Some("file"),
        permissions: &["execute_no_trans", "entrypoint"],
    },
];

/// The kernel's commons and classes (`kernel`), each class's common, what
/// object managers in user space ask beside (`asked`) -- on a class of the
/// kernel's after its own permissions, and a class of their own otherwise
/// -- and the classes' order, under their reasons.
pub(super) fn added(
    policy: &mut Policy,
    words: &Vocabulary,
    (commons, classes): (&[(&str, &[&str])], &[Class]),
    asked: &[Asked],
) -> Result<(), Invalid> {
    let reason = &words.of_classes;
    for (common, permissions) in commons {
        policy.insert(
            reason.clone(),
            Statement::Common {
                name: name(common)?,
                permissions: listed(permissions)?,
            },
        );
    }
    let mut order = Vec::new();
    for class in classes {
        let beside = asked.iter().find(|asked| asked.class == class.name);
        let permissions: Vec<&str> = class
            .permissions
            .iter()
            .chain(beside.map_or(&[][..], |asked| asked.permissions))
            .copied()
            .collect();
        let permissions = if permissions.is_empty() {
            None
        } else {
            Some(listed(&permissions)?)
        };
        let reason = match beside {
            Some(asked) => item(&format!(
                "the kernel's class {} as Linux 7.3.10 defines it, and after its own the \
                 permissions {}",
                class.name, asked.why
            ))?,
            None => reason.clone(),
        };
        let named = name(class.name)?;
        policy.insert(
            reason.clone(),
            Statement::Class {
                name: named.clone(),
                permissions,
            },
        );
        if let Some(common) = class.common {
            policy.insert(
                reason,
                Statement::ClassCommon {
                    class: named.clone(),
                    common: name(common)?,
                },
            );
        }
        order.push(named);
    }
    let of_user_space = asked
        .iter()
        .filter(|asked| classes.iter().all(|class| class.name != asked.class));
    for asked in of_user_space {
        let named = name(asked.class)?;
        policy.insert(
            item(&format!(
                "the class {} of user space: {}",
                asked.class, asked.why
            ))?,
            Statement::Class {
                name: named.clone(),
                permissions: Some(listed(asked.permissions)?),
            },
        );
        order.push(named);
    }
    policy.insert(reason.clone(), Statement::ClassOrder(NameList::new(order)?));
    Ok(())
}

/// The permissions `names`, in their order.
fn listed(names: &[&str]) -> Result<Permissions, Invalid> {
    let names = names.iter().map(|permission| name(permission));
    Permissions::new(NameList::new(names.collect::<Result<Vec<_>, _>>()?)?)
}

#[cfg(test)]
mod tests {
    use atomos_selinux_policy::{Invalid, Policy};

    use super::{Class, added};
    use crate::base::object_managers::Asked;
    use crate::base::{Vocabulary, WORDS};

    /// What the step refuses of `kernel` and `asked`, if anything.
    fn refused_by_the_classes(
        kernel: (&[(&str, &[&str])], &[Class]),
        asked: &[Asked],
    ) -> Option<Invalid> {
        let words = Vocabulary::new(&WORDS).expect("the base's words");
        added(&mut Policy::new(), &words, kernel, asked).err()
    }

    /// A class of the kernel's of `name` with the permission `read`.
    const fn class(name: &'static str) -> Class {
        Class {
            name,
            common: None,
            permissions: &["read"],
        }
    }

    /// What user space asks of the class `class`: `permissions`, for `why`.
    const fn asked(
        class: &'static str,
        permissions: &'static [&'static str],
        why: &'static str,
    ) -> Asked {
        Asked {
            class,
            permissions,
            why,
        }
    }

    /// Verifies: M4.327 (a table of classes the model refuses a name,
    /// phrase or list of is refused by it). Technique: error guessing --
    /// one refused name, reason or list in each place the step makes one.
    /// Oracle: specification -- `atomos-selinux-policy`'s refusal of it.
    #[test]
    fn each_name_reason_or_list_the_model_refuses_is_refused_by_the_classes() {
        let start = |name: &str| Invalid::NameStart(name.to_owned());
        let blank = |name: &str| Invalid::NameCharacter {
            name: name.to_owned(),
            character: ' ',
        };
        let quoted = Invalid::TextCharacter {
            what: "a phrase",
            character: '"',
        };
        let many: Vec<String> = (0..33).map(|number| format!("p{number}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let read: &[&str] = &["read"];
        let none: &[Class] = &[];
        // The commons: a name, a permission, a permission twice, too many.
        assert_eq!(
            refused_by_the_classes((&[("1file", read)], none), &[]),
            Some(start("1file"))
        );
        assert_eq!(
            refused_by_the_classes((&[("file", &["re ad"])], none), &[]),
            Some(blank("re ad"))
        );
        assert_eq!(
            refused_by_the_classes((&[("file", &["read", "read"])], none), &[]),
            Some(Invalid::Repeated("read".to_owned()))
        );
        assert_eq!(
            refused_by_the_classes((&[("file", &[])], none), &[]),
            Some(Invalid::EmptySet)
        );
        assert_eq!(
            refused_by_the_classes((&[("file", &many)], none), &[]),
            Some(Invalid::Permissions(33))
        );
        // A class of the kernel's: a permission, the reason of what user
        // space asks beside, its name, its common's.
        let kernel_s =
            |classes: &[Class], asked: &[Asked]| refused_by_the_classes((&[], classes), asked);
        let file = Class {
            permissions: &["re ad"],
            ..class("file")
        };
        assert_eq!(kernel_s(&[file], &[]), Some(blank("re ad")));
        assert_eq!(
            kernel_s(
                &[class("system")],
                &[asked("system", &["halt"], "says \"halt\"")]
            ),
            Some(quoted.clone())
        );
        assert_eq!(kernel_s(&[class("9p")], &[]), Some(start("9p")));
        let file = Class {
            common: Some("co mmon"),
            ..class("file")
        };
        assert_eq!(kernel_s(&[file], &[]), Some(blank("co mmon")));
        // A class of user space: its name, its reason, a permission.
        let user_space = |asked: &[Asked]| kernel_s(&[], asked);
        assert_eq!(
            user_space(&[asked("1dbus", read, "the bus")]),
            Some(start("1dbus"))
        );
        assert_eq!(
            user_space(&[asked("dbus", read, "\"the bus\"")]),
            Some(quoted)
        );
        assert_eq!(
            user_space(&[asked("dbus", &["send msg"], "the bus")]),
            Some(blank("send msg"))
        );
        // The order: a class twice, and none at all.
        assert_eq!(
            kernel_s(&[class("file"), class("file")], &[]),
            Some(Invalid::Repeated("file".to_owned()))
        );
        assert_eq!(kernel_s(&[], &[]), Some(Invalid::EmptySet));
    }
}
