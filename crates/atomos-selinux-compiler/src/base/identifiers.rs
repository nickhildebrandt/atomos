// SPDX-License-Identifier: Apache-2.0

//! The kernel's initial security identifiers, in its order, and the
//! context each the kernel uses is given: what the kernel labels before a
//! policy exists, or where nothing else names a label. The kernel numbers
//! them by their place (`security/selinux/include/initial_sid_to_string.h`
//! of Linux 7.3.11), and so does CIL by `sidorder`: every slot is declared,
//! a slot the kernel no longer uses under the name it once had and with no
//! context (libsepol keeps the numbers of a context-less identifier,
//! `cil_sidorder_to_policydb`).
//!
//! The domains the identifiers name -- `kernel_t` for the kernel's own
//! threads, `init_t` for PID 1 -- are declared here with the processes'
//! role; what they may do is 05-selinuxbase2's and 06-selinuxbase3's.

use atomos_selinux_policy::{Invalid, NameList, Policy, Statement};

use super::{Vocabulary, declared, item, name};

/// The reason of the identifiers' order.
pub const WHY: &str = "the kernel's initial security identifiers, each slot of its table in its \
                       order (initial_sid_to_string.h of Linux 7.3.10)";

/// An initial security identifier: its name and the type of the context
/// it is given, if the kernel uses its slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identifier {
    /// Its name in the policy: the kernel's, or for an unused slot the
    /// name it had.
    pub name: &'static str,
    /// The context it is given: a process's or an object's, of a type;
    /// none where the kernel leaves the slot unused (`NULL` in its table),
    /// and only there.
    pub context: Option<Labelled>,
    /// Why it is given that context.
    pub why: &'static str,
}

/// What an identifier's context labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Labelled {
    /// A process, of this domain, in the processes' role.
    Process(&'static str),
    /// An object, of this type, in the objects' role.
    Object(&'static str),
}

/// Every initial security identifier, in the kernel's order: the first
/// is numbered 1.
pub const IDENTIFIERS: [Identifier; 27] = [
    Identifier {
        name: "kernel",
        context: Some(Labelled::Process("kernel_t")),
        why: "the kernel's own threads, and every process before the policy's load",
    },
    Identifier {
        name: "security",
        context: Some(Labelled::Object("security_t")),
        why: "the policy itself, the target of every permission of the class security",
    },
    Identifier {
        name: "unlabeled",
        context: Some(Labelled::Object("unlabeled_t")),
        why: "an object whose label the running policy does not know",
    },
    Identifier {
        name: "fs",
        context: None,
        why: "",
    },
    Identifier {
        name: "file",
        context: Some(Labelled::Object("file_t")),
        why: "a file of a file system labelled by attributes that carries none",
    },
    Identifier {
        name: "file_labels",
        context: None,
        why: "",
    },
    Identifier {
        name: "init",
        context: Some(Labelled::Process("init_t")),
        why: "PID 1, and every process the kernel starts in user space before the policy's load, \
         from the load on (userspace_initial_context)",
    },
    Identifier {
        name: "any_socket",
        context: Some(Labelled::Object("unlabeled_t")),
        why: "a socket the kernel makes for itself, before its maker is known",
    },
    Identifier {
        name: "port",
        context: Some(Labelled::Object("port_t")),
        why: "a port no portcon names",
    },
    Identifier {
        name: "netif",
        context: Some(Labelled::Object("netif_t")),
        why: "a network interface, which no netifcon names",
    },
    Identifier {
        name: "netmsg",
        context: Some(Labelled::Object("unlabeled_t")),
        why: "a packet's peer where no labelled networking names one",
    },
    Identifier {
        name: "node",
        context: Some(Labelled::Object("node_t")),
        why: "an address, which no nodecon names",
    },
    Identifier {
        name: "igmp_packet",
        context: None,
        why: "",
    },
    Identifier {
        name: "icmp_socket",
        context: None,
        why: "",
    },
    Identifier {
        name: "tcp_socket",
        context: None,
        why: "",
    },
    Identifier {
        name: "sysctl_modprobe",
        context: None,
        why: "",
    },
    Identifier {
        name: "sysctl",
        context: None,
        why: "",
    },
    Identifier {
        name: "sysctl_fs",
        context: None,
        why: "",
    },
    Identifier {
        name: "sysctl_kernel",
        context: None,
        why: "",
    },
    Identifier {
        name: "sysctl_net",
        context: None,
        why: "",
    },
    Identifier {
        name: "sysctl_net_unix",
        context: None,
        why: "",
    },
    Identifier {
        name: "sysctl_vm",
        context: None,
        why: "",
    },
    Identifier {
        name: "sysctl_dev",
        context: None,
        why: "",
    },
    Identifier {
        name: "kmod",
        context: None,
        why: "",
    },
    Identifier {
        name: "policy",
        context: None,
        why: "",
    },
    Identifier {
        name: "scmp_packet",
        context: None,
        why: "",
    },
    Identifier {
        name: "devnull",
        context: Some(Labelled::Object("null_device_t")),
        why: "the null device the kernel puts in place of a descriptor a new domain may not inherit",
    },
];

/// Every identifier of `identifiers`, their order, each context and the
/// types and domains they name, under their reasons.
pub(super) fn added(
    policy: &mut Policy,
    words: &Vocabulary,
    identifiers: &[Identifier],
) -> Result<(), Invalid> {
    let order = &words.of_identifiers;
    let names = identifiers.iter().map(|identifier| name(identifier.name));
    let names = names.collect::<Result<Vec<_>, _>>()?;
    let listed = NameList::new(names.iter().cloned())?;
    policy.insert(order.clone(), Statement::SidOrder(listed));
    for (identifier, sid) in identifiers.iter().zip(names) {
        policy.insert(order.clone(), Statement::Sid(sid.clone()));
        let Some(labelled) = identifier.context else {
            continue;
        };
        let reason = item(&format!(
            "the initial identifier {}: {}",
            identifier.name, identifier.why
        ))?;
        let (role, kind) = match labelled {
            Labelled::Process(domain) => (&words.processes, domain),
            Labelled::Object(kind) => (&words.objects, kind),
        };
        let context = declared(policy, &reason, (role, &name(kind)?), words);
        policy.insert(reason, Statement::SidContext { sid, context });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_selinux_policy::{Invalid, Policy};

    use super::{Identifier, Labelled, added};
    use crate::base::{Vocabulary, WORDS};

    /// What the step refuses of `identifiers`, if anything.
    fn refused_by_the_identifiers(identifiers: &[Identifier]) -> Option<Invalid> {
        let words = Vocabulary::new(&WORDS).expect("the base's words");
        added(&mut Policy::new(), &words, identifiers).err()
    }

    /// The identifier `name`, given a context of `context` for `why`.
    const fn used(name: &'static str, context: Labelled, why: &'static str) -> Identifier {
        Identifier {
            name,
            context: Some(context),
            why,
        }
    }

    /// Verifies: M4.327 (a table of identifiers the model refuses a name,
    /// phrase or list of is refused by it). Technique: error guessing --
    /// one refused name, reason or list in each place the step makes one.
    /// Oracle: specification -- `atomos-selinux-policy`'s refusal of it.
    #[test]
    fn each_name_reason_or_list_the_model_refuses_is_refused_by_the_identifiers() {
        let unused = Identifier {
            name: "1fs",
            context: None,
            why: "",
        };
        assert_eq!(
            refused_by_the_identifiers(&[unused]),
            Some(Invalid::NameStart("1fs".to_owned()))
        );
        let kernel = used("kernel", Labelled::Process("kernel_t"), "the kernel");
        assert_eq!(
            refused_by_the_identifiers(&[kernel, kernel]),
            Some(Invalid::Repeated("kernel".to_owned()))
        );
        assert_eq!(refused_by_the_identifiers(&[]), Some(Invalid::EmptySet));
        assert_eq!(
            refused_by_the_identifiers(&[used(
                "kernel",
                Labelled::Process("kernel_t"),
                "\"the kernel\""
            )]),
            Some(Invalid::TextCharacter {
                what: "a phrase",
                character: '"',
            })
        );
        assert_eq!(
            refused_by_the_identifiers(&[used("port", Labelled::Object("port t"), "a port")]),
            Some(Invalid::NameCharacter {
                name: "port t".to_owned(),
                character: ' ',
            })
        );
        assert_eq!(
            refused_by_the_identifiers(&[used("init", Labelled::Process("1init_t"), "PID 1")]),
            Some(Invalid::NameStart("1init_t".to_owned()))
        );
    }
}
