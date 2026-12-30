// SPDX-License-Identifier: Apache-2.0

//! What may depend on what between the domains (CONTRIBUTING §5d, "The
//! tree", C-CRATES-8; rule 45 of repo-structure.md §5): every edge a build
//! links -- a normal or a build dependency, of any target, read by the one
//! reader of a manifest's dependencies ([`crate::workspace`]) -- from one
//! member to another is one the domain table permits ([`Place::reaches`])
//! or one of its named edges ([`NAMED_EDGES`]), and none a decision refuses
//! whatever the domains permit ([`REFUSED_EDGES`]); a crate a decision
//! fences in ([`FENCES`]) links the members its fence names alone, and
//! reaches none it never may by any path. A development dependency is no
//! build's: a test may reach its harness.
//!
//! [`Place::reaches`]: crate::domains::Place::reaches
//! [`REFUSED_EDGES`]: crate::domains::REFUSED_EDGES
//! [`FENCES`]: crate::domains::FENCES

use std::collections::{BTreeMap, BTreeSet};

use super::{CRATES, owed};
use crate::domains::{self, FENCES, Fence, NAMED_EDGES, RefusedEdge};
use crate::manifests::{ROOT, finding};
use crate::{Admitted, Case, Class, Finding, Reach, Reads, Rule, Set, Tree, workspace};

/// The rule's id.
const DIRECTION: &str = "C-CRATES-8";

/// The edges the tree still holds that the table refuses, the first
/// reading of a new list, which nothing new may join (the coordinator's
/// ruling of 2026-12-30): the crates that reach into a program's or
/// another domain's crate for a few names, which the interface edges' row
/// moves into interface crates or the programs' configuration (roadmap
/// M3.368); and the two that M3.80 removes by moving `atomos-init`'s
/// boot partition into a crate of the foundation, `atomos-boot-disk`, which
/// `atomos-image`, a crate of the foundation since both the build and the
/// machine read an image, then reads instead, and with it
/// `atomos-pools-model`.
pub(crate) const DEBTS: &[Admitted] = &[
    Admitted {
        subject: "atomos-config -> atomos-oci",
        why: "the configuration reads an image's reference and the bases by atomos-oci's \
              `reference` and `bases::ALL`, which M3.368 moves into a crate of the foundation",
        row: "M3.368",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "atomos-desktop-testkit -> atomos-picture",
        why: "the test kit's stand-in of the decode helper speaks the helper's protocol and \
              is started under the helper's installed name, both atomos-picture's, the Image \
              Viewer's GPL crate (decision 0247), which M3.368 moves into an interface crate \
              the desktop's libraries may name",
        row: "M3.368",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "atomos-engine -> atomos-installer",
        why: "the build names the installer's layout by `layout::Named`, which M3.368 moves \
              into the installer's interface crate of the foundation",
        row: "M3.368",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "atomos-image -> atomos-init",
        why: "the image's build reads the boot partition through atomos-init's esp module, \
              which M3.80 moves into the foundation's atomos-boot-disk",
        row: "M3.80",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "atomos-login -> atomos-tpm",
        why: "the sign-in seals and opens a person's store key by this machine's TPM, \
              `atomos_tpm::person` (decision 0316 point 4), which M3.368 moves into an \
              interface crate the desktop's programs may name",
        row: "M3.368",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "atomos-modules -> atomos-installer",
        why: "a module reads what the installer declares and installs (`declared::Declared`, \
              `installation::INSTALLED`, `attached`), which M3.368 moves into the installer's \
              interface crate of the foundation",
        row: "M3.368",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "atomos-modules -> atomos-node",
        why: "a module reads the node program's constants, the status and the paths its \
              units name, which M3.368 hands the program by its configuration or moves into its \
              interface crate",
        row: "M3.368",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "atomos-modules -> atomos-pools-model",
        why: "a module reads the pools' share and held datasets (`arc::SHARE`, \
              `datasets::held`, `member_of`) of atomos-pools-model, the machine's while it reads \
              the boot partition through atomos-init's esp module, which M3.80 moves into the \
              foundation's atomos-boot-disk",
        row: "M3.80",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "atomos-modules -> atomos-realtime",
        why: "a module reads the realtime program's constants, the bus name its policy and \
              activation file name, which M3.368 hands the program by its configuration or moves \
              into its interface crate",
        row: "M3.368",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "atomos-modules -> atomos-scand",
        why: "a module reads the scanner daemon's constants (`found::MDNS_GROUPS`, \
              `found::LOCAL_NETWORKS`, `serving::MOST_THREADS`, `keys::FILE`), which M3.368 \
              hands the program by its configuration or moves into its interface crate",
        row: "M3.368",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "atomos-modules -> atomos-time",
        why: "a module reads the time program's constants, the status, the places and the \
              format it reads, which M3.368 hands the program by its configuration or moves into \
              atomos-time-interface",
        row: "M3.368",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "atomos-modules -> atomos-update",
        why: "a module reads the update program's settings, machine, modes, quorum admission \
              and patience, which M3.368 moves into atomos-update-interface",
        row: "M3.368",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "atomos-modules -> atomos-wayland",
        why: "a module reads the compositor's one constant `quota::HELD_DESCRIPTORS`, which \
              M3.368 hands the compositor by its configuration",
        row: "M3.368",
        until: "2027-01-31",
        granted: None,
    },
];

/// Every edge between members the table refuses, or a decision, each with
/// its subject, `<from> -> <to>`.
pub(crate) fn breaches(tree: &Tree) -> Vec<(String, Finding)> {
    let (declared, _) = domains::declared(tree);
    let places: BTreeMap<&str, &domains::Place> = declared
        .iter()
        .map(|crate_| (crate_.package.as_str(), &crate_.declaration.place))
        .collect();
    let workspace = workspace::read(tree);
    let mut found = Vec::new();
    for member in &workspace.members {
        let from = member.name.as_str();
        for (kind, reached) in workspace.edges(member) {
            let to = reached.name.as_str();
            let named = NAMED_EDGES
                .iter()
                .any(|edge| edge.from == from && edge.to == to);
            let message = if let Some(refused) = RefusedEdge::of(from, to, kind) {
                format!(
                    "{from} depends on {to} (a {kind} dependency), which a decision refuses \
                     whatever the domains permit: {}",
                    refused.why
                )
            } else if let Some(fence) = Fence::of(from).filter(|fence| !fence.links.contains(&to)) {
                format!(
                    "{from} depends on {to} (a {kind} dependency), which its fence does not \
                     name: it links {} alone, for {}",
                    fence.links.join(", "),
                    fence.why
                )
            } else {
                // A crate that declares no place is C-CRATES-3's.
                let (Some(place), Some(its)) = (places.get(from), places.get(to)) else {
                    continue;
                };
                if named || place.reaches(its) {
                    continue;
                }
                format!(
                    "{from} ({place}) reaches {to} ({its}) by a {kind} dependency, which the \
                     domain table does not permit and names no edge for: {}",
                    match place.domain().reaches {
                        [] => format!("{} reaches only its own domain", place.domain().name),
                        reached =>
                            format!("{} reaches {}", place.domain().name, reached.join(", ")),
                    }
                )
            };
            found.push((
                format!("{from} -> {to}"),
                finding(&member.path(), 0, DIRECTION, message),
            ));
        }
    }
    for fence in FENCES {
        found.extend(reached_around(&workspace, fence));
    }
    found
}

/// Every member `fence` never may reach that its crate's build reaches by
/// a path of two edges or more through the members it may link, each
/// with its subject: an edge of its own to one is the loop's above, a
/// refusal or a crate its fence does not name.
fn reached_around(workspace: &workspace::Workspace, fence: &Fence) -> Vec<(String, Finding)> {
    let Some(fenced) = workspace.member(fence.of) else {
        return Vec::new();
    };
    let direct: BTreeSet<&str> = workspace
        .edges(fenced)
        .into_iter()
        .map(|(_, reached)| reached.name.as_str())
        .collect();
    // Each member the build reaches through the members its fence lets it
    // link, with the member it is first reached through: a path through
    // an edge the fence does not name is that edge's finding alone.
    let mut through: BTreeMap<&str, &str> = BTreeMap::new();
    let mut next: Vec<&workspace::Member> = workspace
        .edges(fenced)
        .into_iter()
        .map(|(_, linked)| linked)
        .filter(|linked| fence.links.contains(&linked.name.as_str()))
        .collect();
    while let Some(member) = next.pop() {
        for (_, reached) in workspace.edges(member) {
            let name = reached.name.as_str();
            if name != fence.of && !through.contains_key(name) {
                through.insert(name, member.name.as_str());
                next.push(reached);
            }
        }
    }
    fence
        .never
        .iter()
        .filter(|never| !direct.contains(**never))
        .filter_map(|never| {
            let via = through.get(never)?;
            Some((
                format!("{} -> {never}", fence.of),
                finding(
                    &fenced.path(),
                    0,
                    DIRECTION,
                    format!(
                        "{} reaches {never} through {via}, which its fence refuses by any path: {}",
                        fence.of, fence.why
                    ),
                ),
            ))
        })
        .collect()
}

/// C-CRATES-8.
fn permitted(tree: &Tree) -> Vec<Finding> {
    owed(breaches(tree), DEBTS)
}

/// The cases' workspace, its dependencies inherited by the members.
const WORKSPACE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-builder\", \"crates/atomos-init\"]\n\n\
     [workspace.dependencies]\natomos-alpha = { path = \"crates/atomos-alpha\" }\n\
     atomos-boot = { path = \"crates/atomos-init\", package = \"atomos-init\" }\n\
     atomos-builder = { path = \"crates/atomos-builder\" }\n",
);

/// A library of the foundation.
const ALPHA: (&str, &str) = (
    "crates/atomos-alpha/Cargo.toml",
    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
);

/// A program of the machine.
const INIT: (&str, &str) = (
    "crates/atomos-init/Cargo.toml",
    "[package]\nname = \"atomos-init\"\n\n[package.metadata.atomos]\ndomain = \"machine\"\n\n\
     [dependencies]\natomos-alpha = { workspace = true }\n",
);

/// C-CRATES-8.
pub(crate) const PERMITTED: Rule = Rule {
    id: DIRECTION,
    paragraph: "§5d, the tree",
    holds: "every edge a build links between two crates is one the domain table permits or names, \
            and none a decision refuses",
    // Each edge matched to the table's reach.
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[ROOT, CRATES],
    reads: Reads::Text,
    check: permitted,
    breakers: &[
        Case {
            name: "the build reaching the machine",
            files: &[
                WORKSPACE,
                ALPHA,
                INIT,
                (
                    "crates/atomos-builder/Cargo.toml",
                    "[package]\nname = \"atomos-builder\"\n\n[package.metadata.atomos]\ndomain = \"build\"\n\n\
                     [dependencies]\natomos-init = { workspace = true }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the build reaching the machine by a renamed dependency of a target",
            files: &[
                WORKSPACE,
                ALPHA,
                INIT,
                (
                    "crates/atomos-builder/Cargo.toml",
                    "[package]\nname = \"atomos-builder\"\n\n[package.metadata.atomos]\ndomain = \"build\"\n\n\
                     [target.'cfg(unix)'.build-dependencies]\nboot = { path = \"../atomos-init\", package = \"atomos-init\" }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the foundation reaching the machine by a dependency the workspace renames",
            files: &[
                WORKSPACE,
                INIT,
                (
                    "crates/atomos-builder/Cargo.toml",
                    "[package]\nname = \"atomos-builder\"\n\n[package.metadata.atomos]\ndomain = \"build\"\n",
                ),
                (
                    "crates/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n\n\
                     [dependencies]\natomos-boot = { workspace = true }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an edge upward: the machine reaching the plane's control",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-init\", \"crates/atomos-controller\"]\n",
                ),
                (
                    "crates/atomos-controller/Cargo.toml",
                    "[package]\nname = \"atomos-controller\"\n\n[package.metadata.atomos]\ndomain = \"plane/control\"\n",
                ),
                (
                    "crates/atomos-init/Cargo.toml",
                    "[package]\nname = \"atomos-init\"\n\n[package.metadata.atomos]\ndomain = \"machine\"\n\n\
                     [dependencies]\natomos-controller = { path = \"../atomos-controller\" }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a cycle between two domains",
            files: &[
                WORKSPACE,
                INIT,
                (
                    "crates/atomos-builder/Cargo.toml",
                    "[package]\nname = \"atomos-builder\"\n\n[package.metadata.atomos]\ndomain = \"build\"\n\n\
                     [dependencies]\natomos-alpha = { workspace = true }\n",
                ),
                (
                    "crates/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n\n\
                     [dependencies]\natomos-builder = { workspace = true }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a leaf of the foundation gaining a dependency of the network",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-dns\"]\n",
                ),
                (
                    "crates/atomos-dns/Cargo.toml",
                    "[package]\nname = \"atomos-dns\"\n\n[package.metadata.atomos]\ndomain = \"network\"\n",
                ),
                (
                    "crates/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n\n\
                     [dependencies]\natomos-dns = { path = \"../atomos-dns\" }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a build linking what a decision refuses: the harness, the revision by a \
                   normal dependency and the login daemon's binding of Linux-PAM",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-probe\", \"crates/atomos-testkit\", \"crates/atomos-revision\", \"crates/atomos-pam\"]\n",
                ),
                (
                    "crates/atomos-probe/Cargo.toml",
                    "[package]\nname = \"atomos-probe\"\n\n[package.metadata.atomos]\ndomain = \"test\"\n\n\
                     [dependencies]\natomos-pam = { path = \"../atomos-pam\" }\natomos-revision = { path = \"../atomos-revision\" }\n\
                     atomos-testkit = { path = \"../atomos-testkit\" }\n",
                ),
                (
                    "crates/atomos-testkit/Cargo.toml",
                    "[package]\nname = \"atomos-testkit\"\n\n[package.metadata.atomos]\ndomain = \"test\"\n",
                ),
                (
                    "crates/atomos-revision/Cargo.toml",
                    "[package]\nname = \"atomos-revision\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
                ),
                (
                    "crates/atomos-pam/Cargo.toml",
                    "[package]\nname = \"atomos-pam\"\n\n[package.metadata.atomos]\ndomain = \"desktop/session/login\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the Archive Manager's engine linking the decoder of an archive",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-archive-manager-model\", \"crates/atomos-archive-decoder\"]\n",
                ),
                (
                    "crates/atomos-archive-manager-model/Cargo.toml",
                    "[package]\nname = \"atomos-archive-manager-model\"\n\n[package.metadata.atomos]\n\
                     domain = \"desktop/apps/archive-manager\"\n\n\
                     [dependencies]\natomos-archive-decoder = { path = \"../atomos-archive-decoder\" }\n",
                ),
                (
                    "crates/atomos-archive-decoder/Cargo.toml",
                    "[package]\nname = \"atomos-archive-decoder\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the Archive Manager's engine linking a crate of the foundation its fence does \
                   not name",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-archive-manager-model\", \"crates/atomos-alpha\"]\n",
                ),
                (
                    "crates/atomos-archive-manager-model/Cargo.toml",
                    "[package]\nname = \"atomos-archive-manager-model\"\n\n[package.metadata.atomos]\n\
                     domain = \"desktop/apps/archive-manager\"\n\n\
                     [dependencies]\natomos-alpha = { path = \"../atomos-alpha\" }\n",
                ),
                ALPHA,
            ],
            links: &[],
        },
        Case {
            name: "the Archive Manager's engine reaching the reader of an archive through the \
                   formats' writers",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-archive-manager-model\", \"crates/atomos-archive\", \"crates/atomos-archive-read\"]\n",
                ),
                (
                    "crates/atomos-archive-manager-model/Cargo.toml",
                    "[package]\nname = \"atomos-archive-manager-model\"\n\n[package.metadata.atomos]\n\
                     domain = \"desktop/apps/archive-manager\"\n\n\
                     [dependencies]\natomos-archive = { path = \"../atomos-archive\" }\n",
                ),
                (
                    "crates/atomos-archive/Cargo.toml",
                    "[package]\nname = \"atomos-archive\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n\n\
                     [dependencies]\natomos-archive-read = { path = \"../atomos-archive-read\" }\n",
                ),
                (
                    "crates/atomos-archive-read/Cargo.toml",
                    "[package]\nname = \"atomos-archive-read\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the Archive Manager's engine linking the reader of an archive",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-archive-manager-model\", \"crates/atomos-archive-read\"]\n",
                ),
                (
                    "crates/atomos-archive-manager-model/Cargo.toml",
                    "[package]\nname = \"atomos-archive-manager-model\"\n\n[package.metadata.atomos]\n\
                     domain = \"desktop/apps/archive-manager\"\n\n\
                     [dependencies]\natomos-archive-read = { path = \"../atomos-archive-read\" }\n",
                ),
                (
                    "crates/atomos-archive-read/Cargo.toml",
                    "[package]\nname = \"atomos-archive-read\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "what a decision leaves out: the desktop's harness on the harness, the revision \
                   by a build script and the login daemon on its binding of Linux-PAM",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-desktop-testkit\", \"crates/atomos-testkit\", \"crates/atomos-revision\", \"crates/atomos-login\", \"crates/atomos-pam\"]\n",
                ),
                (
                    "crates/atomos-desktop-testkit/Cargo.toml",
                    "[package]\nname = \"atomos-desktop-testkit\"\n\n[package.metadata.atomos]\ndomain = \"desktop/libraries\"\n\n\
                     [dependencies]\natomos-testkit = { path = \"../atomos-testkit\" }\n",
                ),
                (
                    "crates/atomos-testkit/Cargo.toml",
                    "[package]\nname = \"atomos-testkit\"\n\n[package.metadata.atomos]\ndomain = \"test\"\n",
                ),
                (
                    "crates/atomos-revision/Cargo.toml",
                    "[package]\nname = \"atomos-revision\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
                ),
                (
                    "crates/atomos-login/Cargo.toml",
                    "[package]\nname = \"atomos-login\"\n\n[package.metadata.atomos]\ndomain = \"desktop/session/login\"\n\n\
                     [build-dependencies]\natomos-revision = { path = \"../atomos-revision\" }\n\n\
                     [dependencies]\natomos-pam = { path = \"../atomos-pam\" }\n",
                ),
                (
                    "crates/atomos-pam/Cargo.toml",
                    "[package]\nname = \"atomos-pam\"\n\n[package.metadata.atomos]\ndomain = \"desktop/session/login\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the Archive Manager's engine on the formats' writers and the methods they \
                   share, its fence's own",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-archive-manager-model\", \"crates/atomos-archive\", \"crates/atomos-archive-methods\"]\n",
                ),
                (
                    "crates/atomos-archive-manager-model/Cargo.toml",
                    "[package]\nname = \"atomos-archive-manager-model\"\n\n[package.metadata.atomos]\n\
                     domain = \"desktop/apps/archive-manager\"\n\n\
                     [dependencies]\natomos-archive = { path = \"../atomos-archive\" }\n\
                     atomos-archive-methods = { path = \"../atomos-archive-methods\" }\n",
                ),
                (
                    "crates/atomos-archive/Cargo.toml",
                    "[package]\nname = \"atomos-archive\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n\n\
                     [dependencies]\natomos-archive-methods = { path = \"../atomos-archive-methods\" }\n",
                ),
                (
                    "crates/atomos-archive-methods/Cargo.toml",
                    "[package]\nname = \"atomos-archive-methods\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a named edge: the desktop's harness on the harness, and the harness reaching \
                   the machine it tests",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-desktop-testkit\", \"crates/atomos-init\", \"crates/atomos-testkit\"]\n",
                ),
                (
                    "crates/atomos-desktop-testkit/Cargo.toml",
                    "[package]\nname = \"atomos-desktop-testkit\"\n\n[package.metadata.atomos]\ndomain = \"desktop/libraries\"\n\n\
                     [dependencies]\natomos-testkit = { path = \"../atomos-testkit\" }\n",
                ),
                (
                    "crates/atomos-init/Cargo.toml",
                    "[package]\nname = \"atomos-init\"\n\n[package.metadata.atomos]\ndomain = \"machine\"\n",
                ),
                (
                    "crates/atomos-testkit/Cargo.toml",
                    "[package]\nname = \"atomos-testkit\"\n\n[package.metadata.atomos]\ndomain = \"test\"\n\n\
                     [dependencies]\natomos-init = { path = \"../atomos-init\" }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the build reaching the foundation, a development edge into the machine, and a \
               crate outside the workspace",
            files: &[
                WORKSPACE,
                ALPHA,
                INIT,
                (
                    "crates/atomos-builder/Cargo.toml",
                    "[package]\nname = \"atomos-builder\"\n\n[package.metadata.atomos]\ndomain = \"build\"\n\n\
                 [dependencies]\natomos-alpha = { workspace = true }\nserde = \"1\"\n\n\
                 [dev-dependencies]\natomos-init = { workspace = true }\n",
                ),
            ],
            links: &[],
        },
    ],
};
