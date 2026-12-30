// SPDX-License-Identifier: Apache-2.0

//! Where every crate belongs: the domain table, and each member's
//! declaration of its place in it (§5d rule 2).
//!
//! The table ([`DOMAINS`]) is the repository structure's (research
//! `repo-structure.md` §3.1, accepted 2026-12-20; refined by
//! `repo-standards.md` §3.1 and the coordinator's answer to the evening
//! list's 12.7 of 2026-12-22): eleven domains, each with the sentence a crate
//! of it belongs to, the role its crates have -- product, harness or
//! development tool (Q-597) -- and the domains a build of one of its crates
//! may reach. Three domains hold groups: the atomos Desktop its apps and its
//! session, each a folder per component, and its libraries; the Management
//! Plane its control and identity groups and their libraries; the commands
//! their families. The edges
//! the table does not permit but the structure needs are named, each with
//! its reason ([`NAMED_EDGES`]), and so are the edges it permits that a
//! decision refuses ([`REFUSED_EDGES`]).
//!
//! A member says where it belongs in its own manifest:
//!
//! ```toml
//! [package.metadata.atomos]
//! domain = "desktop/apps/calculator"
//! renamed = "atomos-calculator-multiprecision"
//! ```
//!
//! `domain` is a [`Place`] of the table, `<domain>[/<group>[/<component>]]`;
//! `renamed`, where a decision renames the crate, the name the move gives
//! it. The move of the repository into its domain folders (roadmap M3.82)
//! reads its map from these declarations ([`declared`], [`Declared::target`])
//! and deletes them in the same commit, since from then on the path is the
//! domain: one source, before the move and after it. The rules that hold the
//! structure (M3.79) read the place through [`Place`], which this module
//! makes from a flat member's declaration and from a moved member's folder,
//! `crates/<place>/<name>`, so that one rule holds both trees.
//!
//! The rule of this module, the deps stage's C-CRATES-3, holds that
//! every member's place is one of the table's, said once -- by its folder,
//! or until the move by its declaration -- and that the names the members
//! have after the move are one each.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use crate::manifests::{ROOT, finding, headers, members, toml_of};
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// What the crates of a domain are (Q-597): what ships, what tests it, or
/// what the workspace's own tasks run. The role is the domain's, with one
/// exception the coordinator's 12.7 of 2026-12-22 made: the desktop's test
/// kit lives in `desktop/libraries` beside the app kit, and is a harness by
/// its name and by §5d rule 3, which holds it to development dependencies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// Shipped, or linked into what ships.
    Product,
    /// Testing a machine: the simulated world, the prober, the harnesses
    /// and the checks only a test runs. Never in an image a machine runs;
    /// of the product, the command line alone reaches it, to run `atomos
    /// test` and `atomos run`.
    Harness,
    /// One of the workspace's own tasks, never shipped.
    Tool,
}

/// A group of a grouped domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Group {
    /// Its folder's name.
    pub name: &'static str,
    /// What a crate of it is, as a sentence.
    pub holds: &'static str,
    /// Whether it holds a folder per component -- one shipped product's
    /// crates and its data, catalogues and help beside them -- rather than
    /// crates directly.
    pub components: bool,
    /// Where a crate of it may reach outside its group, where the group
    /// narrows its domain's reach: each a domain, or a group as
    /// `<domain>/<group>`. None where the domain's reach and its own
    /// domain hold.
    pub reaches: Option<&'static [&'static str]>,
    /// Whether a crate of it may be under GPL-3.0-or-later (decision 0103;
    /// the licence is permitted by place and decided by the manifest).
    pub copyleft: bool,
}

/// A domain of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Domain {
    /// Its folder's name under `crates/`.
    pub name: &'static str,
    /// What a crate of it is, as a sentence: a crate belongs to the domain
    /// its own sentence in §5's table belongs to, a program to where it
    /// runs.
    pub holds: &'static str,
    /// What its crates are.
    pub role: Role,
    /// The other domains a build of one of its crates may reach, by its
    /// normal and build dependencies; development dependencies are no
    /// build's.
    pub reaches: &'static [&'static str],
    /// Its groups, in order; none for a flat domain, which holds its
    /// crates directly.
    pub groups: &'static [Group],
}

impl Domain {
    /// Whether it holds groups rather than crates.
    #[must_use]
    pub fn grouped(&self) -> bool {
        !self.groups.is_empty()
    }

    /// Its group of that name.
    #[must_use]
    pub fn group(&self, name: &str) -> Option<&'static Group> {
        self.groups.iter().find(|group| group.name == name)
    }
}

/// An edge between two crates the domains do not permit, permitted by
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedEdge {
    /// The crate that depends.
    pub from: &'static str,
    /// The crate it depends on.
    pub to: &'static str,
    /// Why the structure needs it.
    pub why: &'static str,
}

/// The domains, in the order a reader meets them: what everything stands
/// on, the build's side, the machine's, the tests and the tasks, and the
/// two grouped products.
pub const DOMAINS: &[Domain] = &[
    Domain {
        name: "foundation",
        holds: "a library or a format that both sides of §5, or several domains, hold, knowing nothing of any one of them",
        role: Role::Product,
        reaches: &[],
        groups: &[],
    },
    Domain {
        name: "config",
        holds: "the configuration language: reading, checking, claiming and editing a project",
        role: Role::Product,
        reaches: &["foundation", "network"],
        groups: &[],
    },
    Domain {
        name: "build",
        holds: "turning a checked configuration into an image: the planner, its store and its sandbox, the modules -- their kit, their declarations and their realisers -- the resources' vocabulary they declare in, and the encoders of what an image is made of",
        role: Role::Product,
        reaches: &["config", "foundation", "network"],
        groups: &[],
    },
    Domain {
        name: "cli",
        holds: "the atomos program, and what only it runs on an administrator's computer",
        role: Role::Product,
        reaches: &[
            "build",
            "config",
            "foundation",
            "machine",
            "network",
            "test",
        ],
        groups: &[],
    },
    Domain {
        name: "machine",
        holds: "a program on a machine atomos built, outside its network stack and its desktop, or a library only such programs use",
        role: Role::Product,
        reaches: &["foundation"],
        groups: &[],
    },
    Domain {
        name: "network",
        holds: "the atomos Network Manager and the network services atomos writes",
        role: Role::Product,
        reaches: &["foundation"],
        groups: &[],
    },
    Domain {
        name: "test",
        holds: "testing a machine: the simulated world of atomos test and atomos run, the prober inside a machine under test, the harnesses, and the checks only a test runs",
        role: Role::Harness,
        // A harness and a fixture reach the product they test, every
        // domain of it but the command line, which runs the tests and so
        // reaches them; no other product reaches them (the coordinator's
        // ruling of 2026-12-30 on the domains).
        reaches: &[
            "build",
            "config",
            "desktop",
            "foundation",
            "machine",
            "network",
            "plane",
        ],
        groups: &[],
    },
    Domain {
        name: "tools",
        holds: "the workspace's own tasks, never shipped: the CI's driver and rules, the manual's build, and the generators cargo xtask runs",
        role: Role::Tool,
        // A tool reaches what it works on, every domain of the product, and
        // the tests it drives; neither a product nor a test reaches it.
        reaches: &[
            "build",
            "cli",
            "config",
            "desktop",
            "foundation",
            "machine",
            "network",
            "plane",
            "test",
        ],
        groups: &[],
    },
    Domain {
        name: "commands",
        holds: "atomos's own commands for people and their scripts, each family a group (roadmap M24.30)",
        role: Role::Product,
        reaches: &["foundation"],
        groups: &[Group {
            name: "text",
            holds: "the commands that read and write text and structured text: jq among them",
            components: false,
            reaches: None,
            copyleft: false,
        }],
    },
    Domain {
        name: "plane",
        holds: "the atomos Management Plane (Q-511, Q-512)",
        role: Role::Product,
        reaches: &["build", "config", "foundation"],
        groups: &[
            Group {
                name: "control",
                holds: "the control plane's services",
                components: false,
                reaches: Some(&["build", "config", "foundation", "plane/libraries"]),
                copyleft: false,
            },
            Group {
                name: "identity",
                holds: "atomos Identity, the operational plane",
                components: false,
                // It reads the project (the coordinator's ruling of
                // 2026-12-30).
                reaches: Some(&["config", "foundation", "plane/libraries"]),
                copyleft: false,
            },
            Group {
                name: "libraries",
                holds: "what the control plane and Identity both use",
                components: false,
                reaches: Some(&["build", "config", "foundation"]),
                copyleft: false,
            },
        ],
    },
    Domain {
        name: "desktop",
        holds: "the atomos Desktop",
        role: Role::Product,
        reaches: &["foundation"],
        groups: &[
            Group {
                name: "apps",
                holds: "an app: its program, its model without a screen and its further parts, with its data, catalogues and help",
                components: true,
                reaches: Some(&["foundation", "desktop/libraries", "desktop/session"]),
                copyleft: true,
            },
            Group {
                name: "session",
                holds: "what runs a person's session and the login screen: the compositor, the desktop shell and the session's services, each a component",
                components: true,
                reaches: Some(&["foundation", "desktop/libraries"]),
                copyleft: true,
            },
            Group {
                name: "libraries",
                holds: "what several of the desktop's components use, named for what it holds: the app kit and the test kit among them",
                components: false,
                reaches: Some(&["foundation"]),
                copyleft: false,
            },
        ],
    },
];

/// The edges between crates that the domains do not permit, each named
/// with its reason. A program's crate reached for a few of its constants
/// is no named edge but a debt of the rule, which the interface edges' row
/// removes (roadmap M3.368); and the edge of `atomos-image`, a crate of
/// the foundation, to `atomos-init` is the debt `atomos-boot-disk` removes
/// (roadmap M3.80).
pub const NAMED_EDGES: &[NamedEdge] = &[
    NamedEdge {
        from: "atomos-desktop-testkit",
        to: "atomos-testkit",
        why: "the desktop's harness is built on the harness, whose timeouts it waits by (§5d rules 3 and 35; decision 0104)",
    },
    NamedEdge {
        from: "atomos-desktop-testkit",
        to: "atomos-test-harness",
        why: "the desktop's window tests run on GTK's thread by the one test harness (§5d rule 3; decision 0104, roadmap M3.224)",
    },
    NamedEdge {
        from: "atomos-desktop-testkit",
        to: "atomos-wayland",
        why: "the desktop's harness starts a shell's component in a test world, a compositor of the server library alone, never the compositor program's (the coordinator's ruling of 2026-12-28 03:48 on leakshell; \u{a7}5d rule 4)",
    },
    NamedEdge {
        from: "atomos-engine",
        to: "atomos-init",
        why: "the build carries into the initramfs what PID 1 declares it loads, never a copy: its modules and the hash's implementations (decision 0061; roadmap M15.71, M15.87)",
    },
    NamedEdge {
        from: "atomos-cli",
        to: "atomos-pdf-write",
        why: "the emergency sheet and the cold-start card are printed from a file of PDF, and everything atomos writes as PDF goes through the one writer (decision 0254 section 6; roadmap M18.28)",
    },
    NamedEdge {
        from: "atomos-cli",
        to: "atomos-pdf-syntax",
        why: "the papers' file says the day it was made as PDF's date, by the one reader's type of it, which the one writer takes (decision 0254 section 6; roadmap M18.28)",
    },
    NamedEdge {
        from: "atomos-composition",
        to: "atomos-template",
        why: "a file a configuration names is its template rendered with its values, the pure half of templating, no process and no file system (decision 0275 point 2; roadmap M3.139)",
    },
    NamedEdge {
        from: "atomos-engine",
        to: "atomos-resident-interface",
        why: "the build writes the list of what the way to sleep and back reads as the program that holds it reads it, from that program's own crate (decision 0400)",
    },
    NamedEdge {
        from: "atomos-modules",
        to: "atomos-resident-interface",
        why: "the module of the way to sleep sets the bound in bytes the kernel holds the resident program to from the program's own crate, as the broker's socket is its interface's (decision 0400)",
    },
    NamedEdge {
        from: "atomos-modules",
        to: "atomos-machine-record",
        why: "the modules show the keyring and the early unit reading, of their own `/run`, the sets of the vault's files the ESPs' machine record holds, where atomos-init hands them on (decision 0304 section 3)",
    },
    NamedEdge {
        from: "atomos-intrusion-detection",
        to: "atomos-dhcp",
        why: "a DHCPv4 message a served network carries is read by DHCP's one codec, to tell a server of the link that is not this machine (decision 0137; roadmap M5.285)",
    },
    NamedEdge {
        from: "atomos-time",
        to: "atomos-dns-exchange",
        why: "a time server's addresses are asked of one resolver by the one bounded exchange, over UDP and over TCP where the answer comes truncated, the answer held to the query (decision 0271)",
    },
];

/// An edge the domains permit that a decision refuses: what a crate's row
/// said beyond the domains, kept as data beside the table (the
/// coordinator's ruling of 2026-12-23 on the one direction).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusedEdge {
    /// The crate that may not depend, or [`EVERY`], every crate.
    pub from: &'static str,
    /// The crates the refusal leaves out: the one its decision permits.
    pub except: &'static [&'static str],
    /// The crate it may not depend on.
    pub to: &'static str,
    /// The kinds of dependency refused: `normal`, a `[dependencies]`
    /// table's, and `build`, a `[build-dependencies]` table's, a target's
    /// alike.
    pub kinds: &'static [&'static str],
    /// Why, with the decision that refuses it.
    pub why: &'static str,
}

/// The `from` of a [`RefusedEdge`] every crate's build is refused by.
pub const EVERY: &str = "*";

/// Both kinds of dependency a build links.
const BUILT: &[&str] = &["normal", "build"];

/// The edges the domains permit that a decision refuses, each with its
/// reason: a build links no harness, which a development dependency alone
/// names (§5d rule 3, REQ-DEP-232), but the desktop's harness the harness
/// it is built on and the CI's driver the fluidity and hardware harnesses; `atomos-revision` is a build script's alone; the binding of
/// Linux-PAM is the login daemon's alone (decision 0039); Giac is the
/// Calculator's answering helper's alone, no crate's build (decision
/// 0204); and the Archive Manager and its engine link no reader of an archive
/// (decisions 0114 and 0139).
pub const REFUSED_EDGES: &[RefusedEdge] = &[
    RefusedEdge {
        from: EVERY,
        except: &["atomos-desktop-testkit"],
        to: "atomos-testkit",
        kinds: BUILT,
        why: "the harness is in no build (\u{a7}5d rule 3): list it under [dev-dependencies], \
              and what the product needs from it moves into the product",
    },
    RefusedEdge {
        from: EVERY,
        except: &[],
        to: "atomos-desktop-testkit",
        kinds: BUILT,
        why: "the desktop's harness is in no build (\u{a7}5d rule 3): list it under \
              [dev-dependencies]",
    },
    RefusedEdge {
        from: EVERY,
        except: &[],
        to: "atomos-giac",
        kinds: BUILT,
        why: "Giac runs in the helper process that answers for it alone, behind the fifth \
              unsafe exception crate (\u{a7}3, decision 0204): no crate's build links it, \
              and the model's and the answers helper's tests name it as a development \
              dependency",
    },
    RefusedEdge {
        from: EVERY,
        except: &[],
        to: "atomos-cyclonedx",
        kinds: BUILT,
        why: "the bill of materials' oracle is a harness, in no build (REQ-DEP-232): list it \
              under [dev-dependencies]",
    },
    RefusedEdge {
        from: EVERY,
        except: &[],
        to: "atomos-report-oracles",
        kinds: BUILT,
        why: "the reports' oracles are a harness, in no build (REQ-DEP-232): list them under \
              [dev-dependencies]",
    },
    RefusedEdge {
        from: EVERY,
        // And the test daemon's, which records a desktop's rest with it in
        // test images alone, as `trace-rest` (decision 0225); and the
        // driver's command tree, which reads `--trigger` and `--tracefs` by
        // the harness's own reading (the coordinator's ruling of 2026-12-31).
        except: &[
            "atomos-ci",
            "atomos-hardware-harness",
            "atomos-task-grammar",
            "atomos-testd",
        ],
        to: "atomos-frametrace",
        kinds: BUILT,
        why: "the fluidity harness is the CI's driver's, never shipped (decision 0225, \
              REQ-DEP-232): list it under [dev-dependencies]",
    },
    RefusedEdge {
        from: EVERY,
        except: &["atomos-ci"],
        to: "atomos-hardware-harness",
        kinds: BUILT,
        why: "the hardware test harness is the CI's driver's, never shipped (decision 0263, \
              REQ-DEP-232): list it under [dev-dependencies]",
    },
    RefusedEdge {
        from: EVERY,
        except: &[],
        to: "atomos-revision",
        kinds: &["normal"],
        why: "atomos-revision is only ever a build dependency: list it under \
              [build-dependencies], for the build script that reads it",
    },
    RefusedEdge {
        from: EVERY,
        except: &["atomos-login"],
        to: "atomos-pam",
        kinds: BUILT,
        why: "the binding's library atomos-login alone links (decision 0039): every build that \
              links atomos-pam asks for the library too; ask atomos-login for what the crate \
              needs",
    },
    RefusedEdge {
        from: "atomos-archive-manager-model",
        except: &[],
        to: "atomos-archive-read",
        kinds: BUILT,
        why: "the engine parses no archive it must not trust: it writes by the formats' \
              writers, and the archive reader, a confined helper, reads (decisions 0114 and \
              0139; REQ-SEC-25)",
    },
    RefusedEdge {
        from: "atomos-archive-manager",
        except: &[],
        to: "atomos-archive-read",
        kinds: BUILT,
        why: "the Archive Manager reads no archive it must not trust: the archive reader, a \
              confined helper, does, and the app starts it (decisions 0114 and 0139; \
              REQ-SEC-25)",
    },
    RefusedEdge {
        from: "atomos-archive-manager",
        except: &[],
        to: "atomos-archive-reader",
        kinds: BUILT,
        why: "the archive reader is a confined helper the Archive Manager starts as a program \
              of its own, never a library it links: its tests alone name it, as a development \
              dependency (decisions 0114 and 0139; REQ-SEC-25)",
    },
    RefusedEdge {
        from: "atomos-archive-manager",
        except: &[],
        to: "atomos-archive-decoder",
        kinds: BUILT,
        why: "the Archive Manager decodes no archive it must not trust: the archive reader, a \
              confined helper, does, and the app starts it (decisions 0114 and 0139; \
              REQ-SEC-25)",
    },
    RefusedEdge {
        from: "atomos-archive-manager-model",
        except: &[],
        to: "atomos-archive-reader",
        kinds: BUILT,
        why: "the engine parses no archive it must not trust: it starts the archive reader, a \
              confined helper, and links none of it (decisions 0114 and 0139; REQ-SEC-25)",
    },
    RefusedEdge {
        from: "atomos-archive-manager-model",
        except: &[],
        to: "atomos-archive-decoder",
        kinds: BUILT,
        why: "the engine decodes no archive it must not trust: it writes by the encoder, and \
              the archive reader, a confined helper, decodes (decisions 0114 and 0139; \
              REQ-SEC-25)",
    },
];

impl RefusedEdge {
    /// The edge refused for `from`'s `kind` of dependency on `to`, if one
    /// is.
    #[must_use]
    pub fn of(from: &str, to: &str, kind: &str) -> Option<&'static Self> {
        REFUSED_EDGES.iter().find(|edge| {
            (edge.from == EVERY || edge.from == from)
                && !edge.except.contains(&from)
                && edge.to == to
                && edge.kinds.contains(&kind)
        })
    }
}

/// A crate a decision fences in whole, whatever the domains permit: its
/// build links the members it names and no other, and reaches none of
/// those it never may by any path of its build's dependencies. What a
/// crate's `links:` cell of `ci/dependency-direction.tsv` held of a
/// security property before the domain table replaced the column: the
/// mechanism went, the fence stays (the coordinator, 2026-12-30).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fence {
    /// The crate fenced in.
    pub of: &'static str,
    /// The members its build may link, each by a normal or a build
    /// dependency.
    pub links: &'static [&'static str],
    /// The members its build reaches by no path.
    pub never: &'static [&'static str],
    /// Why, with the decision that fences it.
    pub why: &'static str,
}

/// The crates fenced in, each with its reason: the Archive Manager and
/// its engine, which parse no archive they must not trust (decisions 0114
/// and 0139).
pub const FENCES: &[Fence] = &[
    Fence {
        of: "atomos-archive-manager",
        links: &[
            "atomos-archive",
            "atomos-archive-manager-model",
            "atomos-desktop-kit",
            "atomos-error",
            "atomos-gettext",
            "atomos-journal",
            "atomos-namespace",
            "atomos-programs",
            "atomos-quantity-notation",
            "atomos-syscall-process",
        ],
        never: &[
            "atomos-archive-decoder",
            "atomos-archive-read",
            "atomos-archive-reader",
        ],
        why: "the Archive Manager parses no archive it must not trust: it starts the archive \
              reader, a confined helper, which reads, and writes by its engine (decisions 0114 \
              and 0139; REQ-SEC-25)",
    },
    Fence {
        of: "atomos-archive-manager-model",
        links: &[
            "atomos-archive",
            "atomos-archive-encoder",
            "atomos-archive-methods",
            "atomos-arguments",
            "atomos-confinement",
            "atomos-fnmatch",
            "atomos-matching",
            "atomos-syscall",
            "atomos-syscall-process",
        ],
        never: &[
            "atomos-archive-decoder",
            "atomos-archive-read",
            "atomos-archive-reader",
        ],
        why: "the engine parses no archive it must not trust: it writes by the formats' \
              writers and the encoder, and starts the archive reader, a confined helper, which \
              reads (decisions 0114 and 0139; REQ-SEC-25)",
    },
];

impl Fence {
    /// The fence of `name`, if it is fenced in.
    #[must_use]
    pub fn of(name: &str) -> Option<&'static Self> {
        FENCES.iter().find(|fence| fence.of == name)
    }
}

/// The domain of the table named `name`.
#[must_use]
pub fn domain(name: &str) -> Option<&'static Domain> {
    DOMAINS.iter().find(|domain| domain.name == name)
}

/// Whether `text` is words of lowercase ASCII letters and digits joined by
/// single hyphens: `sound-recorder`, `atomos-calculator-model`.
#[must_use]
pub fn kebab(text: &str) -> bool {
    !text.is_empty()
        && text.split('-').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

/// Whether `name` is a name a crate of the workspace may have:
/// `atomos-` and words ([`kebab`]).
#[must_use]
pub fn crate_name(name: &str) -> bool {
    name.strip_prefix(PACKAGE_PREFIX).is_some_and(kebab)
}

/// A place of the table: a flat domain, a group of crates, or a component
/// of a group of components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    domain: &'static Domain,
    group: Option<&'static Group>,
    component: Option<String>,
}

impl Place {
    /// Its domain.
    #[must_use]
    pub fn domain(&self) -> &'static Domain {
        self.domain
    }

    /// Its group, in a grouped domain.
    #[must_use]
    pub fn group(&self) -> Option<&'static Group> {
        self.group
    }

    /// Its component, in a group of components.
    #[must_use]
    pub fn component(&self) -> Option<&str> {
        self.component.as_deref()
    }

    /// Whether a crate here may be under GPL-3.0-or-later.
    #[must_use]
    pub fn copyleft(&self) -> bool {
        self.group.is_some_and(|group| group.copyleft)
    }

    /// Whether this place's domain, or `<domain>/<group>`, is `named`.
    fn named(&self, named: &str) -> bool {
        match named.split_once('/') {
            Some((domain, group)) => {
                self.domain.name == domain && self.group.is_some_and(|own| own.name == group)
            }
            None => self.domain.name == named,
        }
    }

    /// Whether a build of a crate here may reach a crate at `other`, by
    /// the table alone: its own group, or within its domain where its group
    /// does not narrow the reach, or a domain or group its group or its
    /// domain reaches.
    #[must_use]
    pub fn reaches(&self, other: &Place) -> bool {
        let same_group = self.domain == other.domain && self.group == other.group;
        if same_group {
            return true;
        }
        match self.group.and_then(|group| group.reaches) {
            Some(reached) => reached.iter().any(|named| other.named(named)),
            None => {
                self.domain == other.domain
                    || self.domain.reaches.iter().any(|named| other.named(named))
            }
        }
    }
}

impl fmt::Display for Place {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.domain.name)?;
        if let Some(group) = self.group {
            write!(formatter, "/{}", group.name)?;
        }
        if let Some(component) = &self.component {
            write!(formatter, "/{component}")?;
        }
        Ok(())
    }
}

impl FromStr for Place {
    type Err = Error;

    /// `<domain>[/<group>[/<component>]]`, of the table.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut parts = text.split('/');
        let named = parts.next().unwrap_or_default();
        let domain = domain(named).ok_or_else(|| Error::Domain(named.to_owned()))?;
        let group = match (domain.grouped(), parts.next()) {
            (false, None) => None,
            (false, Some(_)) => return Err(Error::Flat(domain.name)),
            (true, None) => return Err(Error::Ungrouped(domain.name)),
            (true, Some(named)) => Some(domain.group(named).ok_or_else(|| Error::Group {
                domain: domain.name,
                group: named.to_owned(),
            })?),
        };
        let component = match (group, parts.next()) {
            (Some(group), None) if group.components => {
                return Err(Error::Component {
                    domain: domain.name,
                    group: group.name,
                });
            }
            (Some(group), Some(_)) if !group.components => {
                return Err(Error::ComponentInCrateGroup {
                    domain: domain.name,
                    group: group.name,
                });
            }
            (_, Some(named)) if !kebab(named) || named.split('-').next() == Some("atomos") => {
                return Err(Error::ComponentName(named.to_owned()));
            }
            (_, named) => named.map(str::to_owned),
        };
        if parts.next().is_some() {
            return Err(Error::Deeper(text.to_owned()));
        }
        Ok(Self {
            domain,
            group,
            component,
        })
    }
}

/// The directory the crates are under, from the repository's root.
const CRATES: &str = "crates/";

/// What every member's package name, and so its folder in a place, begins
/// with.
const PACKAGE_PREFIX: &str = "atomos-";

/// A path of the repository read as one in a crate ([`in_crate`]): the
/// crate's directory, its folder, and the path within it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InCrate<'a> {
    /// The crate's directory from the repository's root: `crates/<folder>`
    /// before the move, `crates/<place>/<folder>` after it.
    pub directory: &'a str,
    /// The crate's folder, the last part of its directory: its package's
    /// name.
    pub folder: &'a str,
    /// The path from the crate's directory, `src/lib.rs`; empty where the
    /// path is the directory itself.
    pub within: &'a str,
}

/// The crate the repository's `path` lies in, read by the domain table, so
/// that one reading holds the flat tree before the move and the placed one
/// after it (roadmap M3.82). After `crates/`, a first part that is a domain
/// of the table begins a place: its group follows where the domain has
/// groups and the next part is one of them, and a group of components is
/// followed by the component, whatever its name; the part after the place
/// is the crate's folder, named as its package, `atomos-<name>`, which no
/// domain's, group's or component's folder is. A first part that is no
/// domain is the crate's folder itself: a flat crate, `crates/<folder>`, as
/// every crate is until the move and a rule's case writes one
/// (`crates/a/src/x.rs`).
///
/// None for a path outside `crates/`, for one that ends before a crate's
/// folder -- `crates/desktop/apps/clocks` is a component, no crate -- and
/// for one beside the crates in a place: a component's `po/`, `data/` and
/// `ATTRIBUTION.md` (roadmap M3.252) are no crate's.
#[must_use]
pub fn in_crate(path: &str) -> Option<InCrate<'_>> {
    let rest = path.strip_prefix(CRATES)?;
    let mut parts = rest.split('/');
    // How many parts after `crates/` the place has.
    let place = match parts.next().and_then(domain) {
        None => 0,
        Some(domain) => match parts.next().and_then(|name| domain.group(name)) {
            None => 1,
            Some(group) if group.components => 3,
            Some(_) => 2,
        },
    };
    let mut parts = rest.split('/');
    let mut length = CRATES.len();
    for _ in 0..place {
        length += parts.next()?.len() + 1;
    }
    let folder = parts
        .next()
        .filter(|folder| !folder.is_empty())
        .filter(|folder| place == 0 || folder.starts_with(PACKAGE_PREFIX))?;
    let directory = &path[..length + folder.len()];
    let within = path[directory.len()..]
        .strip_prefix('/')
        .unwrap_or_default();
    Some(InCrate {
        directory,
        folder,
        within,
    })
}

/// Whether `path` is a crate's manifest: the `Cargo.toml` directly in a
/// crate's directory, as [`in_crate`] reads it -- never one of a fixture
/// under the crate's `tests/`.
#[must_use]
pub fn is_crate_manifest(path: &str) -> bool {
    in_crate(path).is_some_and(|krate| krate.within == "Cargo.toml")
}

/// Each crate's directory in `tree` by its folder's name, its package's,
/// as the crate's files lay it ([`in_crate`]): `crates/<folder>` before the
/// move, `crates/<place>/<folder>` after it -- where a rule finds a crate
/// it knows by its name alone, `atomos_alpha::` of a path in Rust, to read
/// its files. A crate is here by any file of it, a rule's case that writes
/// its sources alone too; [`crate::manifests::crate_directories`] holds
/// only those whose manifest is there, for a rule that asks whether a
/// crate is the workspace's.
#[must_use]
pub fn directories(tree: &Tree) -> BTreeMap<&str, &str> {
    tree.under(&[CRATES])
        .filter_map(|(path, _)| in_crate(path))
        .map(|krate| (krate.folder, krate.directory))
        .collect()
}

/// The places a rule's case lays its crates in, one after the other: flat,
/// as every crate lies until the move, in a domain alone, and in a
/// component -- so that a rule is shown to read a placed crate as it reads
/// a flat one ([`laid`]).
#[cfg(test)]
pub(crate) const CASE_PLACES: [&str; 3] = ["", "foundation", "desktop/apps/clocks"];

/// `path` of a rule's case written flat, laid as the move lays it with its
/// crate in `place`, one of [`CASE_PLACES`]: a crate's
/// `crates/atomos-<name>/...` under `crates/<place>/`; every other path,
/// and every path where `place` is empty, as it is.
#[cfg(test)]
pub(crate) fn laid(place: &str, path: &str) -> String {
    match path.strip_prefix(CRATES) {
        Some(rest) if !place.is_empty() && rest.starts_with(PACKAGE_PREFIX) => {
            format!("{CRATES}{place}/{rest}")
        }
        _ => path.to_owned(),
    }
}

/// What a member's declaration of its place cannot be.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No `[package.metadata.atomos]` table, or no `domain` in it.
    #[error(
        "declares no domain: write [package.metadata.atomos] with domain = \"<domain>[/<group>[/<component>]]\", a place of atomos_conformance::domains::DOMAINS"
    )]
    Undeclared,
    /// `[package.metadata.atomos]` that is no table.
    #[error("[package.metadata.atomos] is no table")]
    NotATable,
    /// A value that is no string.
    #[error("[package.metadata.atomos] {0} is no string")]
    NotAString(&'static str),
    /// A domain the table does not have.
    #[error("{0:?} is no domain of the table")]
    Domain(String),
    /// A group of a flat domain.
    #[error("{0} holds its crates directly, in no group")]
    Flat(&'static str),
    /// A grouped domain without its group.
    #[error("{0} holds groups, never a crate: name the group")]
    Ungrouped(&'static str),
    /// A group its domain does not have.
    #[error("{group:?} is no group of {domain}")]
    Group {
        /// The domain.
        domain: &'static str,
        /// The group asked for.
        group: String,
    },
    /// A group of components without the component.
    #[error("{domain}/{group} holds a folder per component: name the component")]
    Component {
        /// The domain.
        domain: &'static str,
        /// The group.
        group: &'static str,
    },
    /// A component in a group of crates.
    #[error("{domain}/{group} holds its crates directly, in no component")]
    ComponentInCrateGroup {
        /// The domain.
        domain: &'static str,
        /// The group.
        group: &'static str,
    },
    /// A component's name that is no product's name in kebab-case.
    #[error(
        "{0:?} is no component's name: a product's name in lowercase words joined by hyphens, never beginning with atomos"
    )]
    ComponentName(String),
    /// More than a component deep.
    #[error("{0:?} goes deeper than a component")]
    Deeper(String),
    /// A declaration written as dotted keys of `[package]`.
    #[error(
        "declares its place in dotted keys of [package]: write it as the section [package.metadata.atomos], its one form (§5d rule 2)"
    )]
    Dotted,
    /// A member in its place's folder that declares the place as well.
    #[error(
        "its folder says its place: remove domain and renamed from [package.metadata.atomos], which say it a second time"
    )]
    Twice,
    /// A member in a place's folder named other than its package.
    #[error("its folder {0:?} is not named as its package")]
    Folder(String),
    /// A new name that is no crate's.
    #[error("renamed = {0:?} is no crate's name: atomos- and lowercase words joined by hyphens")]
    Renamed(String),
    /// A new name that is the crate's own.
    #[error("renamed = {0:?} is the crate's own name: leave renamed out")]
    RenamedToItself(String),
}

/// A member's declaration: its place, and the name the move gives it where
/// a decision renames it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    /// Where it belongs.
    pub place: Place,
    /// Its name after the move, where that is not its name now.
    pub renamed: Option<String>,
}

impl Declaration {
    /// What `manifest`, a member's manifest read as TOML, declares in
    /// `[package.metadata.atomos]` of its place: `domain` and `renamed`.
    /// The section's other keys are the facts of the crate's program, which
    /// the one table of programs reads and holds to the keys it has
    /// (`crates/atomos-programs/tests/table.rs`), refusing every other key:
    /// one reader for each key.
    ///
    /// # Errors
    ///
    /// [`Error`] for a manifest that declares no domain, a declaration that
    /// is no table, a value that is no string, a place that is not the
    /// table's, and a new name that is no crate's or the crate's own.
    pub fn read(manifest: &toml::Table) -> Result<Self, Error> {
        let package = manifest.get("package");
        let declared = package
            .and_then(|package| package.get("metadata"))
            .and_then(|metadata| metadata.get("atomos"))
            .ok_or(Error::Undeclared)?
            .as_table()
            .ok_or(Error::NotATable)?;
        let text = |key: &'static str| -> Result<Option<&str>, Error> {
            declared
                .get(key)
                .map(|value| value.as_str().ok_or(Error::NotAString(key)))
                .transpose()
        };
        let place = text("domain")?.ok_or(Error::Undeclared)?.parse()?;
        let renamed = text("renamed")?.map(str::to_owned);
        if let Some(name) = &renamed {
            if !crate_name(name) {
                return Err(Error::Renamed(name.clone()));
            }
            let own = package
                .and_then(|package| package.get("name"))
                .and_then(toml::Value::as_str);
            if own == Some(name.as_str()) {
                return Err(Error::RenamedToItself(name.clone()));
            }
        }
        Ok(Self { place, renamed })
    }
}

/// A member with its declaration: what the move's map is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// Its package's name now.
    pub package: String,
    /// Its directory now, from the repository's root.
    pub directory: String,
    /// What its manifest declares.
    pub declaration: Declaration,
}

impl Declared {
    /// Its name after the move.
    #[must_use]
    pub fn name(&self) -> &str {
        self.declaration.renamed.as_deref().unwrap_or(&self.package)
    }

    /// Its directory after the move, from the repository's root: its place
    /// under `crates/`, and a folder named as its package.
    #[must_use]
    pub fn target(&self) -> String {
        format!("crates/{}/{}", self.declaration.place, self.name())
    }
}

/// The place a member's folder says, where it is in one --
/// `crates/<place>/<package>`, as the move (roadmap M3.82) leaves every
/// member -- or none for a flat member, `crates/<package>`, whose manifest
/// says it until the move: a member's place is said once, by its folder or
/// by its declaration, never by both. The declaration's reading goes with
/// the move's program, by the day its line of `ci/temporary-code.tsv` says.
fn placed(directory: &str, package: &str) -> Option<Result<Place, Error>> {
    let (place, folder) = directory.strip_prefix("crates/")?.rsplit_once('/')?;
    Some(if folder == package {
        place.parse()
    } else {
        Err(Error::Folder(folder.to_owned()))
    })
}

/// The place of the member at `directory` whose package is `package` and
/// whose manifest is `manifest`: its folder's, or before the move its
/// declaration's -- said once ([`placed`]); none where neither reads as a
/// place of the table, which the rule of the declarations finds.
pub(crate) fn place_of(directory: &str, package: &str, manifest: &toml::Table) -> Option<Place> {
    match placed(directory, package) {
        Some(place) => place.ok(),
        None => Declaration::read(manifest)
            .ok()
            .map(|declaration| declaration.place),
    }
}

/// Whether `manifest` says a place in `[package.metadata.atomos]`: a
/// `domain` or a `renamed`, the keys [`Declaration::read`] reads -- the
/// section's other keys, the facts of the crate's program and its fence
/// of features for the fuzz targets or the tests (`fuzzing-only`,
/// `testing-only`, C-CRYPTO-3), stay after the move.
fn declares_a_place(manifest: &toml::Table) -> bool {
    manifest
        .get("package")
        .and_then(|package| package.get("metadata"))
        .and_then(|metadata| metadata.get("atomos"))
        .and_then(toml::Value::as_table)
        .is_some_and(|section| section.contains_key("domain") || section.contains_key("renamed"))
}

/// The id of the declaration's rule (decision 0279), of §5d rule 2.
const ID: &str = "C-CRATES-3";

/// Every member of the workspace `tree` holds whose declaration could be
/// read, in the order of their packages' names, and a finding for each
/// whose could not. A member whose manifest is not there or no TOML is the
/// finding of §5's rule alone, which reads every member's.
#[must_use]
pub fn declared(tree: &Tree) -> (Vec<Declared>, Vec<Finding>) {
    let (placed, found) = members_placed(tree);
    let declared = placed.into_iter().map(|(declared, _)| declared).collect();
    (declared, found)
}

/// [`declared`], each member with its manifest as read once: what the
/// structure's rules read beside the place.
pub(crate) fn members_placed(tree: &Tree) -> (Vec<(Declared, toml::Table)>, Vec<Finding>) {
    let root = match toml_of(tree, ROOT, ID) {
        Ok(root) => root,
        Err(unread) => return (Vec::new(), vec![unread]),
    };
    let mut theirs = Vec::new();
    let mut declared = Vec::new();
    let mut found = Vec::new();
    for (package, member) in members(tree, &root, &mut theirs) {
        let directory = member.directory;
        let parsed = member.manifest;
        let manifest = format!("{directory}/Cargo.toml");
        let text = tree
            .file(&manifest)
            .map_or_else(Default::default, String::from_utf8_lossy);
        let section = headers(&text)
            .into_iter()
            .find(|(header, _)| header == "package.metadata.atomos")
            .map(|(_, line)| line);
        let read = match placed(&directory, &package) {
            // After the move the folder says the place: once.
            Some(place) => place.and_then(|place| {
                if declares_a_place(&parsed) {
                    Err(Error::Twice)
                } else {
                    Ok(Declaration {
                        place,
                        renamed: None,
                    })
                }
            }),
            // The one form: the section, never dotted keys of [package].
            None => Declaration::read(&parsed)
                .and_then(|declaration| section.map(|_| declaration).ok_or(Error::Dotted)),
        };
        match read {
            Ok(declaration) => declared.push((
                Declared {
                    package,
                    directory,
                    declaration,
                },
                parsed,
            )),
            Err(error) => found.push(finding(
                &manifest,
                section.unwrap_or(0),
                ID,
                format!("{package}: {}", atomos_error::said(&error)),
            )),
        }
    }
    (declared, found)
}

/// §5d rule 2's declaration: every member declares a place of the table,
/// and the names the members have after the move are one each.
fn declarations(tree: &Tree) -> Vec<Finding> {
    let (declared, mut found) = declared(tree);
    let mut named: BTreeMap<&str, Vec<&Declared>> = BTreeMap::new();
    for member in &declared {
        named.entry(member.name()).or_default().push(member);
    }
    for (name, alike) in named.into_iter().filter(|(_, alike)| alike.len() > 1) {
        let packages: Vec<&str> = alike.iter().map(|member| member.package.as_str()).collect();
        for member in &alike {
            found.push(finding(
                &format!("{}/Cargo.toml", member.directory),
                0,
                ID,
                format!(
                    "{} are named {name} alike after the move: one crate, one name",
                    packages.join(" and ")
                ),
            ));
        }
    }
    found
}

/// The cases' workspace: two members.
const WORKSPACE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-beta\"]\n",
);
/// A member in a flat domain.
const FLAT: (&str, &str) = (
    "crates/atomos-alpha/Cargo.toml",
    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
);

/// The cases' workspace after the move: its members found by the move's
/// globs.
const PLACED_WORKSPACE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/*/atomos-*\", \"crates/*/*/atomos-*\", \"crates/*/*/*/atomos-*\"]\n",
);

/// The declaration's rule.
pub(crate) const DECLARED: Rule = Rule {
    id: ID,
    paragraph: "§5d.2 domain",
    holds: "every member's place is one of the domain table's, said once: by its folder, crates/<place>/<package>, or until the move by its declaration; and the members' names after the move are one each",
    // A table -- the domains -- matched to the tree (measurement 0182).
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[ROOT, "crates/"],
    reads: Reads::Text,
    check: declarations,
    breakers: &[
        Case {
            name: "a member that declares no domain",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[lints]\nworkspace = true\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a declaration without its domain",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[package.metadata.atomos]\nrenamed = \"atomos-gamma\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a declaration that is no table",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\nmetadata.atomos = \"build\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a declaration in dotted keys of [package]",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\nmetadata.atomos.domain = \"build\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a domain that is no string",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[package.metadata.atomos]\ndomain = [\"build\"]\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a domain the table does not have",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[package.metadata.atomos]\ndomain = \"system\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a group of a flat domain",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[package.metadata.atomos]\ndomain = \"build/engine\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a grouped domain without its group",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[package.metadata.atomos]\ndomain = \"desktop\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a group its domain does not have",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[package.metadata.atomos]\ndomain = \"desktop/shell\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a group of components without the component",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[package.metadata.atomos]\ndomain = \"desktop/apps\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a component in a group of crates",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[package.metadata.atomos]\ndomain = \"desktop/libraries/kit\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a component named as a crate",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[package.metadata.atomos]\ndomain = \"desktop/apps/atomos-calculator\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a place deeper than a component",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[package.metadata.atomos]\ndomain = \"desktop/apps/calculator/model\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a new name that is no crate's",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[package.metadata.atomos]\ndomain = \"build\"\nrenamed = \"Beta\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a new name that is the crate's own",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[package.metadata.atomos]\ndomain = \"build\"\nrenamed = \"atomos-beta\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "two members named alike after the move",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[package.metadata.atomos]\ndomain = \"build\"\nrenamed = \"atomos-alpha\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a member in its place's folder that declares it too",
            files: &[
                PLACED_WORKSPACE,
                (
                    "crates/foundation/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a member in a folder that is no place",
            files: &[
                (
                    "Cargo.toml",
                    "[workspace]\nmembers = [\"crates/system/atomos-alpha\"]\n",
                ),
                (
                    "crates/system/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a member in a place's folder named other than its package",
            files: &[
                (
                    "Cargo.toml",
                    "[workspace]\nmembers = [\"crates/foundation/alpha\"]\n",
                ),
                (
                    "crates/foundation/alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "no root manifest",
            files: &[FLAT],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "a member in its place's folder found by the globs",
            files: &[
                PLACED_WORKSPACE,
                (
                    "crates/foundation/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\nrole = \"service\"\n",
                ),
                (
                    "crates/desktop/apps/calculator/atomos-calculator-beta/Cargo.toml",
                    "[package]\nname = \"atomos-calculator-beta\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a flat domain, and a component renamed",
            files: &[
                WORKSPACE,
                FLAT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\nmetadata.cargo-machete.ignored = []\n\n[package.metadata.atomos]\ndomain = \"desktop/apps/calculator\"\nrenamed = \"atomos-calculator-beta\"\n\n[[bin]]\nname = \"beta\"\n",
                ),
            ],
            links: &[],
        },
    ],
};

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;

    use super::{
        DOMAINS, Declaration, Declared, EVERY, Error, FENCES, InCrate, NAMED_EDGES, Place,
        REFUSED_EDGES, RefusedEdge, Role, crate_name, declared, in_crate, is_crate_manifest, kebab,
    };
    use crate::Tree;

    /// A place of the table, read.
    fn place(text: &str) -> Place {
        text.parse()
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    }

    /// Every place of the table, a component named `component` where a
    /// group holds components.
    fn every_place(component: &str) -> Vec<String> {
        let mut places = Vec::new();
        for domain in DOMAINS {
            if domain.groups.is_empty() {
                places.push(domain.name.to_owned());
            }
            for group in domain.groups {
                if group.components {
                    places.push(format!("{}/{}/{component}", domain.name, group.name));
                } else {
                    places.push(format!("{}/{}", domain.name, group.name));
                }
            }
        }
        places
    }

    /// Verifies: Q-339, Q-597 (the domain table). Technique: inspection of
    /// the table as data. Oracle: specification (repo-structure §3.1 and
    /// §3.2, repo-standards §3.1: names lowercase words, every reach a
    /// place of the table, a domain flat or grouped, the roles of Q-597).
    /// The table is well formed: one name each, every reach and every
    /// group's reach a place of the table, never its own domain; the test
    /// and tools domains are the harnesses' and the tools', every other
    /// one the product's.
    #[test]
    fn the_table_names_each_place_once_and_reaches_only_its_own_places() {
        let names: BTreeSet<&str> = DOMAINS.iter().map(|domain| domain.name).collect();
        assert_eq!(names.len(), DOMAINS.len());
        for domain in DOMAINS {
            assert!(
                kebab(domain.name) && !domain.holds.is_empty(),
                "{}",
                domain.name
            );
            for reached in domain.reaches {
                assert!(
                    names.contains(reached) && *reached != domain.name,
                    "{reached}"
                );
            }
            let groups: BTreeSet<&str> = domain.groups.iter().map(|group| group.name).collect();
            assert_eq!(groups.len(), domain.groups.len(), "{}", domain.name);
            for group in domain.groups {
                assert!(
                    kebab(group.name) && !group.holds.is_empty(),
                    "{}",
                    group.name
                );
                for reached in group.reaches.unwrap_or_default() {
                    match reached.split_once('/') {
                        Some((other, its)) => assert!(
                            super::domain(other)
                                .and_then(|other| other.group(its))
                                .is_some()
                                && (other, its) != (domain.name, group.name),
                            "{reached}"
                        ),
                        None => assert!(names.contains(reached) && *reached != domain.name),
                    }
                }
            }
            let role = match domain.name {
                "test" => Role::Harness,
                "tools" => Role::Tool,
                _ => Role::Product,
            };
            assert_eq!(domain.role, role, "{}", domain.name);
        }
        // GPL-3.0-or-later is permitted in the desktop's components alone
        // (decision 0103; repo-standards §0 item 6).
        let copyleft: Vec<String> = every_place("calculator")
            .into_iter()
            .filter(|text| place(text).copyleft())
            .collect();
        assert_eq!(
            copyleft,
            ["desktop/apps/calculator", "desktop/session/calculator"]
        );
        for edge in NAMED_EDGES {
            assert!(crate_name(edge.from) && crate_name(edge.to) && !edge.why.is_empty());
        }
        // A fence names crates, and none it both lets its crate link and
        // never lets it reach.
        for fence in FENCES {
            assert!(
                crate_name(fence.of)
                    && fence
                        .links
                        .iter()
                        .chain(fence.never)
                        .all(|name| crate_name(name))
                    && fence.links.iter().all(|name| !fence.never.contains(name))
                    && !fence.never.is_empty()
                    && !fence.why.is_empty()
            );
        }
        for edge in REFUSED_EDGES {
            assert!(
                (edge.from == EVERY || crate_name(edge.from))
                    && edge.except.iter().all(|name| crate_name(name))
                    && crate_name(edge.to)
                    && edge
                        .kinds
                        .iter()
                        .all(|kind| ["normal", "build"].contains(kind))
                    && !edge.kinds.is_empty()
                    && !edge.why.is_empty()
            );
        }
    }

    /// Verifies: REQ-CI-596. Technique: partition. Oracle: specification
    /// (decisions 0039, 0114 and 0139; §5d rule 3).
    /// An edge is refused by the kind of dependency its refusal names, for
    /// every crate but the ones it leaves out, and a development
    /// dependency by none.
    #[test]
    fn an_edge_is_refused_by_its_kind_for_every_crate_but_the_ones_left_out() {
        let refused = |from: &str, to: &str, kind: &str| RefusedEdge::of(from, to, kind).is_some();
        assert!(refused("atomos-cli", "atomos-testkit", "normal"));
        assert!(refused("atomos-cli", "atomos-testkit", "build"));
        assert!(!refused("atomos-cli", "atomos-testkit", "development"));
        assert!(!refused(
            "atomos-desktop-testkit",
            "atomos-testkit",
            "normal"
        ));
        assert!(refused("atomos-cli", "atomos-revision", "normal"));
        assert!(!refused("atomos-cli", "atomos-revision", "build"));
        assert!(refused("atomos-keyring", "atomos-pam", "normal"));
        assert!(!refused("atomos-login", "atomos-pam", "normal"));
        assert!(refused(
            "atomos-archive-manager-model",
            "atomos-archive-read",
            "normal"
        ));
        assert!(refused(
            "atomos-archive-manager",
            "atomos-archive-read",
            "normal"
        ));
        assert!(!refused(
            "atomos-archive-manager",
            "atomos-archive-read",
            "development"
        ));
        assert!(!refused(
            "atomos-archive-reader",
            "atomos-archive-read",
            "normal"
        ));
        assert!(refused(
            "atomos-archive-manager",
            "atomos-archive-reader",
            "normal"
        ));
        assert!(!refused(
            "atomos-archive-manager",
            "atomos-archive-reader",
            "development"
        ));
    }

    /// Verifies: repo-structure §3.1 ("reaching is one-directional").
    /// Technique: graph property. Oracle: invariant (a strict order has no
    /// cycle).
    /// No domain, and no group of a domain, reaches itself again through
    /// the others: each can be put in an order in which every one reaches
    /// only earlier ones.
    #[test]
    fn the_domains_reach_one_way() {
        let mut domains_in_order: Vec<&str> = Vec::new();
        while domains_in_order.len() < DOMAINS.len() {
            let next = DOMAINS
                .iter()
                .find(|domain| {
                    !domains_in_order.contains(&domain.name)
                        && domain
                            .reaches
                            .iter()
                            .all(|reached| domains_in_order.contains(reached))
                })
                .unwrap_or_else(|| panic!("a cycle among the domains past {domains_in_order:?}"));
            domains_in_order.push(next.name);
        }
        assert_eq!(domains_in_order[0], "foundation");
        // The same, place by place: within a grouped domain, the groups
        // reach one way too.
        let every: Vec<Place> = every_place("component")
            .iter()
            .map(|text| place(text))
            .collect();
        let mut ordered: Vec<&Place> = Vec::new();
        while ordered.len() < every.len() {
            let next = every
                .iter()
                .find(|candidate| {
                    !ordered.contains(candidate)
                        && every.iter().all(|other| {
                            other == *candidate
                                || !candidate.reaches(other)
                                || ordered.contains(&other)
                        })
                })
                .unwrap_or_else(|| panic!("a cycle among the places past {ordered:?}"));
            ordered.push(next);
        }
    }

    /// Verifies: repo-structure §3.2, repo-standards §3.2. Technique:
    /// partition (each form of a place). Oracle: specification.
    /// A place is a flat domain, a group of crates, or a component; each is
    /// read and written back the same.
    #[test]
    fn a_place_is_a_flat_domain_a_group_of_crates_or_a_component() {
        let flat = place("build");
        assert_eq!(flat.domain().name, "build");
        assert_eq!((flat.group(), flat.component()), (None, None));
        let group = place("desktop/libraries");
        assert_eq!(group.group().map(|group| group.name), Some("libraries"));
        assert_eq!(group.component(), None);
        let component = place("desktop/apps/sound-recorder");
        assert_eq!(component.component(), Some("sound-recorder"));
        assert!(component.copyleft() && !group.copyleft() && !flat.copyleft());
        for text in [
            "build",
            "desktop/libraries",
            "desktop/apps/sound-recorder",
            "plane/control",
        ] {
            assert_eq!(place(text).to_string(), text);
        }
    }

    /// Verifies: repo-structure §3.2, repo-standards §3.2. Technique:
    /// partition (each way a place can be wrong). Oracle: specification.
    /// Each malformed place is refused, saying what it is.
    #[test]
    fn a_place_that_is_not_the_table_s_is_refused_saying_why() {
        let refused = |text: &str| text.parse::<Place>().expect_err(text);
        assert_eq!(refused(""), Error::Domain(String::new()));
        assert_eq!(refused("system"), Error::Domain("system".to_owned()));
        assert_eq!(refused("Build"), Error::Domain("Build".to_owned()));
        assert_eq!(refused("build/engine"), Error::Flat("build"));
        assert_eq!(refused("build/"), Error::Flat("build"));
        assert_eq!(refused("desktop"), Error::Ungrouped("desktop"));
        assert_eq!(
            refused("desktop/shell"),
            Error::Group {
                domain: "desktop",
                group: "shell".to_owned()
            }
        );
        assert_eq!(
            refused("desktop/apps"),
            Error::Component {
                domain: "desktop",
                group: "apps"
            }
        );
        assert_eq!(
            refused("plane/control/manager"),
            Error::ComponentInCrateGroup {
                domain: "plane",
                group: "control"
            }
        );
        for name in [
            "atomos-calculator",
            "atomos",
            "Calculator",
            "sound--recorder",
            "",
            "a_b",
        ] {
            let text = format!("desktop/apps/{name}");
            assert_eq!(
                refused(&text),
                Error::ComponentName(name.to_owned()),
                "{text}"
            );
        }
        assert_eq!(
            refused("desktop/apps/calculator/model"),
            Error::Deeper("desktop/apps/calculator/model".to_owned())
        );
        // Each refusal says itself in a sentence that names what to do or
        // what is wrong.
        for (text, said) in [
            ("system", "\"system\" is no domain of the table"),
            (
                "build/engine",
                "build holds its crates directly, in no group",
            ),
            (
                "desktop",
                "desktop holds groups, never a crate: name the group",
            ),
            ("desktop/shell", "\"shell\" is no group of desktop"),
            (
                "desktop/apps",
                "desktop/apps holds a folder per component: name the component",
            ),
            (
                "plane/control/manager",
                "plane/control holds its crates directly, in no component",
            ),
            (
                "desktop/apps/Calculator",
                "\"Calculator\" is no component's name: a product's name in lowercase words joined by hyphens, never beginning with atomos",
            ),
            (
                "desktop/apps/calculator/model",
                "\"desktop/apps/calculator/model\" goes deeper than a component",
            ),
        ] {
            assert_eq!(refused(text).to_string(), said);
        }
    }

    /// Verifies: repo-structure §5 rule 45 and its named edges, the
    /// coordinator's 12.7. Technique: partition (same group, same domain,
    /// a reached domain, a group's narrowed reach, an unreached domain).
    /// Oracle: specification (the domain table as written there).
    /// A place reaches its own group, its own domain where no group
    /// narrows it, and what its domain or its group reaches, never more.
    #[test]
    fn a_place_reaches_what_its_domain_or_its_group_names() {
        let reaches = |from: &str, to: &str| place(from).reaches(&place(to));
        assert!(reaches("build", "build"));
        assert!(reaches("build", "config") && reaches("build", "network"));
        assert!(!reaches("build", "machine") && !reaches("build", "cli"));
        assert!(!reaches("foundation", "build") && !reaches("machine", "network"));
        assert!(reaches("cli", "test") && reaches("tools", "test") && !reaches("test", "tools"));
        assert!(reaches("test", "machine") && reaches("test", "desktop/apps/clocks"));
        assert!(!reaches("test", "cli"));
        assert!(reaches("tools", "plane/identity") && reaches("tools", "desktop/libraries"));
        assert!(!reaches("machine", "test") && !reaches("build", "tools"));
        assert!(reaches("desktop/apps/clocks", "desktop/session/shell"));
        assert!(reaches("desktop/apps/clocks", "desktop/apps/weather"));
        assert!(reaches("desktop/libraries", "foundation"));
        assert!(!reaches("desktop/libraries", "test"));
        assert!(!reaches("desktop/libraries", "desktop/apps/clocks"));
        assert!(!reaches("desktop/libraries", "desktop/session/shell"));
        assert!(reaches("desktop/session/shell", "desktop/libraries"));
        assert!(!reaches("desktop/session/shell", "desktop/apps/clocks"));
        assert!(reaches("plane/control", "plane/libraries"));
        assert!(reaches("plane/control", "plane/control"));
        assert!(reaches("plane/control", "build"));
        assert!(!reaches("plane/control", "plane/identity"));
        assert!(!reaches("plane/identity", "plane/control"));
        assert!(!reaches("plane/identity", "build"));
        assert!(
            reaches("plane/identity", "plane/libraries") && reaches("plane/identity", "config")
        );
        assert!(!reaches("plane/libraries", "plane/control"));
        assert!(!reaches("foundation", "plane/libraries"));
    }

    /// Verifies: §5d rule 2's declaration. Technique: partition (a
    /// declaration whole, without its new name, beside its program's facts,
    /// and each way one is wrong). Oracle: specification.
    /// What a manifest declares is read, and each wrong declaration is
    /// refused with its kind.
    #[test]
    fn a_declaration_is_its_place_and_its_new_name() {
        let read = |text: &str| Declaration::read(&text.parse::<toml::Table>().expect("TOML"));
        let whole = read(
            "[package]\nname = \"atomos-wayland\"\n\n[package.metadata.atomos]\n\
             domain = \"desktop/session/compositor\"\nrenamed = \"atomos-compositor-wayland\"\n",
        )
        .expect("a declaration");
        assert_eq!(whole.place, place("desktop/session/compositor"));
        assert_eq!(whole.renamed.as_deref(), Some("atomos-compositor-wayland"));
        let bare = read("[package.metadata.atomos]\ndomain = \"cli\"\n").expect("a declaration");
        assert_eq!((bare.place, bare.renamed), (place("cli"), None));
        let beside = read(
            "[package.metadata.atomos]\ndomain = \"desktop/session/search\"\n\
             needs = [\"atomos-search-feed\"]\nrole = \"service\"\nsession = true\n",
        )
        .expect("a declaration beside its program's facts");
        assert_eq!(
            (beside.place, beside.renamed),
            (place("desktop/session/search"), None)
        );
        for (text, error) in [
            ("[package]\nname = \"atomos-a\"\n", Error::Undeclared),
            ("[lib]\n", Error::Undeclared),
            (
                "[package.metadata.atomos]\nrenamed = \"atomos-b\"\n",
                Error::Undeclared,
            ),
            ("[package.metadata]\natomos = 1\n", Error::NotATable),
            (
                "[package.metadata.atomos]\ndomain = 4\n",
                Error::NotAString("domain"),
            ),
            (
                "[package.metadata.atomos]\ndomain = \"cli\"\nrenamed = true\n",
                Error::NotAString("renamed"),
            ),
            (
                "[package.metadata.atomos]\ndomain = \"cli\"\nrenamed = \"cli\"\n",
                Error::Renamed("cli".to_owned()),
            ),
            (
                "[package]\nname = \"atomos-a\"\n[package.metadata.atomos]\ndomain = \"cli\"\nrenamed = \"atomos-a\"\n",
                Error::RenamedToItself("atomos-a".to_owned()),
            ),
            (
                "[package.metadata.atomos]\ndomain = \"cli/command\"\n",
                Error::Flat("cli"),
            ),
        ] {
            assert_eq!(read(text), Err(error), "{text}");
        }
    }

    /// Verifies: decemberplan §3.4 item 1 (the move reads its map from the
    /// manifests). Technique: partition (flat, group, component, renamed).
    /// Oracle: specification (repo-standards §3.2: a crate's folder named
    /// as its package, under its place).
    /// Every member's target is its place under crates/ and its name after
    /// the move; a member that cannot be read is §5's finding, not this
    /// rule's.
    #[test]
    fn the_map_is_each_member_s_place_and_name_after_the_move() {
        let mut tree = Tree::new();
        tree.insert(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\", \"crates/atomos-gone\"]\n",
        );
        for (name, declaration) in [
            ("atomos-alpha", "domain = \"foundation\""),
            ("atomos-kit", "domain = \"desktop/libraries\""),
            (
                "atomos-multiprecision",
                "domain = \"desktop/apps/calculator\"\nrenamed = \"atomos-calculator-multiprecision\"",
            ),
        ] {
            tree.insert(
                format!("crates/{name}/Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\n\n[package.metadata.atomos]\n{declaration}\n"
                ),
            );
        }
        tree.insert("crates/atomos-broken/Cargo.toml", "[package\n");
        let (declared, found) = declared(&tree);
        assert_eq!(found, []);
        let targets: Vec<(&str, String)> = declared
            .iter()
            .map(|member| (member.directory.as_str(), member.target()))
            .collect();
        assert_eq!(
            targets,
            [
                (
                    "crates/atomos-alpha",
                    "crates/foundation/atomos-alpha".to_owned()
                ),
                (
                    "crates/atomos-kit",
                    "crates/desktop/libraries/atomos-kit".to_owned()
                ),
                (
                    "crates/atomos-multiprecision",
                    "crates/desktop/apps/calculator/atomos-calculator-multiprecision".to_owned()
                ),
            ]
        );
        let renamed: &Declared = &declared[2];
        assert_eq!(
            (renamed.package.as_str(), renamed.name()),
            ("atomos-multiprecision", "atomos-calculator-multiprecision")
        );
    }

    /// Verifies: §5d rule 2's declaration, its finding's place. Technique:
    /// partition (the declaration's header there, or none). Oracle:
    /// specification (a finding names the line to mend, nought for the
    /// file as a whole).
    /// A wrong declaration's finding is at its header's line; a missing
    /// one at the manifest as a whole, naming the package.
    #[test]
    fn a_finding_names_the_declaration_s_line_and_the_package() {
        let mut tree = Tree::new();
        tree.insert(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/atomos-a\", \"crates/atomos-b\"]\n",
        );
        tree.insert(
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\ndomain = \"nowhere\"\n",
        );
        tree.insert(
            "crates/atomos-b/Cargo.toml",
            "[package]\nname = \"atomos-b\"\n",
        );
        let (declared, found) = declared(&tree);
        assert_eq!(declared, Vec::<Declared>::new());
        let said: BTreeMap<&str, (usize, &str)> = found
            .iter()
            .map(|finding| {
                (
                    finding.path.as_str(),
                    (finding.line, finding.message.as_str()),
                )
            })
            .collect();
        assert_eq!(said["crates/atomos-a/Cargo.toml"].0, 4);
        assert!(
            said["crates/atomos-a/Cargo.toml"]
                .1
                .starts_with("atomos-a: \"nowhere\"")
        );
        assert_eq!(said["crates/atomos-b/Cargo.toml"].0, 0);
        assert!(
            said["crates/atomos-b/Cargo.toml"]
                .1
                .starts_with("atomos-b: declares no domain")
        );
    }

    /// Verifies: roadmap M3.82 (one reading of a crate's path before the
    /// move and after it). Technique: partition (a flat crate, a rule's
    /// case, a flat domain, a group of crates, a component; the crate's
    /// directory itself; a path outside the crates, and one that ends in a
    /// place). Oracle: specification (repo-structure §3.2: a crate's
    /// folder under its place, `crates/<place>/<name>`).
    /// A path is read as its crate's directory, folder and path within,
    /// in either tree; a path that reaches no crate's folder is in none.
    #[test]
    fn a_path_is_read_as_its_crate_in_the_flat_tree_and_the_placed_one() {
        for (path, directory, folder, within) in [
            (
                "crates/atomos-ci/src/plan.rs",
                "crates/atomos-ci",
                "atomos-ci",
                "src/plan.rs",
            ),
            ("crates/a/src/x.rs", "crates/a", "a", "src/x.rs"),
            ("crates/a", "crates/a", "a", ""),
            ("crates/a/", "crates/a", "a", ""),
            (
                "crates/foundation/atomos-x/src/lib.rs",
                "crates/foundation/atomos-x",
                "atomos-x",
                "src/lib.rs",
            ),
            (
                "crates/foundation/atomos-x",
                "crates/foundation/atomos-x",
                "atomos-x",
                "",
            ),
            (
                "crates/desktop/apps/clocks/atomos-clocks/src/main.rs",
                "crates/desktop/apps/clocks/atomos-clocks",
                "atomos-clocks",
                "src/main.rs",
            ),
            (
                "crates/desktop/apps/clocks/atomos-clocks/po/LINGUAS",
                "crates/desktop/apps/clocks/atomos-clocks",
                "atomos-clocks",
                "po/LINGUAS",
            ),
            (
                "crates/desktop/libraries/atomos-y/Cargo.toml",
                "crates/desktop/libraries/atomos-y",
                "atomos-y",
                "Cargo.toml",
            ),
            (
                "crates/plane/control/atomos-z/tests/fixtures/a/Cargo.toml",
                "crates/plane/control/atomos-z",
                "atomos-z",
                "tests/fixtures/a/Cargo.toml",
            ),
        ] {
            assert_eq!(
                in_crate(path),
                Some(InCrate {
                    directory,
                    folder,
                    within
                }),
                "{path}"
            );
        }
        for path in [
            "src/plan.rs",
            "Cargo.toml",
            "docs/crates/a/x.md",
            "fuzz/targets/x.rs",
            "crates",
            "crates/",
            "crates/foundation",
            "crates/foundation/",
            "crates/desktop",
            "crates/desktop/apps",
            "crates/desktop/apps/clocks",
            "crates/plane/control/",
            "crates/desktop/apps/clocks/po/LINGUAS",
            "crates/desktop/apps/clocks/data/clocks.desktop",
            "crates/desktop/apps/clocks/ATTRIBUTION.md",
            "crates/foundation/README.md",
            "crates/foundation/alpha/Cargo.toml",
        ] {
            assert_eq!(in_crate(path), None, "{path}");
        }
        // A crate's manifest is the one directly in its directory.
        for manifest in [
            "crates/a/Cargo.toml",
            "crates/foundation/atomos-x/Cargo.toml",
            "crates/desktop/apps/clocks/atomos-clocks/Cargo.toml",
        ] {
            assert!(is_crate_manifest(manifest), "{manifest}");
        }
        for other in [
            "Cargo.toml",
            "crates/Cargo.toml",
            "crates/foundation/Cargo.toml",
            "crates/a/tests/fixtures/b/Cargo.toml",
            "crates/desktop/libraries/atomos-y/src/Cargo.toml",
            "fuzz/Cargo.toml",
        ] {
            assert!(!is_crate_manifest(other), "{other}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: roadmap M3.82. Technique: property (any place of the
        /// table, any crate's folder, any path within it, in both trees).
        /// Oracle: invariant (the path is written from the crate's
        /// directory and the path within it; the directory is its place's
        /// and the folder's, or the folder's alone in the flat tree).
        #[test]
        fn any_path_in_a_crate_is_read_back_as_its_directory_and_the_rest(
            component in "[a-z][a-z0-9]{0,8}",
            folder in "atomos-[a-z0-9-]{0,12}",
            within in "([a-zA-Z0-9_.-]{1,8}/){0,3}[a-zA-Z0-9_.-]{1,8}",
        ) {
            let mut directories = vec![format!("crates/{folder}")];
            for place in every_place(&component) {
                directories.push(format!("crates/{place}/{folder}"));
            }
            for directory in directories {
                let path = format!("{directory}/{within}");
                prop_assert_eq!(
                    in_crate(&path),
                    Some(InCrate {
                        directory: &directory,
                        folder: &folder,
                        within: &within,
                    })
                );
                prop_assert_eq!(
                    in_crate(&directory).map(|krate| (krate.directory, krate.within)),
                    Some((directory.as_str(), ""))
                );
            }
        }

        /// Verifies: roadmap M3.82. Technique: property (any text).
        /// Oracle: invariant (a crate read is a directory under `crates/`
        /// that ends in its folder, the path its directory and the rest;
        /// anything else is in no crate, never a panic).
        #[test]
        fn any_text_is_in_a_crate_or_in_none(text in "(crates/)?[a-z/-]{0,40}|.{0,40}") {
            if let Some(krate) = in_crate(&text) {
                prop_assert!(krate.directory.starts_with("crates/"));
                let ending = format!("/{}", krate.folder);
                prop_assert!(krate.directory.ends_with(&ending));
                prop_assert!(!krate.folder.is_empty() && !krate.folder.contains('/'));
                let rest = &text[krate.directory.len()..];
                prop_assert_eq!(rest.strip_prefix('/').unwrap_or(rest), krate.within);
            }
        }

        /// Verifies: repo-structure §3.2. Technique: property (round trip).
        /// Oracle: invariant (a place written is the place read).
        /// Every place of the table, with any component's name, is read
        /// back as it is written.
        #[test]
        fn every_place_of_the_table_is_read_as_it_is_written(
            component in "[a-z][a-z0-9]{0,8}(-[a-z0-9]{1,8}){0,2}",
        ) {
            prop_assume!(!component.starts_with("atomos"));
            for text in every_place(&component) {
                let read: Place = text.parse().map_err(|error| {
                    TestCaseError::fail(format!("{text}: {}", atomos_error::said(&error)))
                })?;
                prop_assert_eq!(read.to_string(), text);
            }
        }

        /// Verifies: §5d rule 2's declaration. Technique: property (any
        /// text).
        /// Oracle: invariant (a place read is one of the table's, written
        /// back the same; anything else is refused, never a panic).
        #[test]
        fn any_text_is_a_place_of_the_table_or_refused(text in "[a-z/-]{0,40}|.{0,40}") {
            if let Ok(read) = text.parse::<Place>() {
                prop_assert_eq!(read.to_string(), text);
            }
        }
    }
}
