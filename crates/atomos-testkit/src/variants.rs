// SPDX-License-Identifier: Apache-2.0

//! The configuration's pairwise variants (round 14, analysis A1): each block
//! of the schema a factor, each with the levels a configuration may take it
//! at, and [`rows`] of them that between them hold every pair of levels of
//! every two factors -- far fewer than every combination, and every
//! interaction of two blocks in one.
//!
//! Every row is one a build takes: two levels the schema refuses together
//! are apart, in no row, and each pair of them is [`apart`], a variant of
//! its own with what its refusal says. A level brings what it names and no
//! other level has to -- a network, a resolver, a vault, a pool's size -- so
//! that what is left to disagree is what the levels themselves say.
//!
//! A block the factors do not vary says why in [`NOT_VARIED`]; a test holds
//! the two lists to the schema's blocks. Built in process by
//! `atomos-modules`' tests and booted by `atomos-cli`'s; the table is here,
//! the harness's, so that both build the same.

use std::collections::BTreeSet;

use crate::pairwise::{self, Pair};

/// One variant: its levels, by name, and the configuration they write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variant {
    /// Each factor's level, `factor=level`, in the factors' order.
    pub levels: String,
    /// The configuration, named after the variant.
    pub source: String,
}

/// The container image a level names: a test that builds one replaces it
/// with an image it keeps.
pub const CONTAINER_IMAGE: &str = "docker.io/traefik/whoami:v1";

/// Two levels the schema refuses together, in a variant of their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The two, `factor=level factor=level`.
    pub pair: String,
    /// The variant: every factor's first level but these, and those the
    /// refusal needs beside them.
    pub variant: Variant,
    /// What the refusal says, in part.
    pub says: &'static str,
}

/// Every row's variant, named `v0`, `v1` and on.
#[must_use]
pub fn rows() -> Vec<Variant> {
    let levels: Vec<usize> = FACTORS.iter().map(|factor| factor.levels.len()).collect();
    pairwise::rows(&levels, &apart_by_index)
        .iter()
        .enumerate()
        .map(|(index, row)| drafted(row, &format!("v{index}")))
        .collect()
}

/// Every two levels apart, each in its variant, named `apart`.
///
/// # Panics
///
/// Where the table names a factor or a level it does not have.
#[must_use]
pub fn apart() -> Vec<Refusal> {
    APART
        .iter()
        .map(|each| {
            let mut row = vec![0; FACTORS.len()];
            for (factor, level) in each.with.iter().chain(&each.pair) {
                let (index, at) = level_of(factor, level);
                row[index] = at;
            }
            let [(fa, la), (fb, lb)] = each.pair;
            Refusal {
                pair: format!("{fa}={la} {fb}={lb}"),
                variant: drafted(&row, "apart"),
                says: each.says,
            }
        })
        .collect()
}

/// The schema's blocks a factor varies: the first word of each factor's
/// name.
#[must_use]
pub fn varied() -> BTreeSet<&'static str> {
    FACTORS
        .iter()
        .map(|factor| factor.name.split([':', ' ']).next().unwrap_or_default())
        .collect()
}

/// One configuration, being written: what each level adds to it.
#[derive(Default)]
struct Draft {
    /// Whole top-level blocks, as written.
    top: Vec<String>,
    networks: Vec<String>,
    users: Vec<String>,
    apps: Vec<String>,
    containers: Vec<String>,
    pods: Vec<String>,
    drivers: BTreeSet<&'static str>,
    /// What a level installs: the program it runs, or the packages' level's.
    packages: BTreeSet<&'static str>,
    /// The subvolumes, with no mount, an app keeps its state on: on the
    /// first pool, where there is one.
    kept: BTreeSet<&'static str>,
    routes: Vec<String>,
    acknowledge: Vec<String>,
    /// How the vault opens, where something needs it to.
    unlock: &'static str,
    /// Whether a level references a secret in the vault.
    secrets: bool,
    /// Whether PostgreSQL keeps databases: in memory, and acknowledged so,
    /// where there is no pool.
    databases: bool,
    /// The networks a level names and does not declare: `lan` and `wan`,
    /// declared as the served and the uplink's factors declare them where
    /// those leave them out.
    needs: BTreeSet<&'static str>,
}

/// The served network, as the served factor and every level that names it
/// declare it.
const LAN: &str = "  - name: lan\n    role: provider\n    vlan: 10\n    address: \
                   192.168.10.1/24\n    port: pci-0000:00:11.0\n    tagged: false\n    dhcp:\n      \
                   range: 192.168.10.100-192.168.10.200\n";

/// The uplink, as a level that names it declares it.
const WAN: &str = "  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\n    port: \
                   pci-0000:00:10.0\n    tagged: false\n";

impl Draft {
    /// The configuration, whole: with what its levels need and do not bring
    /// -- a network one names, a network served where resolvers are declared
    /// and resolvers where one is, a vault where a secret is referenced or a
    /// host key kept, a pool's size on a virtual machine.
    fn written(&mut self, name: &str) -> String {
        for (network, declared) in [("lan", LAN), ("wan", WAN)] {
            let there = self
                .networks
                .iter()
                .any(|item| item.starts_with(&format!("  - name: {network}\n")));
            if self.needs.contains(network) && !there {
                self.networks.push(declared.to_owned());
            }
        }
        let has = |top: &[String], start: &str| top.iter().any(|block| block.starts_with(start));
        let serves =
            |networks: &[String]| networks.iter().any(|item| item.contains("role: provider"));
        if has(&self.top, "dns:") && !serves(&self.networks) {
            self.networks.push(LAN.to_owned());
        }
        // A resolver to ask where there is a way out to ask through; a
        // machine with none answers its own names alone (Q-268).
        let out = self
            .networks
            .iter()
            .any(|item| item.contains("public: true"));
        if serves(&self.networks) && !has(&self.top, "dns:") && out {
            self.top
                .push("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n".to_owned());
        }
        let pooled = has(&self.top, "storage:");
        // SSH on a machine with a pool keeps its host key in the vault.
        if self.secrets || (pooled && has(&self.top, "ssh:")) {
            self.top
                .push(format!("vault:\n  unlock: {}\n", self.unlock));
        }
        // A subvolume the state is kept on, which an app names, the pool's
        // last: the storage block ends with its subvolumes.
        for subvolume in &self.kept {
            if let Some(block) = self
                .top
                .iter_mut()
                .find(|block| block.starts_with("storage:"))
            {
                block.push_str("        - name: ");
                block.push_str(subvolume);
                block.push('\n');
            }
        }
        if pooled && has(&self.top, "target: vm") {
            self.top
                .push("vm:\n  pools:\n    - pool: data\n      size: 8GiB\n".to_owned());
        }
        if self.databases && !pooled {
            self.acknowledge.push(
                "  - warning: databases-in-memory\n    because: a variant's notes\n".to_owned(),
            );
        }
        let mut out = format!("name: {name}\n");
        for block in &self.top {
            out.push_str(block);
        }
        let mut list = |key: &str, items: &[String]| {
            if !items.is_empty() {
                out.push_str(key);
                out.push_str(":\n");
                for item in items {
                    out.push_str(item);
                }
            }
        };
        list("networks", &self.networks);
        list("users", &self.users);
        list("apps", &self.apps);
        list("containers", &self.containers);
        list("pods", &self.pods);
        list("acknowledge", &self.acknowledge);
        if !self.packages.is_empty() {
            let packages: Vec<&str> = self.packages.iter().copied().collect();
            out.push_str("packages: [");
            out.push_str(&packages.join(", "));
            out.push_str("]\n");
        }
        if !self.drivers.is_empty() {
            let drivers: Vec<&str> = self.drivers.iter().copied().collect();
            out.push_str("drivers: [");
            out.push_str(&drivers.join(", "));
            out.push_str("]\n");
        }
        if !self.routes.is_empty() {
            out.push_str("firewall:\n  routes:\n");
            for route in &self.routes {
                out.push_str(route);
            }
        }
        out
    }
}

/// What a level does to a configuration.
type Level = (&'static str, fn(&mut Draft));

/// A block of the schema, and the levels a configuration may take it at:
/// the first, where there is one, is the block left out.
struct Factor {
    name: &'static str,
    levels: &'static [Level],
}

fn nothing(_: &mut Draft) {}

/// Every factor: the schema's blocks, varied.
const FACTORS: &[Factor] = &[
    Factor {
        name: "target",
        levels: &[
            ("vm", |d| d.top.push("target: vm\n".into())),
            ("installation", |d| {
                d.top.push("target: installation\n".into());
            }),
            ("network_boot", |d| {
                d.top.push("target: network_boot\n".into());
            }),
        ],
    },
    Factor {
        name: "networks:uplink",
        levels: &[
            ("none", nothing),
            ("dhcp", |d| {
                d.networks.push(
                    "  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\n    \
                     port: pci-0000:00:10.0\n    tagged: false\n"
                        .into(),
                );
            }),
            ("pppoe", |d| {
                d.networks.push(
                    "  - name: wan\n    role: consumer\n    address: pppoe\n    public: true\n    \
                     port: pci-0000:00:10.0\n    tagged: false\n    pppoe:\n      username: \
                     office@isp.example\n      password: vault:isp\n"
                        .into(),
                );
                d.secrets = true;
            }),
        ],
    },
    Factor {
        name: "networks:served",
        levels: &[
            ("none", nothing),
            ("one", |d| {
                d.needs.insert("lan");
            }),
            ("two", |d| {
                d.needs.insert("lan");
                d.networks.push(
                    "  - name: guests\n    role: provider\n    vlan: 20\n    address: \
                     192.168.20.1/24\n    port: pci-0000:00:11.0\n    tagged: true\n"
                        .into(),
                );
            }),
        ],
    },
    Factor {
        name: "networks:wlan",
        levels: &[
            ("none", nothing),
            ("joined", |d| {
                d.networks.push(
                    "  - name: shop\n    role: consumer\n    address: dhcp\n    port: \
                     3c:22:fb:5a:10:01\n    wlan:\n      ssid: Shop Floor\n      passphrase: \
                     vault:wifi\n"
                        .into(),
                );
                d.drivers.insert("wifi");
                d.secrets = true;
            }),
        ],
    },
    // Written where something needs it, and only there: a vault opened for
    // nothing and a secret in none are each refused on their own, which
    // coherence's tests hold.
    Factor {
        name: "vault",
        levels: &[
            ("passphrase", |d| d.unlock = "passphrase"),
            ("hypervisor", |d| d.unlock = "hypervisor"),
            ("tpm", |d| d.unlock = "tpm"),
        ],
    },
    Factor {
        name: "storage",
        levels: &[
            ("none", nothing),
            ("one disk", |d| {
                d.top.push(
                    "storage:\n  pools:\n    - name: data\n      disks: 1\n      \
                     enforce_integrity: false\n      subvolumes:\n        - name: srv\n          \
                     mount: /srv\n"
                        .into(),
                );
                d.acknowledge.push(
                    "  - warning: pool-without-integrity\n    because: the pool of a test\n".into(),
                );
            }),
            ("two disks", |d| {
                d.top.push(
                    "storage:\n  pools:\n    - name: data\n      disks: 2\n      subvolumes:\n        \
                     - name: srv\n          mount: /srv\n"
                        .into(),
                );
            }),
        ],
    },
    Factor {
        name: "journal",
        levels: &[
            ("default", nothing),
            ("kept", |d| {
                d.top.push("journal:\n  keep: 30d\n  size: 1GiB\n".into());
            }),
        ],
    },
    Factor {
        name: "time",
        levels: &[
            ("default", nothing),
            ("servers", |d| {
                d.top.push("time:\n  servers: [time.example.net]\n".into());
            }),
        ],
    },
    Factor {
        name: "dns",
        levels: &[
            ("default", nothing),
            ("upstream", |d| {
                d.top
                    .push("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n".into());
            }),
            ("unchecked", |d| {
                d.top
                    .push("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n  dnssec: false\n".into());
                d.acknowledge.push(
                    "  - warning: dns-without-dnssec\n    because: the names of a test\n".into(),
                );
            }),
        ],
    },
    Factor {
        name: "users and ssh",
        levels: &[
            ("none", nothing),
            ("a user", |d| {
                d.users
                    .push("  - name: ada\n    groups: [sudo]\n    shell: /bin/bash\n".into());
            }),
            ("ssh", |d| {
                d.users.push("  - name: ada\n".into());
                d.top.push(
                    "ssh:\n  reachable_from: [lan]\n  users:\n    - name: ada\n      keys:\n        \
                     - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop\n"
                        .into(),
                );
                d.needs.insert("lan");
            }),
        ],
    },
    Factor {
        name: "apps",
        levels: &[
            ("none", nothing),
            ("isolated", |d| {
                d.apps.push(
                    "  - name: worker\n    description: Works alone\n    command: [/usr/bin/sleep, \
                     infinity]\n    isolated: true\n"
                        .into(),
                );
            }),
            ("on a port", |d| {
                d.apps.push(
                    "  - name: board\n    description: A board\n    command: [/usr/bin/busybox, \
                     httpd, -f, -p, \"8080\", -h, /srv]\n    isolated: false\n    port: 8080\n    proxied: \
                     false\n    reachable_from: [lan]\n"
                        .into(),
                );
                d.packages.insert("busybox");
                d.needs.insert("lan");
            }),
            ("with state", |d| {
                d.apps.push(
                    "  - name: keeper\n    description: Keeps what it learns\n    command: \
                     [/usr/bin/sleep, infinity]\n    isolated: false\n    subvolume: keeper\n"
                        .into(),
                );
                d.kept.insert("keeper");
            }),
        ],
    },
    Factor {
        name: "containers and pods",
        levels: &[
            ("none", nothing),
            ("a container", |d| {
                d.networks
                    .push("  - name: pods\n    role: provider\n    address: 10.88.0.1/24\n".into());
                d.containers.push(
                    "  - name: echo\n    image: docker.io/traefik/whoami:v1\n    network: pods\n"
                        .into(),
                );
            }),
            ("a pod", |d| {
                d.networks
                    .push("  - name: pods\n    role: provider\n    address: 10.88.0.1/24\n".into());
                d.pods.push("  - name: wiki\n    network: pods\n".into());
                d.containers.push(
                    "  - name: wikiweb\n    image: docker.io/traefik/whoami:v1\n    pod: wiki\n"
                        .into(),
                );
            }),
            ("a container on a port", |d| {
                d.networks
                    .push("  - name: pods\n    role: provider\n    address: 10.88.0.1/24\n".into());
                d.containers.push(
                    "  - name: echo\n    image: docker.io/traefik/whoami:v1\n    network: pods\n    \
                     port: 80\n    proxied: false\n    reachable_from: [lan]\n"
                        .into(),
                );
                d.needs.insert("lan");
            }),
        ],
    },
    Factor {
        name: "postgres",
        levels: &[
            ("none", nothing),
            ("a database", |d| {
                d.top
                    .push("postgres:\n  databases:\n    - name: notes\n".into());
                d.databases = true;
            }),
            ("used by an app", |d| {
                d.top
                    .push("postgres:\n  databases:\n    - name: notes\n".into());
                d.databases = true;
                d.users.push("  - name: reader\n    service: true\n".into());
                d.apps.push(
                    "  - name: notes-reader\n    description: Reads the notes\n    command: \
                     [/usr/bin/sleep, infinity]\n    isolated: true\n    user: reader\n    \
                     databases:\n      - name: notes\n        access: read\n"
                        .into(),
                );
            }),
        ],
    },
    Factor {
        name: "kiosk",
        levels: &[
            ("none", nothing),
            ("console", |d| {
                d.users.push("  - name: kiosk\n    service: true\n".into());
                d.top.push(
                    "kiosk:\n  user: kiosk\n  command: [/usr/bin/top, -b]\n  display: console\n"
                        .into(),
                );
            }),
        ],
    },
    Factor {
        name: "drivers",
        levels: &[
            ("none", nothing),
            ("audio", |d| {
                d.drivers.insert("audio");
            }),
            ("graphics", |d| {
                d.drivers.insert("amd_graphics");
                d.drivers.insert("intel_graphics");
            }),
        ],
    },
    Factor {
        name: "wireguard",
        levels: &[
            ("none", nothing),
            ("a network of its own", |d| {
                d.networks
                    .push("  - name: vpn\n    role: provider\n    address: 10.99.0.1/24\n".into());
                d.top.push(
                    "wireguard:\n  - network: vpn\n    peers:\n      - name: sensor-hall\n        \
                     address: 10.99.0.2\n        key: \
                     AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
                        .into(),
                );
                // Reached from outside, through the public network.
                d.needs.insert("wan");
                // Its server key, which the vault holds.
                d.secrets = true;
            }),
        ],
    },
    Factor {
        name: "domain and sites",
        levels: &[
            ("none", nothing),
            ("a site", |d| {
                d.top.push("domain: office.example.com\n".into());
                d.apps.push(
                    "  - name: intranet\n    description: The office's pages\n    command: \
                     [/usr/bin/busybox, httpd, -f, -p, \"8090\", -h, /srv]\n    isolated: false\n    port: \
                     8090\n    reachable_from: [lan]\n"
                        .into(),
                );
                d.acknowledge.push(
                    "  - warning: internal-certificate\n    because: the office's devices trust \
                     it\n"
                        .into(),
                );
                d.packages.insert("busybox");
                d.needs.insert("lan");
                // The internal CA's root, which the vault holds.
                d.secrets = true;
            }),
            ("a public site", |d| {
                d.top.push("domain: office.example.com\n".into());
                d.apps.push(
                    "  - name: intranet\n    description: The office's pages\n    command: \
                     [/usr/bin/busybox, httpd, -f, -p, \"8090\", -h, /srv]\n    isolated: false\n    port: \
                     8090\n    reachable_from: [lan]\n    certificate: public\n"
                        .into(),
                );
                d.top.push("exposure:\n  apps: [intranet]\n".into());
                // The address its certificate is asked for under (Q-247).
                d.top
                    .push("acme:\n  email: ops@office.example.com\n".into());
                d.acknowledge.push(
                    "  - warning: public-site\n    because: the office's shop is on the internet\n"
                        .into(),
                );
                d.packages.insert("busybox");
                // Reached from the internet, through the public network, and
                // from its own.
                d.needs.insert("lan");
                d.needs.insert("wan");
                d.secrets = true;
            }),
        ],
    },
    Factor {
        name: "firewall",
        levels: &[
            ("closed", nothing),
            ("out", |d| {
                d.routes.push("    - from: lan\n      to: wan\n".into());
                d.needs.insert("lan");
                d.needs.insert("wan");
            }),
        ],
    },
    Factor {
        name: "system",
        levels: &[
            ("default", nothing),
            ("written", |d| {
                d.top.push(
                    "system:\n  hostname: variant\n  timezone: Europe/Berlin\n  locale: \
                     de_DE.UTF-8\n  keyboard: de\n"
                        .into(),
                );
            }),
        ],
    },
    Factor {
        name: "dyndns",
        levels: &[
            ("none", nothing),
            ("kept", |d| {
                d.top.push(
                    "dyndns:\n  protocol: rfc2136\n  server: ns1.example.net\n  key_name: \
                     office-update.example.net\n  key: vault:tsig\n"
                        .into(),
                );
                d.needs.insert("wan");
                d.secrets = true;
                if !d.top.iter().any(|block| block.starts_with("domain:")) {
                    d.top.push("domain: office.example.com\n".into());
                }
            }),
        ],
    },
    Factor {
        name: "packages",
        levels: &[
            ("none", nothing),
            ("two", |d| {
                d.packages.insert("curl");
                d.packages.insert("jq");
            }),
        ],
    },
    Factor {
        name: "tests",
        levels: &[
            ("none", nothing),
            ("a port", |d| {
                d.top.push(
                    "tests:\n  - name: no-telnet\n    port: tcp/23\n    not: true\n    from: \
                     lan\n"
                        .into(),
                );
                d.needs.insert("lan");
            }),
        ],
    },
];

/// The blocks of the schema the factors leave alone, each with why: what
/// they hold is a name, a text or a file, which no other block's meaning
/// turns on, or something a factor above brings with it.
pub const NOT_VARIED: &[(&str, &str)] = &[
    ("name", "every variant has one, its row's"),
    ("description", "a text nothing reads but people"),
    ("variables", "replaced in the text before anything reads it"),
    (
        "files",
        "a file copied in, which an in-process build has none of",
    ),
    ("bonds", "the settings' and the router's acceptance test's"),
    (
        "exposure",
        "brought by the sites' factor, with a public site",
    ),
    (
        "acme",
        "brought by the sites' factor, with a public site, whose certificate is asked for under it",
    ),
    (
        "mounts",
        "filesystems somebody else made, which the runner's acceptance test mounts",
    ),
    (
        "vm",
        "the sizes of a virtual machine's pools, given where a pool is",
    ),
    ("acknowledge", "said beside each level that warns"),
    (
        "backup",
        "checked and not run yet: varied once the snapshot and the run are built (V6)",
    ),
    ("outputs", "what a target writes by default"),
    ("domain", "brought by the sites' factor"),
    ("users", "brought by the users' and the kiosk's factors"),
    ("ssh", "brought by the users' factor"),
    ("networks", "four factors of their own"),
    ("containers", "brought by the containers' factor"),
    ("pods", "brought by the containers' factor"),
    ("firewall", "a factor of its own: closed, or a route out"),
    ("machine", "the settings file's, not the configuration's"),
    (
        "from_the_project",
        "recorded as a project's machine is assembled, never written",
    ),
    (
        "written_empty",
        "a refusal a machine's file is read with, never written",
    ),
    ("trust", "derived as a project is assembled, never written"),
    (
        "reaches",
        "derived as a project is assembled, never written",
    ),
    (
        "asks",
        "taken from the project's tests as it is assembled, never written",
    ),
    (
        "links",
        "derived from the project's links as it is assembled, never written",
    ),
];

/// Two levels the schema refuses together, each a factor's and a level's
/// name, with the levels beside them their refusal needs to be the one it
/// is, and what it says: in no row, and tried on their own.
struct Apart {
    pair: [(&'static str, &'static str); 2],
    with: &'static [(&'static str, &'static str)],
    says: &'static str,
}

/// A secret, for a vault to be written: there is none without one.
const A_SECRET: &[(&str, &str)] = &[("networks:wlan", "joined")];

/// Every two levels the schema refuses together.
const APART: &[Apart] = &[
    Apart {
        pair: [("target", "vm"), ("storage", "two disks")],
        with: &[],
        says: "a pool on a virtual machine asks for more than one disk",
    },
    Apart {
        pair: [("target", "network_boot"), ("storage", "one disk")],
        with: &[],
        says: "a network-booted system declares storage pools",
    },
    Apart {
        pair: [("target", "network_boot"), ("storage", "two disks")],
        with: &[],
        says: "a network-booted system declares storage pools",
    },
    Apart {
        pair: [("storage", "none"), ("journal", "kept")],
        with: &[],
        says: "the journal is given a size on a machine with no pool",
    },
    // Which follows from the two before: a network-booted machine has no
    // pool to keep a journal in.
    Apart {
        pair: [("target", "network_boot"), ("journal", "kept")],
        with: &[],
        says: "the journal is given a size on a machine with no pool",
    },
    Apart {
        pair: [("target", "vm"), ("vault", "tpm")],
        with: A_SECRET,
        says: "the vault opens by tpm, which a target of vm cannot",
    },
    Apart {
        pair: [("target", "network_boot"), ("vault", "tpm")],
        with: A_SECRET,
        says: "the vault opens by tpm, which a target of network_boot cannot",
    },
    Apart {
        pair: [("target", "installation"), ("vault", "hypervisor")],
        with: A_SECRET,
        says: "the vault opens by hypervisor, which a target of installation cannot",
    },
    Apart {
        pair: [("target", "network_boot"), ("vault", "hypervisor")],
        with: A_SECRET,
        says: "the vault opens by hypervisor, which a target of network_boot cannot",
    },
    // An app's state is kept on a subvolume of a pool.
    Apart {
        pair: [("storage", "none"), ("apps", "with state")],
        with: &[],
        says: "keeps its state on a subvolume nobody declares",
    },
    Apart {
        pair: [("target", "network_boot"), ("apps", "with state")],
        with: &[],
        says: "keeps state on a machine that keeps nothing between boots",
    },
    // Caddy answers on 80 for the sites, where a container's port would be
    // forwarded.
    Apart {
        pair: [
            ("containers and pods", "a container on a port"),
            ("domain and sites", "a site"),
        ],
        with: &[],
        says: "where Caddy answers on it for the sites",
    },
    Apart {
        pair: [
            ("containers and pods", "a container on a port"),
            ("domain and sites", "a public site"),
        ],
        with: &[],
        says: "where Caddy answers on it for the sites",
    },
    // A resolver on the internet, from a machine with no way to it (Q-268).
    Apart {
        pair: [("networks:uplink", "none"), ("dns", "upstream")],
        with: &[],
        says: "nothing on this machine reaches the resolver",
    },
    Apart {
        pair: [("networks:uplink", "none"), ("dns", "unchecked")],
        with: &[],
        says: "nothing on this machine reaches the resolver",
    },
    // Which follows from the first and the one before: a hypervisor is a
    // virtual machine's, which has one disk.
    Apart {
        pair: [("vault", "hypervisor"), ("storage", "two disks")],
        with: &[("target", "vm")],
        says: "a pool on a virtual machine asks for more than one disk",
    },
];

/// A factor's index and its level's, by their names.
fn level_of(factor: &str, level: &str) -> (usize, usize) {
    let index = FACTORS
        .iter()
        .position(|each| each.name == factor)
        .unwrap_or_else(|| panic!("no factor {factor}"));
    let at = FACTORS[index]
        .levels
        .iter()
        .position(|(name, _)| *name == level)
        .unwrap_or_else(|| panic!("no level {level} of {factor}"));
    (index, at)
}

/// Whether two levels are apart.
fn apart_by_index(pair: Pair) -> bool {
    APART.iter().any(|each| {
        let [a, b] = each.pair.map(|(factor, level)| level_of(factor, level));
        let ((fa, la), (fb, lb)) = if a.0 < b.0 { (a, b) } else { (b, a) };
        (fa, la, fb, lb) == pair
    })
}

/// A row's levels, named, and the configuration they write.
fn drafted(row: &[usize], name: &str) -> Variant {
    let mut draft = Draft::default();
    let named: Vec<String> = FACTORS
        .iter()
        .zip(row)
        .map(|(factor, level)| {
            let (name, apply) = factor.levels[*level];
            apply(&mut draft);
            format!("{}={name}", factor.name)
        })
        .collect();
    Variant {
        levels: named.join(" "),
        source: draft.written(name),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{FACTORS, NOT_VARIED, apart_by_index, pairwise, rows};

    #[test]
    fn a_row_serves_networks_with_no_way_out_and_names_no_resolver() {
        // Q-268's offline variant, which a row is whatever the factors become:
        // the pair of an uplink of none and a served network is in one, and a
        // resolver beside them is apart.
        let offline = rows().into_iter().find(|variant| {
            variant.source.contains("role: provider")
                && !variant.source.contains("public: true")
                && !variant.source.contains("dns:")
        });
        assert!(offline.is_some(), "no row is a machine with no way out");
    }

    #[test]
    fn every_block_of_the_schema_is_varied_or_says_why_not() {
        let schema = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../atomos-config/src/schema/mod.rs"),
        )
        .expect("the schema");
        let start = schema
            .find("pub struct Config<N = Network> {")
            .expect("the configuration's struct");
        let body = &schema[start..start + schema[start..].find("\n}\n").expect("its end")];
        let blocks: Vec<&str> = body
            .lines()
            .filter_map(|line| line.trim().strip_prefix("pub "))
            .filter_map(|rest| rest.split_once(':').map(|(name, _)| name))
            .filter(|name| !name.contains(' '))
            .collect();
        let varied = super::varied();
        let excused: BTreeSet<&str> = NOT_VARIED.iter().map(|(block, _)| *block).collect();
        let neither: Vec<&&str> = blocks
            .iter()
            .filter(|block| !varied.contains(**block) && !excused.contains(**block))
            .collect();
        assert!(
            neither.is_empty(),
            "blocks of the schema no factor varies and nothing excuses: {neither:?}"
        );
        let gone: Vec<&&str> = excused
            .iter()
            .filter(|block| !blocks.contains(*block))
            .collect();
        assert!(gone.is_empty(), "excused, and no block any more: {gone:?}");
    }

    #[test]
    fn every_pair_of_levels_not_apart_is_in_a_row_and_none_apart_is() {
        let levels: Vec<usize> = FACTORS.iter().map(|factor| factor.levels.len()).collect();
        let rows = pairwise::rows(&levels, &apart_by_index);
        for (a, first) in FACTORS.iter().enumerate() {
            for (b, second) in FACTORS.iter().enumerate().skip(a + 1) {
                for (x, one) in first.levels.iter().enumerate() {
                    for (y, other) in second.levels.iter().enumerate() {
                        assert_eq!(
                            rows.iter().any(|row| row[a] == x && row[b] == y),
                            !apart_by_index((a, x, b, y)),
                            "{}={} beside {}={}",
                            first.name,
                            one.0,
                            second.name,
                            other.0
                        );
                    }
                }
            }
        }
    }
}
