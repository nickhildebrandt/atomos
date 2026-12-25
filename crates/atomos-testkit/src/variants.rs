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
//!
//! A variant is written as a person writes a machine (Q-271): the project of
//! the one machine it is, whose file declares its networks, its site and its
//! domain, and the machine's file, which says what it is on each network and
//! everything else it is and does.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::pairwise::{self, Pair, Unfitted};

/// The project file's name, as `atomos_config::project::FILE` says it: the
/// harness depends on no crate whose tests it serves.
const PROJECT_FILE: &str = "atomos.project.yaml";

/// One variant: its levels, by name, and the two files they write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variant {
    /// Each factor's level, `factor=level`, in the factors' order.
    pub levels: String,
    /// The variant's name: its project's, and its one machine's.
    pub name: String,
    /// The project's file, `atomos.project.yaml`: its name, its domain, its
    /// site and its networks, and its one machine.
    pub project: String,
    /// The machine's file, `<name>.atomos.yaml`.
    pub machine: String,
}

impl Variant {
    /// The machine's file's name, `<name>.atomos.yaml`, as its entry in the
    /// project names it.
    #[must_use]
    pub fn file(&self) -> String {
        format!("{}.atomos.yaml", self.name)
    }

    /// The variant written into the directory `at`, made where it is not:
    /// its project's file and its machine's. Answers the machine's, which a
    /// command reads.
    ///
    /// # Panics
    ///
    /// Where the directory or a file cannot be written.
    #[must_use]
    pub fn write(&self, at: &Path) -> PathBuf {
        std::fs::create_dir_all(at).expect("a directory for the project");
        std::fs::write(at.join(PROJECT_FILE), &self.project).expect("the project's file");
        let machine = at.join(self.file());
        std::fs::write(&machine, &self.machine).expect("the machine's file");
        machine
    }
}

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

/// Every row's variant, named `v0`, `v1` and on: the rows that hold every
/// two levels, and after them a machine that provides nothing -- the first
/// row, no network served and its identity written -- the one kind of
/// machine whose `sleep` is a choice (Q-465), which no pair of levels
/// alone makes.
///
/// # Panics
///
/// Where the table's pairs apart leave a factor no level beside the levels
/// of a row -- most often two pairs apart that imply a third the table's
/// list of pairs apart does not name -- said by the factors' and levels'
/// names.
#[must_use]
pub fn rows() -> Vec<Variant> {
    let levels: Vec<usize> = FACTORS.iter().map(|factor| factor.levels.len()).collect();
    let made = pairwise::rows(&levels, &apart_by_index);
    let mut rows = made.unwrap_or_else(|error| panic!("{}", unfitted(&error)));
    let mut idle = vec![0; FACTORS.len()];
    for (factor, level) in [("networks:served", "none"), ("identity", "written")] {
        let (index, at) = level_of(factor, level);
        idle[index] = at;
    }
    rows.push(idle);
    rows.iter()
        .enumerate()
        .map(|(index, row)| drafted(row, &format!("v{index}")))
        .collect()
}

/// Which of the [`rows`] a run boots (round 14's A1, Q-189).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Booting {
    /// Every row: the release tier's, which leaves nothing out.
    Every,
    /// The row of the day `n` days after the epoch: the days counted
    /// through the rows, so that as many days in a row as there are rows
    /// boot each row once -- a merge's, which boots one.
    OfTheDay(usize),
}

/// The [`rows`] a run boots, in their order: those `booting` takes, and
/// beside them each that `asked` names -- a variant asked for again by its
/// test's name, or the day's, listed before midnight and run by its name
/// after it, which the next day's choice would leave out.
#[must_use]
pub fn booted(booting: Booting, asked: impl Fn(&Variant) -> bool) -> Vec<Variant> {
    let rows = rows();
    let of_the_day = match booting {
        Booting::Every => None,
        Booting::OfTheDay(day) => day.checked_rem(rows.len()),
    };
    rows.into_iter()
        .enumerate()
        .filter(|(index, variant)| {
            booting == Booting::Every || of_the_day == Some(*index) || asked(variant)
        })
        .map(|(_, variant)| variant)
        .collect()
}

/// Whether a run's filter asks for the test `name` by name, as libtest
/// selects a test: its whole name where the run asks for exact names
/// (`--exact`), a part of it where it does not, and none where the run
/// gives no filter -- what [`booted`]'s `asked` is told of a variant's test.
#[must_use]
pub fn asked_by(filter: Option<&str>, exact: bool, name: &str) -> bool {
    filter.is_some_and(|filter| {
        if exact {
            name == filter
        } else {
            name.contains(filter)
        }
    })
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
        .flat_map(|name| {
            if name == "identity" {
                IDENTITY.to_vec()
            } else {
                vec![name]
            }
        })
        .collect()
}

/// The fields of the machine's identity, which the factor `identity` varies
/// together: each written as atomos recommends it, or each otherwise -- the
/// clock and the country its site's in the project.
const IDENTITY: &[&str] = &["timezone", "keyboard", "locale", "country", "sleep"];

/// One configuration, being written: what each level adds to it.
#[derive(Default)]
struct Draft {
    /// Whole top-level blocks of the machine's file, as written.
    top: Vec<String>,
    /// The project's networks, each its item.
    declared: Vec<String>,
    /// The machine's attachments to them, each its item.
    networks: Vec<String>,
    /// The site's lines below its name, where the identity is written.
    site: &'static str,
    /// What `sleep` says where it applies, on a machine that provides
    /// nothing.
    sleep: &'static str,
    /// Whether the project names the instance's domain.
    domain: bool,
    /// Whether the project takes nothing proprietary (Q-521).
    left_out: bool,
    /// Whole top-level blocks of the project's file, as written.
    project: Vec<String>,
    users: Vec<String>,
    hardware: BTreeSet<&'static str>,
    /// What a level installs: the program it runs, or the packages' level's.
    packages: BTreeSet<&'static str>,
    routes: Vec<String>,
    acknowledge: Vec<String>,
    /// How the vault opens, where something needs it to.
    unlock: &'static str,
    /// Whether a level references a secret in the vault.
    secrets: bool,
    /// The networks a level names and does not declare: `lan` and `wan`,
    /// declared as the served and the uplink's factors declare them where
    /// those leave them out.
    needs: BTreeSet<&'static str>,
}

/// The served network, as the served factor and every level that names it
/// declare it: the project's network, and the machine's attachment to it.
const LAN: (&str, &str) = (
    "  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n    dhcp: \
     192.168.10.100-192.168.10.200\n",
    "  - network: lan\n    role: provider\n    socket: pci-0000:00:11.0\n    tagged: false\n",
);

/// The uplink, as a level that names it declares it: the internet reaches
/// into it, and somebody else hands the machine its address there.
const WAN: (&str, &str) = (
    "  - name: wan\n    internet: exposed\n",
    "  - network: wan\n    socket: pci-0000:00:10.0\n    tagged: false\n",
);

impl Draft {
    /// A network: the project's, and the machine's attachment to it.
    fn on(&mut self, (declared, attached): (&str, &str)) {
        self.declared.push(declared.to_owned());
        self.networks.push(attached.to_owned());
    }

    /// The project's file of the machine `name`: its domain, its one site
    /// -- a radio's country where the site's clock does not settle it -- the
    /// free threat feeds where the machine `asks` upstream or forwards, the
    /// project's blocks, its consent, acknowledged where its machine
    /// `goes_without` something by it, its networks, and its one machine.
    fn project_file(&self, name: &str, asks: bool, goes_without: bool) -> String {
        let mut project = format!("name: {name}\n");
        if self.domain {
            project.push_str("domain: office.example.com\n");
        }
        project.push_str("sites:\n  - name: here\n    people: 1\n");
        project.push_str(self.site);
        if self.hardware.contains("wifi") && !self.site.contains("country:") {
            project.push_str("    country: AT\n");
        }
        if asks {
            project.push_str("threats:\n  - feed: feodo\n  - feed: drop\n");
        }
        for block in &self.project {
            project.push_str(block);
        }
        if self.left_out {
            project.push_str("proprietary: false\n");
            if goes_without {
                // The framed digest (`digest::framed`, domain "atomos finding facts") of
                // "proprietary-left-out", "", "proprietary: false", as an independent
                // implementation (Python's hashlib over the length-prefixed fields) computes it.
                project.push_str(
                    "acknowledge:\n  - warning: proprietary-left-out\n    digest: \
                     cb96ac56219aac7bdeb91c2741ed9a703e9fb44d6795d5c0d39f46ef55a3e5da\n    \
                     because: the consent of a test\n",
                );
            }
        }
        if !self.declared.is_empty() {
            project.push_str("networks:\n");
            for network in &self.declared {
                project.push_str(network);
            }
        }
        project.push_str("machines:\n  - name: ");
        project.push_str(name);
        project.push_str("\n    instances: one\n");
        project
    }

    /// The configuration, whole -- the project's file and the machine's --
    /// with what its levels need and do not bring: a network one names, a
    /// network served where resolvers are declared and resolvers where one
    /// is, the domain where a network is served, a vault where a secret is
    /// referenced, a host key kept or the CA's root read, a pool's size on a
    /// virtual machine.
    fn written(&mut self, name: &str) -> (String, String) {
        for (network, both) in [("lan", LAN), ("wan", WAN)] {
            let there = self
                .networks
                .iter()
                .any(|item| item.starts_with(&format!("  - network: {network}\n")));
            if self.needs.contains(network) && !there {
                self.on(both);
            }
        }
        let has = |top: &[String], start: &str| top.iter().any(|block| block.starts_with(start));
        let serves =
            |networks: &[String]| networks.iter().any(|item| item.contains("role: provider"));
        if has(&self.top, "dns:") && !serves(&self.networks) {
            self.on(LAN);
        }
        // A resolver to ask where there is a way out to ask through; a
        // machine with none answers its own names alone (Q-268).
        let out = self
            .declared
            .iter()
            .any(|item| item.contains("internet: exposed"));
        if serves(&self.networks) && !has(&self.top, "dns:") && out {
            self.top
                .push("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n".to_owned());
        }
        // A machine that serves a network has the instance's domain (Q-278).
        let serving = serves(&self.networks);
        self.domain |= serving;
        let pooled = has(&self.top, "pools:");
        // SSH on a machine with a pool keeps its host key in the vault, and
        // one that serves a network the CA's root its clock is certified
        // from (Q-263).
        if self.secrets || (pooled && has(&self.top, "ssh:")) || serving {
            self.top
                .push(format!("vault:\n  unlock: {}\n", self.unlock));
        }
        // A virtual machine's pool is a partition of the disk the
        // installer writes, as large as the pool says (Q-070, decision 0141).
        if pooled && has(&self.top, "target: vm") {
            for block in self
                .top
                .iter_mut()
                .filter(|block| block.starts_with("pools:"))
            {
                *block = block.replacen(
                    "  - name: data\n",
                    "  - name: data\n    capacity: 8GiB\n",
                    1,
                );
            }
        }
        // The choices that are this generator's own (decision 0100): sleep
        // on a machine that provides nothing, the file cache's share beside
        // a pool, the threat feeds where a machine would take them -- each
        // as atomos recommends it -- and a radio's country, a fact, where
        // the site's clock does not settle it. Every other choice a variant
        // leaves out is written by whoever reads it, as atomos recommends
        // (`atomos_config::recommended`): the modules' tests in memory, the
        // CLI's into its files once its administrator is admitted.
        if !serving && !has(&self.top, "services:") {
            self.top.push(format!("sleep: {}\n", self.sleep));
        }
        if pooled {
            self.top.push("file_cache: 50%\n".to_owned());
        }
        // A project that takes nothing proprietary acknowledges it where its
        // machine goes without something by it: a real machine its
        // microcode, any its hardware's firmware.
        let goes_without = !has(&self.top, "target: vm") || !self.hardware.is_empty();
        let project = self.project_file(
            name,
            has(&self.top, "dns:") || !self.routes.is_empty(),
            goes_without,
        );
        let mut out = String::new();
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
        list("acknowledge", &self.acknowledge);
        if !self.packages.is_empty() {
            let packages: Vec<&str> = self.packages.iter().copied().collect();
            out.push_str("packages: [");
            out.push_str(&packages.join(", "));
            out.push_str("]\n");
        }
        if !self.hardware.is_empty() {
            let hardware: Vec<&str> = self.hardware.iter().copied().collect();
            out.push_str("hardware: [");
            out.push_str(&hardware.join(", "));
            out.push_str("]\n");
        }
        if !self.routes.is_empty() {
            out.push_str("firewall:\n  routes:\n");
            for route in &self.routes {
                out.push_str(route);
            }
        }
        (project, out)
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
            // A virtual machine names the disk format its hypervisor takes
            // (decision 0100).
            ("vm", |d| {
                d.top.push("target: vm\n".into());
            }),
            ("installation", |d| {
                d.top.push("target: installation\n".into());
            }),
        ],
    },
    Factor {
        name: "networks:uplink",
        levels: &[
            ("none", nothing),
            ("dhcp", |d| d.on(WAN)),
            ("pppoe", |d| {
                d.on((
                    WAN.0,
                    "  - network: wan\n    socket: pci-0000:00:10.0\n    tagged: false\n    \
                     pppoe:\n      username: office@isp.example\n      password: vault:isp\n",
                ));
                d.secrets = true;
            }),
        ],
    },
    // One served network first: the first row, every factor at its first
    // level, is then a machine that serves a network with no way out and no
    // resolver -- Q-268's offline variant, which
    // `a_row_serves_networks_with_no_way_out_and_names_no_resolver` holds --
    // whatever the later factors become.
    Factor {
        name: "networks:served",
        levels: &[
            ("one", |d| {
                d.needs.insert("lan");
            }),
            ("none", nothing),
            ("two", |d| {
                d.needs.insert("lan");
                d.on((
                    "  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n",
                    "  - network: guests\n    role: provider\n    socket: pci-0000:00:11.0\n    \
                     tagged: true\n",
                ));
            }),
        ],
    },
    Factor {
        name: "networks:wifi",
        levels: &[
            ("none", nothing),
            // A wireless network of somebody else's, which the internet is
            // not on.
            ("joined", |d| {
                d.on((
                    "  - name: shop\n    internet: none\n    wifi:\n      ssid: Shop Floor\n      \
                     passphrase: vault:wifi\n",
                    "  - network: shop\n    socket: 3c:22:fb:5a:10:01\n",
                ));
                d.hardware.insert("wifi");
                d.secrets = true;
            }),
        ],
    },
    Factor {
        name: "dyndns",
        levels: &[
            ("none", nothing),
            ("kept", |d| {
                d.top.push(
                    "dyndns:\n  rfc2136: ns1.example.net\n  key_name: \
                     office-update.example.net\n  key: vault:tsig\n"
                        .into(),
                );
                d.needs.insert("wan");
                d.secrets = true;
                d.domain = true;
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
        name: "pools",
        levels: &[
            ("none", nothing),
            ("one disk", |d| {
                d.top.push(
                    "pools:\n  - name: data\n    disks: 1\n    \
                     mirrored: false\n    datasets:\n      - name: srv\n        \
                     path: /srv\n"
                        .into(),
                );
            }),
            ("two disks", |d| {
                d.top.push(
                    "pools:\n  - name: data\n    disks: 2\n    datasets:\n      \
                     - name: srv\n        path: /srv\n"
                        .into(),
                );
            }),
        ],
    },
    // The journal's period: the security evidence's, the project's
    // (decision 0160).
    Factor {
        name: "retention",
        levels: &[
            ("recommended", |d| {
                d.project
                    .push("retention:\n  security_evidence: 90d\n".into());
            }),
            ("kept", |d| {
                d.project
                    .push("retention:\n  security_evidence: 30d\n".into());
            }),
        ],
    },
    // The project's, written whether or not a machine of it reaches the
    // internet: where none does, its servers are its own.
    Factor {
        name: "time",
        levels: &[
            ("recommended", |d| {
                d.project.push(
                    "time:\n  servers: [ptbtime1.ptb.de, ptbtime4.ptb.de, sth1.nts.netnod.se, \
                     sth2.nts.netnod.se, ntppool3.time.nl, ntppool4.time.nl]\n"
                        .into(),
                );
            }),
            ("servers", |d| {
                d.project
                    .push("time:\n  servers: [time.example.net]\n".into());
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
                // The framed digest (`digest::framed`, domain "atomos finding facts") of
                // "dns-without-dnssec", "", "dns.dnssec: false", as an independent implementation
                // (Python's hashlib over the length-prefixed fields) computes it.
                d.acknowledge.push(
                    "  - warning: dns-without-dnssec\n    digest: \
                     3ab8910d9335d1a26ca1ea2d7cffa877b6bf070babb704c455612eff8be0cc2e\n    \
                     because: the names of a test\n"
                        .into(),
                );
            }),
        ],
    },
    Factor {
        name: "users and ssh",
        levels: &[
            ("none", nothing),
            ("a user", |d| {
                d.users.push(
                    "  - name: ada\n    service: false\n    groups: [sudo]\n    shell: /bin/bash\n"
                        .into(),
                );
            }),
            ("ssh", |d| {
                d.users
                    .push("  - name: ada\n    service: false\n    shell: /bin/bash\n".into());
                d.top.push(
                    "ssh:\n  reachable_from: [lan]\n  users:\n    - user: ada\n      keys:\n        \
                     - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop\n"
                        .into(),
                );
                d.needs.insert("lan");
            }),
        ],
    },
    Factor {
        name: "services",
        levels: &[
            ("none", nothing),
            // A program its package brings, answering on a port above 1024
            // from the network the machine serves.
            ("a service", |d| {
                d.top.push(
                    "services:\n  - name: echo\n    package: socat\n    command: [/usr/bin/socat, \
                     \"TCP-LISTEN:8080,fork,reuseaddr\", \"EXEC:/usr/bin/cat\"]\n    speaks: \
                     [tcp/8080]\n    reachable_from: [lan]\n"
                        .into(),
                );
                d.needs.insert("lan");
            }),
        ],
    },
    Factor {
        name: "kiosk",
        levels: &[
            ("none", nothing),
            // Its program installed with `packages`, as a kiosk's command
            // is (Q-113): `top` is procps's, which no image carries of
            // itself since the hardening module left it (M4.133).
            ("console", |d| {
                d.users.push("  - name: kiosk\n    service: true\n".into());
                d.packages.insert("procps");
                d.top.push(
                    "kiosk:\n  user: kiosk\n  command: [/usr/bin/top, -b]\n  display: text\n"
                        .into(),
                );
            }),
        ],
    },
    Factor {
        name: "hardware",
        levels: &[
            ("none", nothing),
            ("audio", |d| {
                d.hardware.insert("audio");
            }),
            ("graphics", |d| {
                d.hardware.insert("amd_graphics");
                d.hardware.insert("intel_graphics");
            }),
        ],
    },
    // The project's one consent for everything proprietary (Q-521): taken
    // as atomos recommends, or left out, which weakens and is acknowledged
    // where it leaves the machine without something.
    Factor {
        name: "proprietary",
        levels: &[
            ("recommended", |d| {
                d.project.push("proprietary: true\n".into());
            }),
            ("left out", |d| d.left_out = true),
        ],
    },
    Factor {
        name: "wireguard",
        levels: &[
            ("none", nothing),
            // The network's tunnel, whose end is its provider.
            ("a network of its own", |d| {
                d.on((
                    "  - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      peers:\n        \
                     - name: sensor-hall\n          address: 10.99.0.2\n          key: \
                     AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
                    "  - network: vpn\n    role: provider\n",
                ));
                // Reached from outside, through the public network.
                d.needs.insert("wan");
                // Its server key, which the vault holds.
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
        name: "identity",
        levels: &[
            ("recommended", |d| {
                d.site = "    timezone: UTC\n";
                d.sleep = "allowed";
                d.top.push("locale: C.UTF-8\nkeyboard: us\n".into());
            }),
            ("written", |d| {
                d.site = "    timezone: Europe/Berlin\n    country: DE\n";
                d.sleep = "never";
                d.top.push("locale: de_DE.UTF-8\nkeyboard: de\n".into());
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
                    "tests:\n  - name: no-telnet\n    port: tcp/23\n    holds: false\n    from: \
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
    (
        "files",
        "a file copied in, which an in-process build has none of",
    ),
    ("bonds", "the settings' and the router's acceptance test's"),
    (
        "mounts",
        "filesystems somebody else made, which the runner's acceptance test mounts",
    ),
    ("acknowledge", "said beside each level that warns"),
    (
        "pair",
        "a router pair's members, which no variant of one machine is and which are refused where \
         they would be built until the VRRP engine is and gates the failover (roadmap M21.11, \
         M5.5): the pair's own tests vary them (decision 0128)",
    ),
    (
        "allowances",
        "the project's names the threat feeds never block, taken from it as it is assembled, \
         never written by an image file: the threats tests' (decision 0089)",
    ),
    (
        "threats",
        "the project's feeds, taken from it as it is assembled: every variant whose machine \
         would take one writes the free ones, as recommended, and the threats and reputation \
         tests vary them (decisions 0089, 0092, 0100)",
    ),
    (
        "telemetry",
        "the project's receiver, taken from it as it is assembled, never written by a machine's \
         file: shipping needs a receiver a test stands up, which atomos-node's own tests and its \
         acceptance test do (decision 0122)",
    ),
    (
        "file_cache",
        "written beside every pool as recommended, half: the ARC's own tests vary it",
    ),
    (
        "location",
        "the project's lookup, taken from it as it is assembled, never written by a machine's \
         file: the location service's own tests vary the lookups and the key (decision 0201)",
    ),
    (
        "project_acknowledge",
        "taken from the project's acknowledgements as it is assembled, never written",
    ),
    (
        "emergency_contacts",
        "the project's contacts, taken from it as it is assembled, never written by a machine's \
         file: they change no image, only the release document's part, which the document's \
         own tests vary (decision 0314, Q-504)",
    ),
    (
        "backup",
        "checked and not run yet: varied once the snapshot and the run are built (V6)",
    ),
    (
        "domain",
        "a name the networks' and dyndns' records are given under",
    ),
    (
        "hostname",
        "a class's, derived from its entry as it is assembled, never written; a variant is one \
         machine, named by its entry",
    ),
    ("users", "brought by the users' and the kiosk's factors"),
    (
        "desktop",
        "a desktop session's image carries the atomos Manual and the desktop's own programs, \
         built beside atomos rather than by the build, and refuses the kiosk's factor's \
         screen: its own QEMU test boots one \
         (`a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`)",
    ),
    ("ssh", "brought by the users' factor"),
    ("networks", "four factors of their own"),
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
        "ssh_hosts",
        "the project's SSH host keys and authority, taken from it as it is assembled and bound \
         by the build, never written by a machine's file (decision 0268)",
    ),
    (
        "cluster",
        "assembled from the project's sites.cluster, never written in a machine's file; a \
         member needs its cluster's other members, which a variant of one machine has not -- \
         the project's tests and the QEMU test of three servers vary it",
    ),
    (
        "asks",
        "taken from the project's tests as it is assembled, never written",
    ),
    (
        "management",
        "derived from the project's kind and its `plane` as it is assembled, never written by a \
         machine's file (Q-511, roadmap M9.56)",
    ),
    (
        "links",
        "derived from the project's links as it is assembled, never written",
    ),
    (
        "published",
        "taken from the project's administrators as it is assembled, never written; a variant \
         is a machine of a project that admits nobody, whom nobody pushes a version to",
    ),
    (
        "updates",
        "how versions reach a machine an administrator pushes to, pushed or by stick alone: a \
         variant is a machine of a project that admits nobody, and the updater's own tests and \
         stage 3 vary it (decision 0098)",
    ),
    (
        "administrators",
        "taken from the administrators a project admits as it is assembled, never written; a \
         variant is a machine of a project that admits nobody, and the ssh module's tests \
         hold each holder of a right and none",
    ),
    (
        "brake",
        "the project's `brake` block, taken from it as it is assembled, never written by a \
         machine's file: its limits and their warnings are the brake's tests' (decision 0097)",
    ),
    (
        "passwords",
        "the project's `passwords` block, taken from it as it is assembled, never written by a \
         machine's file: nothing in an image reads it before the login's wiring (M6.29), and \
         its range and its warning are the configuration's tests' (decision 0270)",
    ),
    (
        "roles",
        "the project's `roles`, taken from it as it is assembled, never written by a machine's \
         file: nothing in an image holds a role before Identity's assignments (M6.10), and its \
         refusals and its warning are the configuration's tests' (Q-356)",
    ),
    (
        "administration",
        "taken from the administrators a project lists as it is assembled, never written; the \
         finding of a sole owner is the brake's tests' (decision 0097)",
    ),
    (
        "scale",
        "taken from the people of a project's sites and its machines as it is assembled, never \
         written; it weighs every finding's severity, which the risk analysis's tests hold \
         (Q-617, roadmap M4.83)",
    ),
    (
        "single_points",
        "derived from the project's places and every machine of it once all are assembled, \
         never written; its findings are the risk analysis's tests' (Q-613, roadmap M4.95)",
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
const A_SECRET: &[(&str, &str)] = &[("networks:wifi", "joined")];

/// Every two levels the schema refuses together.
const APART: &[Apart] = &[
    Apart {
        pair: [("target", "vm"), ("pools", "two disks")],
        with: &[],
        says: "a pool on a virtual machine asks for more than one disk",
    },
    Apart {
        pair: [("target", "installation"), ("vault", "hypervisor")],
        with: A_SECRET,
        says: "the vault opens by hypervisor, which a target of installation cannot",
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
        pair: [("vault", "hypervisor"), ("pools", "two disks")],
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
        let [a, b] = each.pair.map(|(factor, level)| {
            let (factor, level) = level_of(factor, level);
            pairwise::Level { factor, level }
        });
        Pair::of(a, b) == Some(pair)
    })
}

/// What the table leaves unfitted, by the names of its factors and levels:
/// `the table's pairs apart leave <factor> no level beside <factor>=<level> ...`.
fn unfitted(error: &Unfitted) -> String {
    let named = |level: &pairwise::Level| {
        let factor = &FACTORS[level.factor];
        format!("{}={}", factor.name, factor.levels[level.level].0)
    };
    format!(
        "the table's pairs apart leave {} no level beside {}: name the pair they imply in APART",
        FACTORS[error.factor].name,
        error.beside.iter().map(named).collect::<Vec<_>>().join(" ")
    )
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
    let (project, machine) = draft.written(name);
    Variant {
        levels: named.join(" "),
        name: name.to_owned(),
        project,
        machine,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{
        Booting, Draft, FACTORS, LAN, NOT_VARIED, PROJECT_FILE, Pair, Unfitted, Variant,
        apart_by_index, asked_by, booted, level_of, pairwise, rows, unfitted,
    };

    /// The names of `variants`, in their order.
    fn names(variants: &[Variant]) -> Vec<&str> {
        variants
            .iter()
            .map(|variant| variant.name.as_str())
            .collect()
    }

    /// Verifies: Q-189. Technique: partition. Oracle: specification.
    #[test]
    fn the_release_tier_boots_every_row_in_the_rows_order() {
        let every = rows();
        assert_eq!(booted(Booting::Every, |_| false), every);
    }

    /// Verifies: Q-189. Technique: boundary. Oracle: specification.
    #[test]
    fn a_merge_boots_the_row_of_its_day_and_the_next_day_the_next_row() {
        let every = rows();
        let today = every.len() * 1000 + 3;
        assert_eq!(names(&booted(Booting::OfTheDay(today), |_| false)), ["v3"]);
        assert_eq!(
            names(&booted(Booting::OfTheDay(today + 1), |_| false)),
            ["v4"]
        );
        // The last row's day is followed by the first's.
        let last = every.len() - 1;
        assert_eq!(
            names(&booted(Booting::OfTheDay(last), |_| false)),
            [every[last].name.as_str()]
        );
        assert_eq!(
            names(&booted(Booting::OfTheDay(last + 1), |_| false)),
            ["v0"]
        );
    }

    /// Verifies: Q-188, Q-189. Technique: partition. Oracle: specification.
    #[test]
    fn a_row_asked_for_by_name_is_booted_beside_the_day_s_and_once_where_it_is_the_day_s() {
        let asked = |variant: &Variant| variant.name == "v5";
        assert_eq!(
            names(&booted(Booting::OfTheDay(1), asked)),
            ["v1", "v5"],
            "the day's row and the one asked for, in the rows' order"
        );
        assert_eq!(names(&booted(Booting::OfTheDay(5), asked)), ["v5"]);
        assert_eq!(booted(Booting::Every, asked), rows());
    }

    /// Verifies: Q-188. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_filter_asks_for_a_test_by_its_whole_name_with_exact_and_by_a_part_without() {
        let name = "the_pairwise_variant_v7_holds_every_claim_it_makes";
        // Every rule of the table: the filter given or not, exact or not,
        // the whole name or a part of it.
        for (filter, exact, asked) in [
            (Some(name), true, true),
            (Some("v7_holds"), true, false),
            (Some(name), false, true),
            (Some("v7_holds"), false, true),
            (Some("v8_holds"), false, false),
            (Some("v8_holds"), true, false),
            (None, true, false),
            (None, false, false),
        ] {
            assert_eq!(
                asked_by(filter, exact, name),
                asked,
                "{filter:?}, exact {exact}"
            );
        }
    }

    /// Verifies: Q-188. Technique: scenario. Oracle: specification.
    #[test]
    fn a_variant_listed_one_day_and_run_by_its_exact_name_the_next_is_still_booted() {
        // Listed on the day of v3, with no filter: v3 alone.
        let test = |variant: &Variant| format!("the_{}_test", variant.name);
        let listed = booted(Booting::OfTheDay(3), |variant| {
            asked_by(None, false, &test(variant))
        });
        assert_eq!(names(&listed), ["v3"]);
        // Run after midnight, the day of v4, by the name it was listed by.
        let run = booted(Booting::OfTheDay(4), |variant| {
            asked_by(Some("the_v3_test"), true, &test(variant))
        });
        assert_eq!(names(&run), ["v3", "v4"]);
    }

    proptest! {
        // Each case drafts every row once for each of as many days as there
        // are rows, some 440 drafts of a whole configuration; 32 starting
        // days keep the test within seconds, and the invariant holds from
        // any day, which a case draws.
        #![proptest_config(crate::properties::with_cases(32))]

        /// Verifies: Q-189. Technique: property. Oracle: invariant.
        #[test]
        fn as_many_days_in_a_row_as_there_are_rows_boot_every_row_once(first in 0usize..1 << 40) {
            let every = rows();
            let mut seen: Vec<String> = (first..first + every.len())
                .flat_map(|day| booted(Booting::OfTheDay(day), |_| false))
                .map(|variant| variant.name)
                .collect();
            seen.sort();
            let mut expected: Vec<String> = every.into_iter().map(|variant| variant.name).collect();
            expected.sort();
            prop_assert_eq!(seen, expected);
        }
    }

    #[test]
    fn the_last_row_is_a_machine_that_provides_nothing_and_writes_its_sleep() {
        let idle = rows().pop().expect("a row");
        assert!(
            idle.levels.contains("networks:served=none"),
            "{}",
            idle.levels
        );
        assert!(idle.machine.contains("sleep: never\n"), "{}", idle.machine);
        assert!(!idle.machine.contains("role: provider"), "{}", idle.machine);
        assert!(!idle.project.contains("domain:"), "{}", idle.project);
    }

    /// Requirement: a table whose pairs apart imply one it does not name is
    /// said in the table's own words -- the factor left no level, and each
    /// level beside it by its factor's and its own name. Technique:
    /// partition (one level beside, several). Oracle: the table's names of
    /// the indices, read from FACTORS.
    #[test]
    fn levels_left_unfitted_are_said_by_their_names() {
        let (target, vm) = level_of("target", "vm");
        let (vault, hypervisor) = level_of("vault", "hypervisor");
        let (pools, _) = level_of("pools", "two disks");
        let said = unfitted(&Unfitted {
            factor: pools,
            beside: vec![
                pairwise::Level {
                    factor: target,
                    level: vm,
                },
                pairwise::Level {
                    factor: vault,
                    level: hypervisor,
                },
            ],
        });
        assert_eq!(
            said,
            "the table's pairs apart leave pools no level beside target=vm \
             vault=hypervisor: name the pair they imply in APART"
        );
        let alone = unfitted(&Unfitted {
            factor: vault,
            beside: vec![pairwise::Level {
                factor: target,
                level: vm,
            }],
        });
        assert!(
            alone.contains("leave vault no level beside target=vm:"),
            "{alone}"
        );
    }

    #[test]
    #[should_panic(expected = "no factor colour")]
    fn a_factor_the_table_does_not_have_is_said() {
        let _ = level_of("colour", "red");
    }

    #[test]
    #[should_panic(expected = "no level red of target")]
    fn a_level_the_factor_does_not_have_is_said() {
        let _ = level_of("target", "red");
    }

    #[test]
    fn resolvers_declared_where_no_network_is_served_bring_the_served_one() {
        // A resolver answers the networks the machine serves: a row whose
        // levels declare one and serve none is given the served network,
        // and with it the domain and the vault its clock is certified from.
        let mut draft = Draft::default();
        draft
            .top
            .push("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n".to_owned());
        let (project, machine) = draft.written("resolver");
        assert!(project.contains(LAN.0), "{project}");
        assert!(
            project.contains("domain: office.example.com\n"),
            "{project}"
        );
        assert!(machine.contains(LAN.1), "{machine}");
        assert!(machine.contains("vault:\n"), "{machine}");
    }

    #[test]
    fn a_variant_is_written_as_its_project_s_file_and_its_machine_s() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-variant-")
            .tempdir()
            .expect("a directory of the test's own");
        let variant = rows().remove(0);
        // Made where it is not, and answered as the machine's file.
        let at = temporary.path().join("written");
        let machine = variant.write(&at);
        assert_eq!(machine, at.join(variant.file()));
        assert_eq!(
            std::fs::read_to_string(&machine).expect("the machine's file"),
            variant.machine
        );
        assert_eq!(
            std::fs::read_to_string(at.join(PROJECT_FILE)).expect("the project's file"),
            variant.project
        );
    }

    #[test]
    fn a_project_without_consent_acknowledges_it_where_its_machine_goes_without() {
        // Q-521: a machine that goes without something by it -- a real one
        // its microcode, any its hardware's firmware -- has its project
        // acknowledge the weakening; one that goes without nothing has no
        // acknowledgement, which would answer nothing.
        let left_out: Vec<Variant> = rows()
            .into_iter()
            .filter(|variant| variant.levels.contains("proprietary=left out"))
            .collect();
        assert!(!left_out.is_empty(), "no row takes nothing proprietary");
        for variant in &left_out {
            assert!(
                variant.project.contains("proprietary: false\n"),
                "{}",
                variant.project
            );
            let goes_without =
                !variant.machine.contains("target: vm") || variant.machine.contains("hardware:");
            assert_eq!(
                variant
                    .project
                    .contains("  - warning: proprietary-left-out\n"),
                goes_without,
                "{}\n{}",
                variant.levels,
                variant.project
            );
        }
        let mut draft = Draft {
            left_out: true,
            ..Draft::default()
        };
        draft.top.push("target: vm\n".to_owned());
        let (project, _) = draft.written("bare");
        assert!(project.contains("proprietary: false\n"), "{project}");
        assert!(!project.contains("acknowledge:"), "{project}");
        let mut draft = Draft {
            left_out: true,
            ..Draft::default()
        };
        draft.top.push("target: installation\n".to_owned());
        let (project, _) = draft.written("real");
        assert!(
            project.contains("acknowledge:\n  - warning: proprietary-left-out\n"),
            "{project}"
        );
    }

    #[test]
    fn a_row_serves_networks_with_no_way_out_and_names_no_resolver() {
        // Q-268's offline variant: the first row, every factor at its first
        // level, an uplink of none and one served network among them.
        let offline = rows().into_iter().find(|variant| {
            variant.machine.contains("role: provider")
                && !variant.project.contains("internet: exposed")
                && !variant.machine.contains("dns:")
        });
        assert!(offline.is_some(), "no row is a machine with no way out");
    }

    /// A console kiosk's program comes from a package its machine lists, as
    /// the build's audit holds every unit's program to (v3's refusal of
    /// 2026-12-27: `/usr/bin/top` in no image once procps left the hardening
    /// module, M4.133). Technique: partition (a console kiosk, and none). Oracle:
    /// the machine's file read directly.
    #[test]
    fn a_console_kiosk_lists_the_package_its_program_comes_from() {
        let listed = |machine: &str| {
            machine.lines().any(|line| {
                line.strip_prefix("packages: [")
                    .and_then(|rest| rest.strip_suffix(']'))
                    .is_some_and(|names| names.split(", ").any(|name| name == "procps"))
            })
        };
        let (console, other): (Vec<Variant>, Vec<Variant>) = rows()
            .into_iter()
            .partition(|variant| variant.levels.contains("kiosk=console"));
        assert!(!console.is_empty(), "no row has a console kiosk");
        for variant in &console {
            assert!(
                variant.machine.contains("command: [/usr/bin/top, -b]") && listed(&variant.machine),
                "{}: {}",
                variant.name,
                variant.machine
            );
        }
        for variant in &other {
            assert!(
                !listed(&variant.machine),
                "{}: {}",
                variant.name,
                variant.machine
            );
        }
    }

    #[test]
    fn every_block_of_the_schema_is_varied_or_says_why_not() {
        let schema = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../atomos-config/src/schema/mod.rs"),
        )
        .expect("the schema");
        let start = schema
            .find("pub struct Config {")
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
        let rows = pairwise::rows(&levels, &apart_by_index)
            .expect("the table's pairs apart imply no other");
        for (a, first) in FACTORS.iter().enumerate() {
            for (b, second) in FACTORS.iter().enumerate().skip(a + 1) {
                for (x, one) in first.levels.iter().enumerate() {
                    for (y, other) in second.levels.iter().enumerate() {
                        assert_eq!(
                            rows.iter().any(|row| row[a] == x && row[b] == y),
                            !apart_by_index(
                                Pair::of(
                                    pairwise::Level {
                                        factor: a,
                                        level: x
                                    },
                                    pairwise::Level {
                                        factor: b,
                                        level: y
                                    }
                                )
                                .expect("two factors")
                            ),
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
