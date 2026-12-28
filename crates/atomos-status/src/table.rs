// SPDX-License-Identifier: Apache-2.0

//! The one table of a status's items (the study statusview §1, decision
//! 0302): every item's identifier, its category, whether it is its
//! category's headline, the least tier that sees its value, what it is
//! called and where its value comes from. An item is made only from a row
//! of this table ([`ItemId`]), so that its category and its tier are the
//! table's and never a caller's choice; the documentation's table of items
//! is generated from it ([`page`]).
//!
//! An identifier is its category's word, then the row's path, then -- for a
//! row of many items, one for each pool or unit -- the subject's name:
//! `storage`, `storage.datasets`, `storage.pool.tank`. A subject is always
//! the last part and follows a path of its own, so that no subject's name
//! can be read as another row: the study's `network.<network>` and
//! `backup.<name>` are `network.networks.<network>` and
//! `backup.copies.<backup>` here, since a network named `firewall` or a
//! backup named `restore` would otherwise be another item's identifier.

use std::fmt;
use std::fmt::Write as _;

use atomos_catalogue::status::Category;

use crate::item::Tier;

/// One row of the table: a kind of item.
#[derive(Debug, PartialEq, Eq)]
pub struct Spec {
    /// Its category: the first part of its identifier.
    pub category: Category,
    /// What follows the category's word in its identifier, without the
    /// subject: `pool` of `storage.pool.<pool>`, empty for the headline.
    pub path: &'static str,
    /// What its subject is, where the row is one item for each: `pool`.
    pub subject: Option<&'static str>,
    /// The least tier that sees its value.
    pub tier: Tier,
    /// Whether it is its category's one line on the first page.
    pub headline: bool,
    /// What it is called, before its subject's name: `Pool`.
    pub title: &'static str,
    /// Where its value comes from.
    pub sources: &'static str,
}

impl Spec {
    /// Its identifier as the table writes it: `storage.pool.<pool>`.
    #[must_use]
    pub fn pattern(&self) -> String {
        let mut pattern = self.prefix();
        if let Some(subject) = self.subject {
            let _ = write!(pattern, ".<{subject}>");
        }
        pattern
    }

    /// Its identifier up to the subject: `storage.pool`.
    fn prefix(&self) -> String {
        if self.path.is_empty() {
            self.category.word().to_owned()
        } else {
            format!("{}.{}", self.category.word(), self.path)
        }
    }
}

/// Why an identifier names no item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unnamed {
    /// No row of the table is it, or ends where it has a subject.
    Unknown {
        /// The identifier, as it was given.
        identifier: String,
    },
    /// A row of one item for each subject was given none, or an empty one.
    Subject {
        /// The row's identifier.
        pattern: String,
    },
    /// A row of one item was given a subject.
    Single {
        /// The row's identifier.
        pattern: String,
    },
}

impl fmt::Display for Unnamed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown { identifier } => {
                write!(formatter, "{identifier:?} names no item of a status")
            }
            Self::Subject { pattern } => write!(formatter, "{pattern} needs its subject's name"),
            Self::Single { pattern } => write!(formatter, "{pattern} is one item, with no subject"),
        }
    }
}

/// An item's identifier: a row of the table, and its subject's name where
/// the row has one. Stable: the JSON's key and the argument of
/// `atomos status <item>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemId {
    spec: &'static Spec,
    subject: Option<String>,
}

impl ItemId {
    /// The one item of a row without a subject.
    ///
    /// # Errors
    ///
    /// [`Unnamed::Subject`] where the row is one item for each subject.
    pub fn of(spec: &'static Spec) -> Result<Self, Unnamed> {
        match spec.subject {
            None => Ok(Self {
                spec,
                subject: None,
            }),
            Some(_) => Err(Unnamed::Subject {
                pattern: spec.pattern(),
            }),
        }
    }

    /// The item of a row for one subject: the pool `tank`.
    ///
    /// # Errors
    ///
    /// [`Unnamed::Single`] where the row has no subject, and
    /// [`Unnamed::Subject`] for an empty name.
    pub fn about(spec: &'static Spec, name: &str) -> Result<Self, Unnamed> {
        match spec.subject {
            None => Err(Unnamed::Single {
                pattern: spec.pattern(),
            }),
            Some(_) if name.is_empty() => Err(Unnamed::Subject {
                pattern: spec.pattern(),
            }),
            Some(_) => Ok(Self {
                spec,
                subject: Some(name.to_owned()),
            }),
        }
    }

    /// The item an identifier names: a row's whole identifier, or a row's
    /// up to its subject, a dot and the subject's name -- which may hold
    /// dots of its own, as a unit's does.
    ///
    /// # Errors
    ///
    /// [`Unnamed::Unknown`] where no row is it, and [`Unnamed::Subject`]
    /// where a row of one item for each subject is given without a
    /// subject's name.
    pub fn read(identifier: &str) -> Result<Self, Unnamed> {
        ALL.iter()
            .find_map(|spec| {
                let prefix = spec.prefix();
                match spec.subject {
                    None => (identifier == prefix).then(|| Self::of(spec)),
                    Some(_) => match identifier.strip_prefix(&prefix)? {
                        "" => Some(Self::of(spec)),
                        rest => rest.strip_prefix('.').map(|name| Self::about(spec, name)),
                    },
                }
            })
            .unwrap_or_else(|| {
                Err(Unnamed::Unknown {
                    identifier: identifier.to_owned(),
                })
            })
    }

    /// The item of a row as a tier below its value's reads it: the row's
    /// identifier up to its subject, which is a value of that tier -- an
    /// identifier only a tier's view, read back, holds.
    pub(crate) fn withheld_of(spec: &'static Spec) -> Self {
        Self {
            spec,
            subject: None,
        }
    }

    /// Its row.
    #[must_use]
    pub fn spec(&self) -> &'static Spec {
        self.spec
    }

    /// Its subject's name, where its row has one.
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// Its identifier without its subject's name, which is a value of its
    /// tier: what a caller below that tier is told.
    #[must_use]
    pub fn withheld(&self) -> String {
        self.spec.prefix()
    }
}

/// Its identifier, dotted: `storage.pool.tank`.
impl fmt::Display for ItemId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.spec.prefix())?;
        match &self.subject {
            Some(name) => write!(formatter, ".{name}"),
            None => Ok(()),
        }
    }
}

/// The row whose identifier up to its subject is `prefix`: `storage.pool`
/// names the row of the pools, `time` the one item of the time.
#[must_use]
pub fn row(prefix: &str) -> Option<&'static Spec> {
    ALL.iter().copied().find(|spec| spec.prefix() == prefix)
}

/// The table's rows as statics, and [`ALL`] holding every one of them, in
/// the table's order: written once, so that no row can be missing from
/// either.
macro_rules! table {
    ($(
        $(#[doc = $doc:literal])*
        $name:ident: $category:ident, $path:literal, $subject:expr, $tier:ident, $headline:literal,
        $title:literal, $sources:literal;
    )*) => {
        $(
            $(#[doc = $doc])*
            pub static $name: Spec = Spec {
                category: Category::$category,
                path: $path,
                subject: $subject,
                tier: Tier::$tier,
                headline: $headline,
                title: $title,
                sources: $sources,
            };
        )*

        /// Every row of the table, in its order: by category, each
        /// category's headline first.
        pub static ALL: &[&Spec] = &[$(&$name),*];
    };
}

table! {
    /// The machine's name, role, installation or virtual machine, hypervisor.
    MACHINE: Machine, "", None, Anyone, true,
        "Machine", "os-release, the project record, systemd's Virtualization";
    /// Project, site and room by name: the project's own data.
    MACHINE_PLACE: Machine, "place", None, Root, false,
        "Place", "the project record";
    /// The administrators: their count, names, rights here and keys' expiry.
    MACHINE_ADMINISTRATORS: Machine, "administrators", None, Root, false,
        "Administrators", "/etc/atomos/administrators (decision 0096)";
    /// The Management Plane: none, or its name and last contact.
    MACHINE_PLANE: Machine, "plane", None, Anyone, false,
        "Management Plane", "the agent";
    /// The vendor and product, one line.
    MACHINE_MODEL: Machine, "model", None, Anyone, false,
        "Model", "the hardware library";
    /// Locked by the right `lock` (decision 0096).
    MACHINE_LOCKED: Machine, "locked", None, Anyone, false,
        "Lock", "the updater's record";

    /// The version, who signed it, Secure Boot, the time since start.
    IMAGE: Image, "", None, Anyone, true,
        "Image", "os-release, the updater's report functions, efivars";
    /// The atomos that built it, and its commit (decision 0068).
    IMAGE_ATOMOS: Image, "atomos", None, Anyone, false,
        "Built by", "the manifest";
    /// The root hash and dm-verity, as the machine itself sees them.
    IMAGE_ROOT: Image, "root", None, Anyone, false,
        "Root", "/proc/cmdline, the update proof";
    /// The booted slot, the other slot's version, on trial or blessed; the
    /// TPM-anchored minimum is a detail for root.
    IMAGE_SLOTS: Image, "slots", None, Anyone, false,
        "Slots", "the updater, the root record";
    /// The last rollback: when, from what, why.
    IMAGE_ROLLBACK: Image, "rollback", None, Anyone, false,
        "Rollback", "the ESP's ledger (the root record)";
    /// The kernel's version, its line against the image's, lockdown, taint.
    IMAGE_KERNEL: Image, "kernel", None, Anyone, false,
        "Kernel", "/proc, /sys/kernel/security/lockdown, the claim";
    /// Booted into Setup or rescue.
    IMAGE_SETUP: Image, "setup", None, Anyone, false,
        "Setup", "/proc/cmdline";
    /// Known vulnerabilities, as of the scan the image carries (decision 0075).
    IMAGE_VULNERABILITIES: Image, "vulnerabilities", None, Anyone, false,
        "Vulnerabilities", "the scan record";

    /// The newest version this machine was given, and when it takes it.
    UPDATE: Update, "", None, Anyone, true,
        "Update", "the agent, the updater";
    /// Pushed, the Management Server, or a stick; when something arrived.
    UPDATE_SOURCE: Update, "source", None, Anyone, false,
        "Source", "the updater, the agent";
    /// The staged or offered image against this machine's hardware.
    UPDATE_FIT: Update, "fit", None, Anyone, false,
        "Fit", "atomos-hardware's one comparison";

    /// The claims that hold and do not, and the running changes.
    PROJECT: Project, "", None, Anyone, true,
        "Project", "the claims answered on the machine, the census of running changes";
    /// The failing claims of one area: their identifiers, lines, wanted and is.
    PROJECT_CLAIMS: Project, "claims", Some("area"), Root, false,
        "Claims", "the claims runner's record";
    /// The running changes: paths, by whom, when.
    PROJECT_CHANGES: Project, "changes", None, Root, false,
        "Running changes", "the census of running changes (M17.31)";
    /// The warnings the project acknowledged, with their reasons.
    PROJECT_ACKNOWLEDGED: Project, "acknowledged", None, Root, false,
        "Acknowledged", "the project record the image carries";
    /// The recovery key was used and not yet acknowledged.
    PROJECT_RECOVERY: Project, "recovery", None, Anyone, false,
        "Recovery key", "the project record the image carries";
    /// Advice where no plane gives it, each with its configuration.
    PROJECT_RECOMMENDATIONS: Project, "recommendations", None, Root, false,
        "Recommendations", "the agent, the runtime catalogue";

    /// systemd's state, failed units, the open findings -- each said
    /// on the item it was raised on, with the moment it was raised, never
    /// as an item of its own.
    HEALTH: Health, "", None, Anyone, true,
        "Health", "systemd over D-Bus, the agent's open findings";
    /// One failed system unit: since, why, restarts. Anyone's: systemd
    /// shows every account the system's units, by name and state.
    HEALTH_UNITS: Health, "units", Some("unit"), Anyone, false,
        "Failed unit", "systemd";
    /// Core dumps, the last panic, watchdog resets and OOM kills: counts;
    /// what crashed is a detail for root.
    HEALTH_CRASHES: Health, "crashes", None, Anyone, false,
        "Crashes", "the journal by the catalogue's identifiers";
    /// Memory, input and output and processor pressure, judged.
    HEALTH_PRESSURE: Health, "pressure", None, Anyone, false,
        "Pressure", "the resource library";
    /// The velocity brake's alerts (decision 0097).
    HEALTH_BRAKE: Health, "brake", None, Root, false,
        "Velocity brake", "the brake's ledger (the root record)";
    /// An administrator's shell is open on this machine.
    HEALTH_SHELL: Health, "shell", None, Anyone, false,
        "Administrator's shell", "logind, the journal";
    /// Mains, battery or a UPS with its time left; power saving.
    HEALTH_POWER: Health, "power", None, Anyone, false,
        "Power", "the power service, the UPS client's record";
    /// A print queue stuck.
    HEALTH_PRINTING: Health, "printing", None, Anyone, false,
        "Printing", "the print service";

    /// What the machine offers, each running or not.
    SERVICES: Services, "", None, Anyone, true,
        "Services", "the configuration's services, the units";
    /// One offered service: state, to whom, addresses, its certificate.
    SERVICES_OFFERED: Services, "offered", Some("service"), Root, false,
        "Offered", "the units, the claims, the service's own record";
    /// One service drawn on: answering or not, its last answer.
    SERVICES_DRAWN: Services, "drawn", Some("service"), Root, false,
        "Drawn on", "the owning service's record";
    /// For each failed thing, what stops with it.
    SERVICES_DEPENDENCIES: Services, "dependencies", None, Root, false,
        "Dependencies", "the dependency model (atomos-graph)";

    /// Networks up, the way out, the internet reachable, DNS answering.
    NETWORK: Network, "", None, Anyone, true,
        "Network", "the Network Manager through the agent";
    /// One network: wanted against is, its link, the machine's own
    /// addresses; the rest is a detail for root.
    NETWORK_NETWORKS: Network, "networks", Some("network"), Anyone, false,
        "Network", "the Network Manager";
    /// One network's DHCP pool: used of its size.
    NETWORK_LEASES: Network, "leases", Some("network"), Root, false,
        "Leases", "Kea (the root record)";
    /// The connection-tracking table's fill against its ceiling.
    NETWORK_CONNECTIONS: Network, "connections", None, Root, false,
        "Connection tracking", "the firewall's export";
    /// The loaded ruleset is the image's; the threat feeds' age.
    NETWORK_FIREWALL: Network, "firewall", None, Root, false,
        "Firewall", "the firewall's export, the feeds' records";
    /// The `WireGuard` links: peer, last handshake against wanted.
    NETWORK_TUNNELS: Network, "tunnels", None, Root, false,
        "Tunnels", "the root record or the network service's export";
    /// The joined WLAN, signal, band.
    NETWORK_WIRELESS: Network, "wireless", None, Anyone, false,
        "Wireless", "the Network Manager";

    /// Synchronised, offset, zone, the NTS servers answering.
    TIME: Time, "", None, Anyone, true,
        "Time", "the time service's status record, timedated";
    /// Each server: answering, authenticated, selected, stratum.
    TIME_SOURCES: Time, "sources", None, Anyone, false,
        "Sources", "the time service";
    /// Time served to networks.
    TIME_SERVED: Time, "served", None, Root, false,
        "Served", "the time service";

    /// Secure Boot, how the vault opened, the next certificate's expiry.
    SECURITY: Security, "", None, Anyone, true,
        "Security", "efivars, the vault's record, the certificates' records";
    /// The vault: state, how it opened, a degraded cause.
    SECURITY_VAULT: Security, "vault", None, Root, false,
        "Vault", "the vault's record";
    /// The TPM: present, its policy satisfied, the minimum kept.
    SECURITY_TPM: Security, "tpm", None, Root, false,
        "TPM", "the root record";
    /// Datasets encrypted and their keys loaded, against the configuration.
    SECURITY_ENCRYPTION: Security, "encryption", None, Anyone, false,
        "Encryption", "the pools' state";
    /// One certificate: subject, issuer, expiry, renewal.
    SECURITY_CERTIFICATES: Security, "certificates", Some("certificate"), Root, false,
        "Certificate", "the services' records, the keyring";
    /// SSH host keys and certificates, administrators' keys: expiry.
    SECURITY_KEYS: Security, "keys", None, Root, false,
        "Keys", "/etc/atomos";
    /// The journal's sealing, said as off until atomos seals it.
    SECURITY_JOURNAL: Security, "journal", None, Anyone, false,
        "Journal sealing", "the journal module";
    /// Secure Boot's key generations; firmware advisories as of their feed.
    SECURITY_FIRMWARE: Security, "firmware", None, Root, false,
        "Firmware", "the hardware library";

    /// Each pool's health and room, in one line.
    STORAGE: Storage, "", None, Anyone, true,
        "Storage", "the ZFS library's pool state";
    /// One pool: health, each disk, resilver or scrub, room; the names of
    /// files with permanent errors are a detail for root.
    STORAGE_POOL: Storage, "pool", Some("pool"), Anyone, false,
        "Pool", "the ZFS library's pool state, the pools' health calendar";
    /// Datasets near their quota, snapshots' count and age.
    STORAGE_DATASETS: Storage, "datasets", None, Root, false,
        "Datasets", "the ZFS library's pool state";
    /// Room on the machine's own state, the overlay.
    STORAGE_STATE: Storage, "state", None, Anyone, false,
        "State", "statfs through the library";
    /// A pool changed by hand at the console, until acknowledged.
    STORAGE_CHANGED: Storage, "changed", None, Anyone, false,
        "Changed by hand", "the pools' history (the root record)";

    /// Each backup's last good copy against its period.
    BACKUP: Backup, "", None, Anyone, true,
        "Backup", "the backup module's record";
    /// One backup: target, last good copy, last failure, size, lag.
    BACKUP_COPIES: Backup, "copies", Some("backup"), Root, false,
        "Backup", "the backup and replication records";
    /// The restore is tested where the copies are, never here: absent, and
    /// where to look.
    BACKUP_RESTORE: Backup, "restore", None, Anyone, false,
        "Restore", "the hub's own status";
    /// A dataset a restore order waits for, at a start that put the
    /// pool's other datasets in place: why -- its check's reason, or its
    /// read stopped to put the others in place first.
    BACKUP_PENDING: Backup, "pending", Some("dataset"), Anyone, false,
        "Restore pending", "the pool's records of its restore order (atomos:restore-placed, atomos:restore-refused)";
    /// The journal's shipping lag.
    BACKUP_JOURNAL: Backup, "journal", None, Root, false,
        "Journal shipping", "the agent's cursor";

    /// Desktop apps, Chromium's version, workloads running and failing.
    APPLICATIONS: Applications, "", None, Anyone, true,
        "Applications", "the image record, k3s's and CloudNativePG's status exports";
    /// Pods per workload, ready and restarted; virtual machines.
    APPLICATIONS_WORKLOADS: Applications, "workloads", None, Root, false,
        "Workloads", "k3s's status export";
    /// PostgreSQL: role, replication lag, size, last backup.
    APPLICATIONS_DATABASES: Applications, "databases", None, Root, false,
        "Databases", "CloudNativePG's status";
    /// Development environments.
    APPLICATIONS_ENVIRONMENTS: Applications, "environments", None, Anyone, false,
        "Environments", "the environments command's record";

    /// You and since when, and how many other sessions.
    PEOPLE: People, "", None, Anyone, true,
        "People", "logind";
    /// Every session: who, local or SSH, since; elevations of the last day.
    PEOPLE_SESSIONS: People, "sessions", None, Root, false,
        "Sessions", "logind, the journal";
    /// Failed logins by account, locked accounts.
    PEOPLE_LOGINS: People, "logins", None, Root, false,
        "Logins", "the login daemon";

    /// All devices well, or the worst device's verdict, pointing to
    /// `lshardware`.
    HARDWARE: Hardware, "", None, Anyone, true,
        "Hardware", "the hardware library's verdict per device";

    /// Important messages since start and in a day: counts by origin.
    MESSAGES: Messages, "", None, Anyone, true,
        "Messages", "the journal";
    /// The last twenty, one line each.
    MESSAGES_RECENT: Messages, "recent", None, Root, false,
        "Recent", "the journal";

    /// Whether this computer can build images: the doctor's checks of the
    /// build host, on the administrator's computer alone.
    BUILD: Build, "", None, Anyone, true,
        "Build", "the build host's checks";
    /// Virtualisation for `atomos test`'s machines: KVM, the requirement
    /// `test.kvm`, which no build needs; said under build until `atomos
    /// status` reports it under testing (roadmap M17.53).
    BUILD_VIRTUALISATION: Build, "virtualisation", None, Anyone, false,
        "Virtualisation", "/dev/kvm";
    /// The build's sandbox, probed (M15.54).
    BUILD_SANDBOX: Build, "sandbox", None, Anyone, false,
        "Sandbox", "the sandbox's probe";
    /// The build cache: where, how full.
    BUILD_CACHE: Build, "cache", None, Anyone, false,
        "Cache", "the cache's record";
    /// Room for a build.
    BUILD_ROOM: Build, "room", None, Anyone, false,
        "Room", "statfs";
}

/// The table as the documentation shows it: a Markdown page, generated
/// from [`ALL`] and checked in (`docs/status-items.md`).
#[must_use]
pub fn page() -> String {
    let mut page = String::from(
        "<!-- @generated by `cargo xtask build golden --package atomos-status --test \
         items` from crates/atomos-status/src/table.rs: do not edit -->\n\n\
         # The items of a machine's status\n\n\
         Every item a machine's status says, by its identifier -- the key of \
         its JSON -- with its \
         category, where its value comes from and the least tier that sees \
         it ([decision 0302](decisions/0302-what-a-machine-says-of-itself.md)). \
         Every verdict is anyone's; a value of root's tier is said to anyone \
         as \"details for root\". A category's headline, marked `*`, is its \
         one line on the first page. An identifier with a part in angle \
         brackets is one item for each such subject, the subject's name in \
         its place.\n\n\
         | Item | Category | Title | Sources | Value seen by |\n\
         | --- | --- | --- | --- | --- |\n",
    );
    for spec in ALL {
        let headline = if spec.headline { "*" } else { "" };
        let _ = writeln!(
            page,
            "| `{}`{headline} | {} | {} | {} | {} |",
            spec.pattern(),
            spec.category.word(),
            spec.title,
            spec.sources,
            spec.tier.word()
        );
    }
    page
}

#[cfg(test)]
mod tests {
    use atomos_catalogue::status::Category;

    use super::{
        ALL, HEALTH_UNITS, ItemId, NETWORK_CONNECTIONS, NETWORK_NETWORKS, STORAGE, STORAGE_POOL,
        Unnamed,
    };
    use crate::item::Tier;

    /// Verifies: REQ-STATUS-2, REQ-STATUS-13. Technique: exhaustive. Oracle: invariant.
    ///
    /// Every row's identifier begins with its category's word, every
    /// category has exactly one headline, which is its first row, and no
    /// two rows share an identifier.
    #[test]
    fn every_category_has_one_headline_first_and_every_identifier_is_unique() {
        for category in Category::ALL {
            let rows: Vec<_> = ALL
                .iter()
                .filter(|spec| spec.category == category)
                .collect();
            assert!(
                rows.first()
                    .is_some_and(|spec| spec.headline && spec.path.is_empty())
            );
            assert_eq!(
                rows.iter().filter(|spec| spec.headline).count(),
                1,
                "{category:?}"
            );
        }
        let mut patterns: Vec<String> = ALL.iter().map(|spec| spec.pattern()).collect();
        for pattern in &patterns {
            let category = pattern.split('.').next().map(str::parse::<Category>);
            assert!(matches!(category, Some(Ok(_))), "{pattern}");
        }
        patterns.sort();
        patterns.dedup();
        assert_eq!(patterns.len(), ALL.len());
    }

    /// Verifies: REQ-STATUS-13. Technique: exhaustive. Oracle: relation.
    ///
    /// Every row's identifier, and every row of many items with a subject
    /// whose name is another row's identifier or holds dots, reads back as
    /// that row: no subject's name is read as another row.
    #[test]
    fn every_identifier_reads_back_as_its_own_row_whatever_its_subject_is_named() {
        let names: Vec<String> = ALL
            .iter()
            .map(|spec| spec.path.to_owned())
            .chain(["a.b.service".to_owned(), "x".to_owned()])
            .filter(|name| !name.is_empty())
            .collect();
        for spec in ALL {
            match spec.subject {
                None => {
                    let id = ItemId::of(spec).expect("a row without a subject");
                    assert_eq!(ItemId::read(&id.to_string()), Ok(id));
                }
                Some(_) => {
                    for name in &names {
                        let id = ItemId::about(spec, name).expect("a row with a subject");
                        let read = ItemId::read(&id.to_string()).expect("read back");
                        assert!(std::ptr::eq(read.spec(), *spec), "{id}");
                        assert_eq!(read.subject(), Some(name.as_str()));
                    }
                }
            }
        }
    }

    /// Verifies: REQ-STATUS-13. Technique: partition. Oracle: specification.
    ///
    /// The refusals: an identifier of no row, a row of many with no
    /// subject or an empty one, a row of one given a subject.
    #[test]
    fn an_identifier_of_no_row_or_without_its_subject_is_refused() {
        for identifier in ["", "pools", "storage.pools.tank"] {
            assert_eq!(
                ItemId::read(identifier),
                Err(Unnamed::Unknown {
                    identifier: identifier.to_owned()
                })
            );
        }
        for (identifier, pattern) in [
            ("storage.pool", "storage.pool.<pool>"),
            ("storage.pool.", "storage.pool.<pool>"),
            ("network.leases", "network.leases.<network>"),
        ] {
            assert_eq!(
                ItemId::read(identifier),
                Err(Unnamed::Subject {
                    pattern: pattern.to_owned()
                })
            );
        }
        assert_eq!(
            ItemId::of(&STORAGE_POOL),
            Err(Unnamed::Subject {
                pattern: "storage.pool.<pool>".to_owned()
            })
        );
        assert_eq!(
            ItemId::about(&STORAGE_POOL, ""),
            Err(Unnamed::Subject {
                pattern: "storage.pool.<pool>".to_owned()
            })
        );
        assert_eq!(
            ItemId::about(&STORAGE, "tank"),
            Err(Unnamed::Single {
                pattern: "storage".to_owned()
            })
        );
        assert_eq!(
            [
                Unnamed::Unknown {
                    identifier: "pools".to_owned()
                },
                Unnamed::Subject {
                    pattern: "storage.pool.<pool>".to_owned()
                },
                Unnamed::Single {
                    pattern: "storage".to_owned()
                }
            ]
            .map(|refusal| refusal.to_string()),
            [
                "\"pools\" names no item of a status",
                "storage.pool.<pool> needs its subject's name",
                "storage is one item, with no subject"
            ]
        );
    }

    /// Verifies: REQ-STATUS-5, REQ-STATUS-13. Technique: partition. Oracle: specification.
    ///
    /// A row's subject is a value of its tier: withheld, the identifier
    /// stops before it; a unit's name keeps its dots.
    #[test]
    fn an_identifier_withheld_stops_before_its_subject() {
        let unit = ItemId::about(&HEALTH_UNITS, "atomos-backup.service").expect("a unit");
        assert_eq!(unit.to_string(), "health.units.atomos-backup.service");
        assert_eq!(unit.withheld(), "health.units");
        let network = ItemId::about(&NETWORK_NETWORKS, "connections").expect("a network");
        assert_eq!(network.to_string(), "network.networks.connections");
        assert_eq!(
            ItemId::read("network.connections").map(|id| id.spec().title),
            Ok(NETWORK_CONNECTIONS.title)
        );
        assert_eq!(
            [Tier::Anyone, Tier::Root].map(Tier::word),
            ["anyone", "root"]
        );
        assert!(Tier::Anyone < Tier::Root);
    }
}
