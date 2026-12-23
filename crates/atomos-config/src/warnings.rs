// SPDX-License-Identifier: Apache-2.0

//! The catalogue of findings (CONTRIBUTING §6a, the owner's rule of
//! 2026-10-18; [decision 0154](../../../docs/decisions/0154-one-taxonomy-of-findings.md)):
//! every finding an atomos command raises, by an identifier, in a category,
//! of one [`Kind`], with a page of its own under `docs/warnings/` that says
//! why it is raised and what to do.
//!
//! A finding is raised as one of these entries and nothing else -- a
//! [`Warning`] cannot be made without one -- and said with its identifier,
//! `warning[clients-isolated-on-a-wire]: ...`, so that a person can look it
//! up. Its kind decides everything else (decision 0154):
//!
//! - [`Kind::Held`]: about the configuration's described desired state --
//!   every security, reliability or correctness finding about it -- and the
//!   command stops until the configuration acknowledges it with a reason
//!   ([`Acknowledgement`](crate::schema::acknowledge::Acknowledgement),
//!   Q-225), bound to its subject where the entry raises once per subject.
//! - [`Kind::Operational`]: what the operation met -- one build's archive
//!   answer, a key's validity, a use of the recovery key, a test that did not
//!   run. Recorded with the run and shown, never acknowledged: an
//!   acknowledgement is for the described desired state alone (the owner,
//!   2026-12-20).
//! - [`Kind::Information`]: what has no bearing on security, reliability or
//!   correctness, said as `note[<id>]`.
//! - [`Kind::Refused`]: an error at its line, never acknowledged.

use std::fmt;

/// What a finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    /// The machine is less safe than it could be, or than it looks.
    Security,
    /// The machine or its data survives less than it could: a fault, a
    /// lost disk, a lost site.
    Reliability,
    /// The configuration says something it likely does not mean, or that the
    /// machine cannot keep.
    Sense,
    /// What the configuration says and nothing builds yet.
    Unbuilt,
    /// What a command met on the machine it ran on, or did on its own: the
    /// archive, the cache, the files beside the configuration.
    Build,
    /// A machine's hardware below what its image recommends: raised where
    /// the hardware is known -- by the installer, by `atomos doctor` and on
    /// the machine before an update -- never by a build, which knows no
    /// machine's hardware and so never says an acknowledgement of one
    /// answers nothing; refused by the installer until acknowledged
    /// (decision 0099).
    Hardware,
    /// What a test could not show.
    Test,
    /// What a vulnerability scan could not show: a scan that holds no
    /// verdict on all of an image (decision 0075).
    Scan,
}

/// As a page and the overview name it.
impl fmt::Display for Category {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Security => "security",
            Self::Reliability => "reliability",
            Self::Sense => "configuration sense",
            Self::Unbuilt => "not built yet",
            Self::Build => "the run",
            Self::Hardware => "the hardware",
            Self::Test => "the test",
            Self::Scan => "the scan",
        })
    }
}

/// What a finding does (decision 0154): whether it stops the command, and
/// whether and where it is acknowledged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// About the configuration's described desired state: `validate`,
    /// `build` -- and, for the hardware, the installer -- stop until the
    /// configuration acknowledges it with a reason, bound to its subject.
    Held,
    /// What the operation met -- a run, the archive, a key's days, the
    /// vault's entries, a use of the recovery key: recorded with the run,
    /// signed where its record is, shown; never acknowledged, and stopping
    /// nothing by itself. Where two administrators confirm each other, they
    /// do so in the operation itself, never by an acknowledgement.
    Operational,
    /// No bearing on security, reliability or correctness: said as
    /// `note[<id>]`, never acknowledged.
    Information,
    /// An error at its line, never acknowledged.
    Refused,
}

impl Kind {
    /// As the catalogue's table names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Held => "held until acknowledged",
            Self::Operational => "operational",
            Self::Information => "information",
            Self::Refused => "refused",
        }
    }
}

/// Where a finding of an entry is first known (decision 0154): what a
/// command must have read before it can say that an acknowledgement of the
/// entry answers nothing. In the order a configuration meets them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Known {
    /// From what `validate` reads -- the configuration, its project's
    /// files, its vault and its records: `validate` raises it as `build`
    /// does, and both refuse an acknowledgement of it that nothing answers.
    Configuration,
    /// Only from the tree the build assembles -- what the image already
    /// holds: `build` refuses an acknowledgement of it that nothing answers,
    /// and `validate`, which assembles nothing, cannot.
    Tree,
    /// Only on the machine's own hardware, by the installer: neither
    /// `validate` nor `build` can say whether it is raised.
    Hardware,
    /// Only by an operation beyond reading -- a build's run, the archive,
    /// a test, a scan, a publication: never about the desired state, never
    /// acknowledged.
    Operation,
}

/// One entry of the catalogue.
#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    /// What it is looked up and acknowledged by: lower case, words joined by
    /// hyphens, never reused. Its page is `docs/warnings/<id>.md`.
    pub id: &'static str,
    /// What it is about.
    pub category: Category,
    /// What it does.
    pub kind: Kind,
    /// Where its findings are first known.
    pub known: Known,
    /// What tells one of its findings from another on one machine, where it
    /// raises once for each such thing -- `pool`, `network`, `account`: then
    /// an acknowledgement names it as its `subject`, and answers that one
    /// alone. None where it raises once at most.
    pub subject: Option<&'static str>,
    /// What it says, in a few words: its page's title.
    pub title: &'static str,
}

/// One finding raised: its entry, what it says this time, the setting that
/// raised it where it is one, and its subject where its entry has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    /// The entry it is.
    pub entry: &'static Entry,
    /// What it says, about what.
    pub text: String,
    /// The field that raised it, and where it was written.
    pub at: Option<(String, crate::error::Location)>,
    /// Which of its entry's subjects it is about: the pool's name, the
    /// network's -- as [`Entry::subject`] says.
    pub subject: Option<String>,
}

impl Warning {
    /// A finding of `entry`, saying `text`.
    #[must_use]
    pub fn new(entry: &'static Entry, text: impl Into<String>) -> Self {
        Self {
            entry,
            text: text.into(),
            at: None,
            subject: None,
        }
    }

    /// The same, raised by `field` where it was written.
    #[must_use]
    pub fn at(self, field: impl Into<String>, location: crate::error::Location) -> Self {
        Self {
            at: Some((field.into(), location)),
            ..self
        }
    }

    /// The same, about `subject`.
    #[must_use]
    pub fn of(self, subject: impl Into<String>) -> Self {
        Self {
            subject: Some(subject.into()),
            ..self
        }
    }

    /// Its identifier.
    #[must_use]
    pub fn id(&self) -> &'static str {
        self.entry.id
    }

    /// Whether it is information, said as a note rather than a warning.
    #[must_use]
    pub fn is_information(&self) -> bool {
        self.entry.kind == Kind::Information
    }
}

/// An entry, declared once: its constant, and its line in [`CATALOGUE`].
macro_rules! entries {
    ($($(#[$doc:meta])* $name:ident = $id:literal, $category:ident, $kind:ident, $known:ident, $subject:expr, $title:literal;)+) => {
        $(
            $(#[$doc])*
            pub static $name: Entry = Entry {
                id: $id,
                category: Category::$category,
                kind: Kind::$kind,
                known: Known::$known,
                subject: $subject,
                title: $title,
            };
        )+

        /// Every entry, in the order of their pages.
        pub static CATALOGUE: &[&Entry] = &[$(&$name),+];
    };
}

entries! {
    /// A provider network's clients kept apart only where they pass this
    /// machine: on a wire, the switch decides (Q-199).
    CLIENTS_ISOLATED_ON_A_WIRE = "clients-isolated-on-a-wire", Security, Held, Configuration, Some("network"),
        "Isolated clients on a wire reach each other through the switch";
    /// The machines of a project are to trust the internal CA's root, and
    /// there is none to give them yet (round 15): made by the build of a
    /// machine of the project.
    INSTANCE_ROOT_NOT_MADE = "instance-root-not-made", Security, Operational, Configuration, None,
        "The project's machines are to trust a root that is not made yet";
    /// An entry of a project's vault no machine of the project refers to
    /// (round 15): the vault's contents, not the configuration.
    VAULT_ENTRY_UNUSED = "vault-entry-unused", Security, Operational, Configuration, None,
        "The project's vault holds an entry no machine refers to";
    /// An administrator of the project is none of its organisation's staff
    /// (decision 0096): a contractor or a service provider, whose leaving
    /// nothing of the organisation's own records.
    EXTERNAL_ADMINISTRATOR = "external-administrator", Security, Held, Configuration, Some("administrator"),
        "An administrator is none of the organisation's staff";
    /// A limit of the velocity brake raised above atomos's default
    /// (decision 0097): a stolen key does that much more before any
    /// machine stops it.
    BRAKE_RAISED = "brake-raised", Security, Held, Configuration, Some("limit, by its field and window -- `brake.deletions per hour`"),
        "A limit of the velocity brake is raised above atomos's default";
    /// A minimum length of a person's password below the standard's 15
    /// (decision 0270): right only where every login also asks a second
    /// factor.
    PASSWORDS_BELOW_STANDARD = "passwords-below-standard", Security, Held, Configuration, None,
        "A person's password may be shorter than the standard's fifteen characters";
    /// One administrator for a project of more than ten machines, or for a
    /// machine that hosts services or serves networks (decision 0097): no
    /// second pair of eyes for an approval of the velocity brake.
    SINGLE_ADMINISTRATOR = "single-administrator", Security, Held, Configuration, None,
        "The project has one administrator, and no four eyes approve its brake's releases";
    /// An administrator's key expires within a month (Q-389).
    ADMINISTRATOR_KEY_EXPIRING = "administrator-key-expiring", Security, Operational, Configuration, None,
        "An administrator's key expires within a month";
    /// An administrator's key has expired, and renews itself still (Q-389).
    ADMINISTRATOR_KEY_EXPIRED = "administrator-key-expired", Security, Operational, Configuration, None,
        "An administrator's key has expired and signs nothing new";
    /// The key of the person at the keyboard expires within a month, or has
    /// expired (Q-389): the stronger notice, to the one who renews it.
    OWN_ADMINISTRATOR_KEY_EXPIRING = "own-administrator-key-expiring", Security, Operational, Configuration, None,
        "Your own administrator key expires within a month, or has expired";
    /// The project's recovery key was used, and no administrator admitted
    /// independently of the use has confirmed it yet (Q-384): an operational
    /// event, said for each use until another administrator confirms it in
    /// the use's own record -- with one administrator, said and blocking
    /// nothing.
    RECOVERY_KEY_USED = "recovery-key-used", Security, Operational, Configuration, None,
        "The recovery key was used, and no other administrator has confirmed it";
    /// A machine's SSH host certificate ends within
    /// `atomos_vault::ssh::RENEWED_DAYS`, or has ended -- or a build no
    /// owner's key opens the vault for ships none (Q-485, decision 0268):
    /// no build an owner's key opens the vault for has issued it again, and
    /// the day it ends, every client that trusts the project's authority
    /// refuses the machine.
    SSH_HOST_CERTIFICATE_ENDING = "ssh-host-certificate-ending", Security, Operational, Configuration, None,
        "A machine's SSH host certificate ends within two months, or it ships none";
    /// `ssh.users` names root, which logs in by a generated key (Q-178).
    ROOT_OVER_SSH = "root-over-ssh", Security, Held, Configuration, None,
        "Root may log in over SSH, by key";
    /// No network reaches the receiver -- `updates.reachable_from: []`, or
    /// none named and none derived: no version reaches the machine but by
    /// somebody at it, a fix of a flaw among them (decision 0098).
    UPDATES_BY_STICK_ALONE = "updates-by-stick-alone", Security, Held, Configuration, None,
        "Versions reach the machine by an installer stick alone";
    /// Something the internet reaches that has no business there: SSH, a
    /// database, a resolver, a clock, DHCP, administration (Q-336).
    REACHED_FROM_THE_INTERNET = "reached-from-the-internet", Security, Held, Configuration,
        Some("thing the internet reaches -- `ssh`, `updates`, or a service and its port, `web tcp/6379`"),
        "The internet reaches something that has no business there";
    /// `external: true`: a pool whose members may be on a disk anybody can
    /// take out, carry away, or put a copy in place of (Q-370).
    POOL_ON_EXTERNAL_DISKS = "pool-on-external-disks", Security, Held, Configuration, Some("pool"),
        "A pool's disks may be ones anybody can take out";
    /// `dns.dnssec: false`: answers passed on unchecked (Q-151, Q-220).
    DNS_WITHOUT_DNSSEC = "dns-without-dnssec", Security, Held, Configuration, None,
        "Names are passed on without their signatures checked";
    /// `dns.tls_name: none`: the resolvers upstream asked in the clear, on
    /// port 53, where anybody on the way reads and changes every question
    /// and answer (M3.55, Q-518).
    DNS_IN_THE_CLEAR = "dns-in-the-clear", Security, Held, Configuration, None,
        "The resolvers upstream are asked in the clear";
    /// A free feed of the catalogue the project's `threats` leaves out where
    /// a machine of it would take it -- or `threats: []` -- so that the
    /// resolver refuses, or the firewall drops, less than it could (Q-496,
    /// Q-518, decision 0100).
    THREAT_FEED_LEFT_OUT = "threat-feed-left-out", Security, Held, Configuration, None,
        "A free threat feed is left out of the project's threats";
    /// `proprietary: false`: the project takes nothing proprietary, so a
    /// machine of it goes without its processor's microcode, the firmware
    /// its hardware needs and hardware video decoding (Q-521), raised where
    /// the machine would take any of it.
    PROPRIETARY_LEFT_OUT = "proprietary-left-out", Security, Held, Configuration, None,
        "The project takes no microcode, non-free firmware or patent-pool codecs";
    /// What the machine's services keep that protects somebody -- Kea's
    /// leases, the DNS threat feeds' zones -- in memory, on a machine with
    /// no pool, and lost at every start (decision 0094).
    STATE_IN_MEMORY = "state-in-memory", Security, Held, Configuration, None,
        "What the machine's services keep is in memory, and lost at every reboot";
    /// The archive could not be asked, and the packages are as of its last
    /// answer (decision 0034).
    ARCHIVE_NOT_ASKED = "archive-not-asked", Security, Operational, Operation, None,
        "The archive could not be asked: security updates since may be missing";
    /// The archive could not be asked and never was on this machine.
    ARCHIVE_NEVER_ANSWERED = "archive-never-answered", Security, Operational, Operation, None,
        "The archive has never answered on this machine";
    /// A cached step installed packages, and nothing said where from.
    PACKAGES_NOT_CHECKED = "packages-not-checked", Security, Operational, Operation, None,
        "Packages from the cache were not checked against the archive";
    /// Installed packages the archive's indexes do not name.
    PACKAGES_WITHOUT_CHECKSUM = "packages-without-checksum", Security, Operational, Operation, None,
        "Installed packages are recorded without a checksum";
    /// The project's lock list names a state of the archive the archive has
    /// moved on from (Q-372): its security updates since are not in the
    /// image.
    LOCK_BEHIND_ARCHIVE = "lock-behind-archive", Security, Operational, Operation, None,
        "The lock list is behind the archive: updates published since are not in the image";
    /// A file beside a configuration under a name the editor writes that
    /// it did not write for the running user -- its seal does not open
    /// under their journal key, or it is no regular file of theirs -- left
    /// as it is and never honoured: a project's directory comes from a
    /// repository (decision 0101).
    WRITE_FOREIGN = "write-foreign", Security, Operational, Configuration, None,
        "A file under a name atomos writes was not written by atomos for this user";
    /// `mirrored: false` where the risk analysis requires a pool's
    /// redundancy -- a machine others depend on (Q-337, the owner's rule of
    /// 2026-12-20): a checksum error found and not repaired, and the
    /// machine down with its one disk.
    POOL_WITHOUT_INTEGRITY = "pool-without-integrity", Reliability, Held, Configuration, Some("pool"),
        "A pool finds its checksum errors and does not repair them";
    /// A machine that keeps data on a pool, and no hub of its site backs it
    /// up (Q-454): what a lost disk, a theft or a mistake takes is gone.
    DATA_WITHOUT_BACKUP = "data-without-backup", Reliability, Held, Configuration, None,
        "The machine keeps data, and nothing backs it up";
    /// A pool that holds its site's backups, the one copy of them (Q-454):
    /// a second, at another site, is not built yet (3-2-1).
    BACKUPS_HELD_ONCE = "backups-held-once", Reliability, Held, Configuration, None,
        "The site's backups are held in one copy, here";
    /// A workload that keeps its state on a local volume and runs once
    /// (the owner's runtime-data rule, 2026-12-18; F2, 2026-12-20): no copy
    /// of it carries on while its machine is down or maintained.
    LOCAL_STATE = "local-state", Reliability, Held, Configuration, Some("workload"),
        "A workload keeps its state on a local volume and runs once";
    /// A workload that migrates its database itself when it starts
    /// (DAS-1401, DAS-1404): its pods act as the database's owner, and the
    /// separation of the migrator from the runtime is given up for it.
    DATABASE_MIGRATES_AT_START = "database-migrates-at-start", Security, Held, Configuration, Some("workload"),
        "A workload migrates its database itself, as the database's owner";
    /// A database an outside system reaches with a password, SCRAM inside
    /// TLS, rather than a certificate (DAS-206).
    DATABASE_PASSWORD = "database-password", Security, Held, Configuration, Some("database"),
        "A database takes a password from an outside system";
    /// A key-value store, a bucket or a volume written out of the backup
    /// (`backed_up: false`): what it holds is gone with its disks.
    NOT_BACKED_UP = "not-backed-up", Reliability, Held, Configuration, Some("entry"),
        "An entry that keeps data is written out of the backup";
    /// Two declared accounts whose names lead to one id (Q-125), on a
    /// machine that keeps their files on a pool.
    ACCOUNT_ID_DISPLACED = "account-id-displaced", Sense, Held, Configuration, Some("account"),
        "An account has another id than its name leads to";
    /// A declared account whose id the image already held (Q-125), on a
    /// machine that keeps its files on a pool.
    ACCOUNT_ID_HELD_BY_THE_IMAGE = "account-id-held-by-the-image", Sense, Held, Tree, Some("account"),
        "An account's id is held by one the image already had";
    /// An acknowledgement that answers no finding: a reason that answers
    /// nothing would silence the finding unread the day it is raised again.
    ACKNOWLEDGED_BUT_NOT_RAISED = "acknowledged-but-not-raised", Sense, Refused, Configuration, None,
        "A finding is acknowledged that nothing raises";
    /// `location.lookup: google` on a machine with a desktop session: the
    /// Geolocation API's terms allow its positions to be shown on Google's
    /// maps alone, and a desktop's applications show them on any (decision
    /// 0201, the owner's P-1).
    LOCATION_ON_GOOGLE_MAPS_ONLY = "location-on-google-maps-only", Sense, Held, Configuration, None,
        "Google's terms allow the positions it finds on Google's maps alone";
    /// An encrypted pool whose keys are in a vault a TPM opens, which only
    /// the installer seals (M8.4).
    UNBUILT_STORAGE_POOLS = "unbuilt-storage-pools", Unbuilt, Held, Configuration, None,
        "An encrypted pool's keys are not loaded at boot";
    /// A network without `socket:`, whose socket only the installer knows:
    /// about the build run, which was given no machine's settings to bind
    /// it -- the installer's settings, or `--settings`, end it -- never
    /// about what the configuration describes.
    UNBUILT_NETWORK_SOCKETS = "unbuilt-network-sockets", Unbuilt, Operational, Configuration, None,
        "A network without a socket does not come up";
    /// A vault opened at boot by a TPM, which only the installer seals.
    UNBUILT_VAULT_AT_BOOT = "unbuilt-vault-at-boot", Unbuilt, Held, Configuration, None,
        "The vault is not opened at boot";
    /// A machine its site's hub would pull, whose backup nothing runs yet
    /// (Q-454).
    UNBUILT_BACKUP = "unbuilt-backup", Unbuilt, Held, Configuration, None,
        "The machine is not backed up yet";
    /// A machine an administrator pushes versions to with no vault to give
    /// its receiver the key its project made for it, or a class, whose
    /// devices would share that key (decision 0098).
    UNBUILT_RECEIVER = "unbuilt-receiver", Unbuilt, Held, Configuration, None,
        "Versions an administrator pushes do not reach the machine yet";
    /// A journal kept on a pool that is not sealed: no keyring in the image
    /// to escrow its verification key, or nobody to escrow it to (Q-439).
    UNBUILT_JOURNAL_SEALING = "unbuilt-journal-sealing", Unbuilt, Held, Configuration, None,
        "The journal is kept unsealed";
    /// A machine of a project that names a telemetry receiver, which does
    /// not ship its journal to it: no vault opened at boot to give the
    /// shipper its certificate, or a class's device (roadmap M7.5).
    UNBUILT_TELEMETRY = "unbuilt-telemetry", Unbuilt, Held, Configuration, None,
        "The machine does not ship its journal to the project's receiver";
    /// A project's password policy, which no image holds yet: nothing lays
    /// the login daemon or a way to set a person's password (decision
    /// 0270, roadmap M6.29).
    UNBUILT_PASSWORD_POLICY = "unbuilt-password-policy", Unbuilt, Held, Configuration, None,
        "The project's password policy is not held on the machine yet";
    /// A project's workloads and the entries that keep their data, which
    /// nothing runs yet: the cluster that runs them, and what it is given,
    /// are roadmap M5.87's part 2 (workloadcore) and the rows after it.
    UNBUILT_WORKLOADS = "unbuilt-workloads", Unbuilt, Held, Configuration, None,
        "The project's workloads and their entries are not run yet";
    /// The Debian this atomos builds on nears the end of its support, or
    /// passed it (round 15's 3.5, decision 0044).
    DEBIAN_SUPPORT_ENDING = "debian-support-ending", Build, Operational, Operation, None,
        "The Debian this atomos builds on nears the end of its security support";
    /// The initramfs carries no rescue shell (Q-094).
    NO_RESCUE_SHELL = "no-rescue-shell", Build, Operational, Operation, None,
        "The initramfs carries no rescue shell";
    /// The archive's package indexes could not be read.
    INDEXES_UNREAD = "indexes-unread", Build, Operational, Operation, None,
        "The archive's package indexes could not be read";
    /// Something built was not kept in the cache: the next build makes it
    /// again.
    NOT_KEPT = "not-kept", Build, Information, Operation, None,
        "Something built was not kept in the cache";
    /// A publication pushed and proven its version, and could not take
    /// away a version its store no longer keeps (decision 0098): kept a
    /// while longer, tried again by every later publication.
    NOT_PRUNED = "not-pruned", Build, Information, Operation, None,
        "A version the publication store no longer keeps could not be taken away";
    /// A build from a record of an atomos built from a tree that was not its
    /// commit, which this atomos's own mark equals (decision 0068): taken,
    /// and the mark does not show the changes beneath it to be the same.
    RECORD_OF_A_DIRTY_BUILD = "record-of-a-dirty-build", Build, Operational, Operation, None,
        "The record was built by an atomos whose tree was not its commit";
    /// A unit a plain package's script enabled, left disabled: a plain
    /// package brings programs, and a service runs only through a module
    /// (Q-398).
    PACKAGE_UNIT_DISABLED = "package-unit-disabled", Build, Information, Operation, None,
        "A package's unit is left disabled: a service runs only through a module";
    /// A write of several files -- a project's file and its vault -- that a
    /// crash cut short, finished by this command from its journal (decision
    /// 0101).
    WRITE_FINISHED = "write-finished", Build, Information, Configuration, None,
        "A write of several files that a crash cut short was finished";
    /// A machine with less memory than its image recommends (the owner's
    /// decision of 2026-12-16).
    BELOW_RECOMMENDED_MEMORY = "below-recommended-memory", Hardware, Held, Hardware, None,
        "The machine has less memory than its image recommends";
    /// A machine with fewer processors than its image recommends.
    BELOW_RECOMMENDED_PROCESSORS = "below-recommended-processors", Hardware, Held, Hardware, None,
        "The machine has fewer processors than its image recommends";
    /// A machine without a capability its image recommends.
    BELOW_RECOMMENDED_CAPABILITIES = "below-recommended-capabilities", Hardware, Held, Hardware, None,
        "The machine lacks a capability its image recommends";
    /// A machine with fewer or smaller disks than its image recommends.
    BELOW_RECOMMENDED_DISKS = "below-recommended-disks", Hardware, Held, Hardware, None,
        "The machine has fewer or smaller disks than its image recommends";
    /// A machine with fewer network ports than its image recommends.
    BELOW_RECOMMENDED_PORTS = "below-recommended-ports", Hardware, Held, Hardware, None,
        "The machine has fewer network ports than its image recommends";
    /// `atomos install` onto disks whose machine is not the one installing
    /// them -- from the build PC onto a disk it carries to the machine, a
    /// file, or `--for-another-machine` -- or whose settings name sockets
    /// this machine does not have: the settings' hardware selection is the
    /// configured machine's and was not detected here (decision 0133).
    HARDWARE_SELECTION_NOT_DETECTED = "hardware-selection-not-detected", Hardware, Operational, Hardware, None,
        "The hardware selection was not detected on the machine that installs it";
    /// `build --test` built the image and could not test it (Q-185).
    NOT_TESTED = "not-tested", Test, Operational, Operation, None,
        "The image was built and not tested";
    /// The prober's claims about itself did not all hold.
    PROBER_DOUBTS_ITSELF = "prober-doubts-itself", Test, Operational, Operation, None,
        "The prober's claims about itself did not all hold";
    /// A part of an image's bill of materials the scan could not assess:
    /// a package that names no source, a component of an ecosystem the
    /// scan has no feed for yet, a package atomos built (decision 0075).
    NOT_ASSESSED = "not-assessed", Scan, Operational, Operation, None,
        "Part of an image could not be assessed for vulnerabilities";
    /// A feed older than a scan takes as today's knowledge: the feeds of an
    /// earlier report, taken again (decision 0075), or a feed frozen at its
    /// source, its content older than its publisher ever leaves it
    /// (decision 0147).
    FEEDS_OUT_OF_DATE = "feeds-out-of-date", Scan, Operational, Operation, None,
        "The scan's feeds are not current";
    /// A scan that took exactly the feeds an earlier report names, and
    /// fetched none: a reproduction of that report (decision 0075).
    FEEDS_REPRODUCED = "feeds-reproduced", Scan, Information, Operation, None,
        "The scan took the feeds an earlier report names, and fetched none";
}

/// A finding as a command says it: with the reason the configuration
/// acknowledged it with, where it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// The finding.
    pub warning: Warning,
    /// The configuration's reason, where it acknowledged it (Q-225).
    pub because: Option<String>,
}

/// Whether `warning` is raised at a line of the project's file: at a value a
/// machine of a project takes from it ([`crate::project::FromTheProject`]).
#[must_use]
pub fn of_the_project(config: &crate::schema::Config, warning: &Warning) -> bool {
    warning.at.as_ref().is_some_and(|(field, location)| {
        config
            .from_the_project
            .iter()
            .any(|owned| owned.at == *location && field.starts_with(owned.field))
    })
}

/// Whether `acknowledged` answers `warning`: its identifier, and its
/// subject where it has one -- never another subject's finding of the same
/// entry (decision 0154).
fn answers(acknowledged: &crate::schema::acknowledge::Acknowledgement, warning: &Warning) -> bool {
    acknowledged.warning.value == warning.id()
        && acknowledged
            .subject
            .as_ref()
            .map(|subject| subject.value.as_str())
            == warning.subject.as_deref()
}

/// The acknowledgement that answers `warning`: the machine's own, or --
/// where it is raised at a line of the project's file -- the project's;
/// none for a finding that is not held.
fn acknowledgement<'a>(
    config: &'a crate::schema::Config,
    warning: &Warning,
) -> Option<&'a crate::schema::acknowledge::Acknowledgement> {
    if warning.entry.kind != Kind::Held {
        return None;
    }
    let answering = |acknowledge: &'a [crate::schema::acknowledge::Acknowledgement]| {
        acknowledge
            .iter()
            .find(|acknowledged| answers(acknowledged, warning))
    };
    answering(&config.acknowledge).or_else(|| {
        of_the_project(config, warning)
            .then(|| answering(&config.project_acknowledge))
            .flatten()
    })
}

/// An acknowledgement's identifier and subject, as a person reads them.
fn named(acknowledged: &crate::schema::acknowledge::Acknowledgement) -> String {
    match &acknowledged.subject {
        Some(subject) => format!("{:?} of {:?}", acknowledged.warning.value, subject.value),
        None => format!("{:?}", acknowledged.warning.value),
    }
}

/// The findings `raised`, each with the reason the configuration
/// acknowledged it with, if it did -- the machine's file, or the project's
/// for what is raised at its lines -- and, where `raised` is every finding
/// known by `read` (decision 0154), each acknowledgement of the machine's
/// that nothing answered, refused as a finding of its own: a reason that
/// answers nothing would silence the finding unread the day the
/// configuration raises it again. Of an entry known only later than `read`
/// -- what only the build's tree or the hardware shows -- an acknowledgement
/// is left to the command that knows: `validate` and `build` refuse one
/// path, what each can know. `read` is None where `raised` is not every
/// finding of a command. The project's are answered by all its machines
/// together ([`unanswered_by_the_project`]).
#[must_use]
pub fn said(
    config: &crate::schema::Config,
    raised: Vec<Warning>,
    read: Option<Known>,
) -> Vec<Said> {
    let unanswered: Vec<Warning> = match read {
        Some(read) => config
            .acknowledge
            .iter()
            .filter(|acknowledged| {
                !raised.iter().any(|warning| answers(acknowledged, warning))
                    && knowable(&acknowledged.warning.value, read)
            })
            .map(|acknowledged| {
                Warning::new(
                    &ACKNOWLEDGED_BUT_NOT_RAISED,
                    format!(
                        "{} is acknowledged (acknowledge, line {}), and nothing raises it: take \
                         the acknowledgement out",
                        named(acknowledged),
                        acknowledged.warning.defined.line()
                    ),
                )
                .at(
                    "acknowledge.warning",
                    crate::schema::at(&acknowledged.warning),
                )
            })
            .collect(),
        None => Vec::new(),
    };
    raised
        .into_iter()
        .chain(unanswered)
        .map(|warning| Said {
            because: acknowledgement(config, &warning)
                .map(|acknowledged| acknowledged.because.value.clone()),
            warning,
        })
        .collect()
}

/// A finding a project's acknowledgement may answer: its identifier and
/// its subject.
pub type Answered = (&'static str, Option<String>);

/// The findings of `raised` the project's acknowledgements answer: each
/// raised at a line of the project's file, which a machine of it may
/// acknowledge too.
#[must_use]
pub fn answered_by_the_project<'a>(
    config: &crate::schema::Config,
    raised: impl IntoIterator<Item = &'a Warning>,
) -> std::collections::BTreeSet<Answered> {
    raised
        .into_iter()
        .filter(|warning| warning.entry.kind == Kind::Held && of_the_project(config, warning))
        .filter(|warning| {
            config
                .project_acknowledge
                .iter()
                .any(|acknowledged| answers(acknowledged, warning))
        })
        .map(|warning| (warning.id(), warning.subject.clone()))
        .collect()
}

/// The findings `raised` at the project's own lines that no machine
/// assembles -- its workloads' and their entries' (roadmap M5.87) -- each
/// with the reason of the project's acknowledgement that answers it, and
/// those answered, for [`unanswered_by_the_project`] beside its machines'.
#[must_use]
pub fn said_of_the_project(
    acknowledge: &[crate::schema::acknowledge::Acknowledgement],
    raised: Vec<Warning>,
) -> (Vec<Said>, std::collections::BTreeSet<Answered>) {
    let mut answered = std::collections::BTreeSet::new();
    let said = raised
        .into_iter()
        .map(|warning| {
            let because = (warning.entry.kind == Kind::Held)
                .then(|| {
                    acknowledge
                        .iter()
                        .find(|acknowledged| answers(acknowledged, &warning))
                })
                .flatten()
                .map(|acknowledged| acknowledged.because.value.clone());
            if because.is_some() {
                answered.insert((warning.id(), warning.subject.clone()));
            }
            Said { warning, because }
        })
        .collect();
    (said, answered)
}

/// Each of the project's acknowledgements, in the file at `path`, that no
/// finding of its machines answered -- `answered`, every machine's
/// [`answered_by_the_project`] together -- refused as a finding of its own;
/// said only of every machine of the project, as a part cannot say what the
/// rest raises, and only of an entry the configuration alone raises
/// ([`Known::Configuration`]), the one thing `validate` reads.
#[must_use]
pub fn unanswered_by_the_project(
    path: &str,
    acknowledge: &[crate::schema::acknowledge::Acknowledgement],
    answered: &std::collections::BTreeSet<Answered>,
) -> Vec<Warning> {
    acknowledge
        .iter()
        .filter(|acknowledged| {
            knowable(&acknowledged.warning.value, Known::Configuration)
                && !answered.iter().any(|(id, subject)| {
                    *id == acknowledged.warning.value
                        && subject.as_deref()
                            == acknowledged
                                .subject
                                .as_ref()
                                .map(|subject| subject.value.as_str())
                })
        })
        .map(|acknowledged| {
            Warning::new(
                &ACKNOWLEDGED_BUT_NOT_RAISED,
                format!(
                    "{} is acknowledged ({path}: acknowledge, line {}), and no machine of the \
                     project raises it at a line of that file: take the acknowledgement out -- \
                     what a machine's own lines raise is acknowledged in its file",
                    named(acknowledged),
                    acknowledged.warning.defined.line()
                ),
            )
            .at(
                "acknowledge.warning",
                crate::schema::at(&acknowledged.warning),
            )
        })
        .collect()
}

/// Whether a finding of the entry `id` is known by what a command has
/// `read`: an identifier of no entry is, as nothing raises it anywhere.
fn knowable(id: &str, read: Known) -> bool {
    entry(id).is_none_or(|known| known.known <= read)
}

/// One entry, by its identifier.
#[must_use]
pub fn entry(id: &str) -> Option<&'static Entry> {
    CATALOGUE.iter().copied().find(|entry| entry.id == id)
}

/// The findings no build raises any more, each with why: an
/// acknowledgement of one answers nothing, and is refused saying so rather
/// than as an identifier nobody knows (Q-331).
pub const REMOVED: &[(&str, &str)] = &[
    (
        "large-boot-image",
        "no boot image carries its system any more, and none is too large to start: there is \
         no network boot (Q-404, decision 0063)",
    ),
    (
        "databases-in-memory",
        "no machine runs a PostgreSQL of its own any more: PostgreSQL runs only through \
         CloudNativePG in k3s (Q-362, the owner's decision of 2026-12-16)",
    ),
];

/// The error's identifier a held finding not acknowledged is refused with.
pub const NOT_ACKNOWLEDGED: &str = "finding-not-acknowledged";

/// One finding that stops a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    /// The file it is said of.
    pub path: String,
    /// The finding.
    pub warning: Warning,
    /// Whether the project's file acknowledges it, raised at one of its
    /// lines, rather than the machine's.
    pub in_the_project: bool,
}

impl fmt::Display for Stopped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            path,
            warning,
            in_the_project,
        } = self;
        let id = warning.id();
        let refused = warning.entry.kind == Kind::Refused;
        let said = if refused {
            format!("error[{id}] {path}: {}", warning.entry.title)
        } else {
            format!(
                "error[{NOT_ACKNOWLEDGED}] {path}: warning[{id}] holds the build until it is \
                 acknowledged"
            )
        };
        writeln!(formatter, "{said}")?;
        let (file, its) = if *in_the_project {
            ("the project's file", "the project's file")
        } else {
            (path.as_str(), "the machine's file")
        };
        match &warning.at {
            Some((field, location)) => {
                writeln!(formatter, "  --> {file}, line {}, {field}", location.line)?;
            }
            None => writeln!(formatter, "  --> {file}")?,
        }
        write!(formatter, "   = {}", warning.text)?;
        if refused {
            return Ok(());
        }
        writeln!(formatter)?;
        let mend = format!(
            "   = mend it -- docs/warnings/{id}.md says how -- or acknowledge it in {its}, with why \
             it is right anyway:"
        );
        writeln!(formatter, "{mend}")?;
        writeln!(formatter, "       acknowledge:")?;
        writeln!(formatter, "         - warning: {id}")?;
        if let Some(subject) = &warning.subject {
            writeln!(formatter, "           subject: {subject}")?;
        }
        write!(formatter, "           because: <why it is right anyway>")
    }
}

/// The findings that stop a command, every one at once (decision 0154):
/// each held finding no acknowledgement answers, and each refused one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct Unacknowledged {
    /// Each, in the order they were raised.
    pub findings: Vec<Stopped>,
}

impl fmt::Display for Unacknowledged {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, stopped) in self.findings.iter().enumerate() {
            if index > 0 {
                formatter.write_str("\n\n")?;
            }
            write!(formatter, "{stopped}")?;
        }
        Ok(())
    }
}

impl Unacknowledged {
    /// Wrap into the error variant a command's stop returns.
    #[must_use]
    pub fn at(self) -> crate::error::Error {
        crate::error::Error::Unacknowledged(Box::new(self))
    }
}

/// Whether `said` stops a command: a held finding the configuration does
/// not acknowledge, or a refused one.
#[must_use]
pub fn stops(said: &Said) -> bool {
    match said.warning.entry.kind {
        Kind::Held => said.because.is_none(),
        Kind::Refused => true,
        Kind::Operational | Kind::Information => false,
    }
}

/// Stop where `said`, the findings of the configuration `config` read from
/// `path`, hold a held finding no acknowledgement answers or a refused one
/// (decision 0154): every finding about the configuration's described
/// desired state stops the command until the configuration acknowledges it
/// with a reason, whatever the risk analysis weighs -- the analysis decides
/// whether a finding exists, never that one stops being a stop.
///
/// # Errors
///
/// [`Unacknowledged`], naming every such finding at once.
pub fn held(
    path: &str,
    config: &crate::schema::Config,
    said: &[Said],
) -> Result<(), crate::error::Error> {
    let findings: Vec<Stopped> = said
        .iter()
        .filter(|said| stops(said))
        .map(|said| {
            // A finding of an entry with subjects names its own, and one of
            // an entry without names none: else no acknowledgement could
            // answer it, as one names a subject exactly where its entry has
            // them (decision 0154).
            debug_assert_eq!(
                said.warning.entry.subject.is_some(),
                said.warning.subject.is_some(),
                "{} raised with subject {:?}",
                said.warning.id(),
                said.warning.subject
            );
            let mut warning = said.warning.clone();
            // Said as the project's file writes it: `threats`, not the
            // machine's field it is assembled into.
            let owned = warning.at.as_ref().and_then(|(field, location)| {
                config
                    .from_the_project
                    .iter()
                    .find(|owned| owned.at == *location && field.starts_with(owned.field))
            });
            if let (Some(owned), Some((field, _))) = (owned, warning.at.as_mut()) {
                *field = format!("{}{}", owned.written, &field[owned.field.len()..]);
            }
            Stopped {
                path: path.to_owned(),
                in_the_project: owned.is_some(),
                warning,
            }
        })
        .collect();
    if findings.is_empty() {
        Ok(())
    } else {
        Err(Unacknowledged { findings }.at())
    }
}

/// Stop where a finding the configuration `config`, read from `path`, raises
/// by itself ([`of_the_configuration`]) is held and not acknowledged, or
/// where it acknowledges a finding of the configuration's own that it does
/// not raise: what `validate` and `build` hold every configuration to
/// before anything is built -- the build, on the same path, adds what its
/// tree shows ([`Known::Tree`]).
///
/// # Errors
///
/// As [`held`].
pub fn acknowledged(path: &str, config: &crate::schema::Config) -> Result<(), crate::error::Error> {
    held(
        path,
        config,
        &said(
            config,
            of_the_configuration(config),
            Some(Known::Configuration),
        ),
    )
}

/// Every finding the configuration raises by itself: its caveats, and what
/// it says that nothing builds yet -- what `validate` and `build` hold it
/// to before anything is built.
#[must_use]
pub fn of_the_configuration(config: &crate::schema::Config) -> Vec<Warning> {
    crate::caveats::derive(config)
        .into_iter()
        .chain(
            crate::unbuilt::derive(config)
                .iter()
                .map(crate::unbuilt::Unbuilt::warning),
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{CATALOGUE, Category, Kind, entry};

    #[test]
    fn every_identifier_is_one_entry_s_and_written_as_a_page_is_named() {
        for (index, one) in CATALOGUE.iter().enumerate() {
            assert!(
                !one.id.is_empty()
                    && one.id.split('-').all(|word| !word.is_empty()
                        && word
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())),
                "{:?}: lower case, words joined by hyphens",
                one.id
            );
            assert!(
                CATALOGUE[index + 1..]
                    .iter()
                    .all(|other| other.id != one.id),
                "{:?} twice",
                one.id
            );
            assert_eq!(entry(one.id).map(|found| found.id), Some(one.id));
        }
        assert_eq!(entry("no-such-warning"), None);
    }

    #[test]
    fn what_one_run_met_is_never_held_and_only_a_held_entry_has_a_subject() {
        for one in CATALOGUE {
            if matches!(
                one.category,
                Category::Build | Category::Test | Category::Scan
            ) {
                assert!(
                    matches!(one.kind, Kind::Operational | Kind::Information),
                    "{}",
                    one.id
                );
            }
            if one.subject.is_some() {
                assert_eq!(one.kind, Kind::Held, "{}", one.id);
            }
        }
    }

    #[test]
    fn information_is_said_as_a_note_and_nothing_else_is() {
        use super::{NOT_KEPT, PACKAGE_UNIT_DISABLED, Warning};
        assert!(
            Warning::new(&PACKAGE_UNIT_DISABLED, "iperf3 brings iperf3.service").is_information()
        );
        assert!(Warning::new(&NOT_KEPT, "the disk is full").is_information());
        assert!(!Warning::new(&super::ARCHIVE_NOT_ASKED, "offline").is_information());
        for (kind, word) in [
            (Kind::Held, "held until acknowledged"),
            (Kind::Operational, "operational"),
            (Kind::Information, "information"),
            (Kind::Refused, "refused"),
        ] {
            assert_eq!(kind.word(), word);
        }
        for (category, word) in [
            (Category::Security, "security"),
            (Category::Reliability, "reliability"),
            (Category::Sense, "configuration sense"),
            (Category::Unbuilt, "not built yet"),
            (Category::Build, "the run"),
            (Category::Hardware, "the hardware"),
            (Category::Test, "the test"),
            (Category::Scan, "the scan"),
        ] {
            assert_eq!(category.to_string(), word);
        }
    }
}
