// SPDX-License-Identifier: Apache-2.0

//! The warnings catalogue (CONTRIBUTING §6a, the owner's rule of
//! 2026-10-18): every warning an atomos command raises, by an identifier,
//! in a category, with a page of its own under `docs/warnings/` that says why
//! it warns and what to do.
//!
//! A warning is raised as one of these entries and nothing else -- a
//! [`Warning`] cannot be made without one -- and said with its identifier,
//! `warning[clients-isolated-on-a-wire]: ...`, so that a person can look it
//! up and a configuration can acknowledge it: by the identifier, with a
//! reason beside it
//! ([`Acknowledgement`](crate::schema::acknowledge::Acknowledgement), Q-225).
//! What the configuration did not decide -- the archive's answer, the cache,
//! the machine the build ran on -- is about one build, and cannot be
//! acknowledged; neither can an error, which is not a warning.
//!
//! A notice is an entry too, of [`Category::Notice`]: information about what
//! the build did on its own, said as `note[<id>]` rather than as a warning,
//! kept in the record beside the warnings, and never acknowledged, since it
//! warns of nothing (Q-398).

/// What a warning is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    /// The machine is less safe than it could be, or than it looks.
    Security,
    /// The configuration says something it likely does not mean, or that the
    /// machine cannot keep.
    Sense,
    /// What the configuration says and nothing builds yet.
    Unbuilt,
    /// What the build machine could not do for this build: the archive, the
    /// cache. About the build, not the configuration.
    Build,
    /// A machine's hardware below what its image recommends: raised where
    /// the hardware is known -- by the installer, by `atomos doctor` and on
    /// the machine before an update -- never by a build, which knows no
    /// machine's hardware and so never says an acknowledgement of one
    /// answers nothing; tiered by the risk analysis, and refused by the
    /// installer where it is required and not acknowledged (decision 0099).
    Hardware,
    /// What a test could not show.
    Test,
    /// What a vulnerability scan could not show: a scan that holds no
    /// verdict on all of an image (decision 0075).
    Scan,
    /// What a build or a scan did on its own that a person should know of:
    /// a notice, information rather than a warning, said as `note[<id>]`
    /// and never acknowledged (Q-398).
    Notice,
}

/// As a page and the overview name it.
impl std::fmt::Display for Category {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Security => "security",
            Self::Sense => "configuration sense",
            Self::Unbuilt => "not built yet",
            Self::Build => "the build",
            Self::Hardware => "the hardware",
            Self::Test => "the test",
            Self::Scan => "the scan",
            Self::Notice => "notice",
        })
    }
}

/// One entry of the catalogue.
#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    /// What it is looked up and acknowledged by: lower case, words joined by
    /// hyphens, never reused. Its page is `docs/warnings/<id>.md`.
    pub id: &'static str,
    /// What it is about.
    pub category: Category,
    /// What it warns of, in a few words: its page's title.
    pub title: &'static str,
    /// Whether a configuration may acknowledge it: what the configuration
    /// decides, never what is about one build's machine.
    pub acknowledgeable: bool,
    /// Whether it says a setting weakens the machine: then it is a build
    /// error until the configuration acknowledges it, with a reason (round
    /// 15, rule 3.1).
    pub weakens: bool,
}

/// One warning raised: its entry, what it says this time, and the setting
/// that raised it where it is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    /// The entry it is.
    pub entry: &'static Entry,
    /// What it says, about what.
    pub text: String,
    /// The field that raised it, and where it was written.
    pub at: Option<(String, crate::error::Location)>,
    /// Whether it weakens the machine here, as the risk analysis weighed it
    /// (M3.30): where it was weighed, instead of its entry's `weakens`.
    pub required: Option<bool>,
}

impl Warning {
    /// A warning of `entry`, saying `text`.
    #[must_use]
    pub fn new(entry: &'static Entry, text: impl Into<String>) -> Self {
        Self {
            entry,
            text: text.into(),
            at: None,
            required: None,
        }
    }

    /// The same, weighed by the factors on its own path (M3.30, Q-338): a
    /// build error until acknowledged where they are heavy enough, a warning
    /// where they are not -- and saying which, by which factors.
    #[must_use]
    pub fn weighed(self, weighed: &crate::risk::Weighed) -> Self {
        Self {
            text: format!("{} -- {}", self.text, weighed.said()),
            required: Some(weighed.required()),
            ..self
        }
    }

    /// Whether it weakens the machine here: as weighed, or as its entry says.
    #[must_use]
    pub fn weakens(&self) -> bool {
        self.required.unwrap_or(self.entry.weakens)
    }

    /// The same, raised by `field` where it was written.
    #[must_use]
    pub fn at(self, field: impl Into<String>, location: crate::error::Location) -> Self {
        Self {
            at: Some((field.into(), location)),
            ..self
        }
    }

    /// Its identifier.
    #[must_use]
    pub fn id(&self) -> &'static str {
        self.entry.id
    }

    /// Whether it is a notice: information, said as a note, rather than a
    /// warning (Q-398).
    #[must_use]
    pub fn is_notice(&self) -> bool {
        self.entry.category == Category::Notice
    }
}

/// An entry, declared once: its constant, and its line in [`CATALOGUE`].
macro_rules! entries {
    ($($(#[$doc:meta])* $name:ident = $id:literal, $category:ident, $acknowledgeable:literal, $weakens:literal, $title:literal;)+) => {
        $(
            $(#[$doc])*
            pub static $name: Entry = Entry {
                id: $id,
                category: Category::$category,
                title: $title,
                acknowledgeable: $acknowledgeable,
                weakens: $weakens,
            };
        )+

        /// Every entry, in the order of their pages.
        pub static CATALOGUE: &[&Entry] = &[$(&$name),+];
    };
}

entries! {
    /// A provider network's clients kept apart only where they pass this
    /// machine: on a wire, the switch decides (Q-199).
    CLIENTS_ISOLATED_ON_A_WIRE = "clients-isolated-on-a-wire", Security, true, false,
        "Isolated clients on a wire reach each other through the switch";
    /// The machines of a project are to trust the internal CA's root, and
    /// there is none to give them yet (round 15).
    INSTANCE_ROOT_NOT_MADE = "instance-root-not-made", Security, false, false,
        "The project's machines are to trust a root that is not made yet";
    /// An entry of a project's vault no machine of the project refers to
    /// (round 15).
    VAULT_ENTRY_UNUSED = "vault-entry-unused", Security, false, false,
        "The project's vault holds an entry no machine refers to";
    /// An administrator of the project is none of its organisation's staff
    /// (decision 0096): a contractor or a service provider, whose leaving
    /// nothing of the organisation's own records.
    EXTERNAL_ADMINISTRATOR = "external-administrator", Security, true, true,
        "An administrator is none of the organisation's staff";
    /// A limit of the velocity brake raised above atomos's default
    /// (decision 0097): a stolen key does that much more before any
    /// machine stops it.
    BRAKE_RAISED = "brake-raised", Security, true, true,
        "A limit of the velocity brake is raised above atomos's default";
    /// One administrator for a project of more than ten machines, or for a
    /// machine that hosts services or serves networks (decision 0097): no
    /// second pair of eyes for an approval of the velocity brake.
    SINGLE_ADMINISTRATOR = "single-administrator", Security, true, true,
        "The project has one administrator, and no four eyes approve its brake's releases";
    /// An administrator's key expires within a month (Q-389).
    ADMINISTRATOR_KEY_EXPIRING = "administrator-key-expiring", Security, false, false,
        "An administrator's key expires within a month";
    /// An administrator's key has expired, and renews itself still (Q-389).
    ADMINISTRATOR_KEY_EXPIRED = "administrator-key-expired", Security, false, false,
        "An administrator's key has expired and signs nothing new";
    /// The key of the person at the keyboard expires within a month, or has
    /// expired (Q-389): the stronger notice, to the one who renews it.
    OWN_ADMINISTRATOR_KEY_EXPIRING = "own-administrator-key-expiring", Security, false, false,
        "Your own administrator key expires within a month, or has expired";
    /// The project's recovery key was used, and no administrator has
    /// acknowledged it yet (Q-384): said for each use, until one does in the
    /// use's own record -- never by `acknowledge`, which would silence the
    /// next use unread.
    RECOVERY_KEY_USED = "recovery-key-used", Security, false, false,
        "The recovery key was used, and no administrator has acknowledged it";
    /// `ssh.users` names root, which logs in by a generated key (Q-178).
    ROOT_OVER_SSH = "root-over-ssh", Security, true, true,
        "Root may log in over SSH, by key";
    /// No network reaches the receiver -- `updates.reachable_from: []`, or
    /// none named and none derived: no version reaches the machine but by
    /// somebody at it, a fix of a flaw among them (decision 0098).
    UPDATES_BY_STICK_ALONE = "updates-by-stick-alone", Security, true, true,
        "Versions reach the machine by an installer stick alone";
    /// Something the internet reaches that has no business there: SSH, a
    /// database, a resolver, a clock, DHCP, administration (Q-336).
    REACHED_FROM_THE_INTERNET = "reached-from-the-internet", Security, true, false,
        "The internet reaches something that has no business there";
    /// `mirrored: false`: a pool's checksum errors found and not
    /// repaired (§12, round 15's rule 3.1).
    POOL_WITHOUT_INTEGRITY = "pool-without-integrity", Security, true, true,
        "A pool finds its checksum errors and does not repair them";
    /// `external: true`: a pool whose members may be on a disk anybody can
    /// take out, carry away, or put a copy in place of (Q-370).
    POOL_ON_EXTERNAL_DISKS = "pool-on-external-disks", Security, true, true,
        "A pool's disks may be ones anybody can take out";
    /// `dns.dnssec: false`: answers passed on unchecked (Q-151, Q-220).
    DNS_WITHOUT_DNSSEC = "dns-without-dnssec", Security, true, true,
        "Names are passed on without their signatures checked";
    /// `dns.tls_name: none`: the resolvers upstream asked in the clear, on
    /// port 53, where anybody on the way reads and changes every question
    /// and answer (M3.55, Q-518).
    DNS_IN_THE_CLEAR = "dns-in-the-clear", Security, true, true,
        "The resolvers upstream are asked in the clear";
    /// A free feed of the catalogue the project's `threats` leaves out where
    /// a machine of it would take it -- or `threats: []` -- so that the
    /// resolver refuses, or the firewall drops, less than it could (Q-496,
    /// Q-518, decision 0100): a risk accepted only by the project's
    /// acknowledgement.
    THREAT_FEED_LEFT_OUT = "threat-feed-left-out", Security, true, true,
        "A free threat feed is left out of the project's threats";
    /// `proprietary: false`: the project takes nothing proprietary, so a
    /// machine of it goes without its processor's microcode, the firmware
    /// its hardware needs and hardware video decoding (Q-521): a weakening
    /// accepted only by the project's acknowledgement, raised where the
    /// machine would take any of it.
    PROPRIETARY_LEFT_OUT = "proprietary-left-out", Security, true, true,
        "The project takes no microcode, non-free firmware or patent-pool codecs";
    /// What the machine's services keep that protects somebody -- Kea's
    /// leases, the DNS threat feeds' zones -- in memory, on a machine with
    /// no pool, and lost at every start (decision 0094): weighed by the risk
    /// analysis, and required wherever it is raised.
    STATE_IN_MEMORY = "state-in-memory", Security, true, true,
        "What the machine's services keep is in memory, and lost at every reboot";
    /// The archive could not be asked, and the packages are as of its last
    /// answer (decision 0034).
    ARCHIVE_NOT_ASKED = "archive-not-asked", Security, false, false,
        "The archive could not be asked: security updates since may be missing";
    /// The archive could not be asked and never was on this machine.
    ARCHIVE_NEVER_ANSWERED = "archive-never-answered", Security, false, false,
        "The archive has never answered on this machine";
    /// A cached step installed packages, and nothing said where from.
    PACKAGES_NOT_CHECKED = "packages-not-checked", Security, false, false,
        "Packages from the cache were not checked against the archive";
    /// Installed packages the archive's indexes do not name.
    PACKAGES_WITHOUT_CHECKSUM = "packages-without-checksum", Security, false, false,
        "Installed packages are recorded without a checksum";
    /// The project's lock list names a state of the archive the archive has
    /// moved on from (Q-372): its security updates since are not in the
    /// image.
    LOCK_BEHIND_ARCHIVE = "lock-behind-archive", Security, false, false,
        "The lock list is behind the archive: updates published since are not in the image";
    /// A file beside a configuration under a name the editor writes that
    /// it did not write for the running user -- its seal does not open
    /// under their journal key, or it is no regular file of theirs -- left
    /// as it is and never honoured: a project's directory comes from a
    /// repository (decision 0101).
    WRITE_FOREIGN = "write-foreign", Security, false, false,
        "A file under a name atomos writes was not written by atomos for this user";
    /// Two declared accounts whose names lead to one id (Q-125).
    ACCOUNT_ID_DISPLACED = "account-id-displaced", Sense, true, false,
        "An account has another id than its name leads to";
    /// A declared account whose id the image already held (Q-125).
    ACCOUNT_ID_HELD_BY_THE_IMAGE = "account-id-held-by-the-image", Sense, true, false,
        "An account's id is held by one the image already had";
    /// An acknowledgement of a warning this configuration does not raise.
    ACKNOWLEDGED_BUT_NOT_RAISED = "acknowledged-but-not-raised", Sense, false, false,
        "A warning is acknowledged that nothing raises";
    /// `location.lookup: google` on a machine with a desktop session: the
    /// Geolocation API's terms allow its positions to be shown on Google's
    /// maps alone, and a desktop's applications show them on any (decision
    /// 0201, the owner's P-1).
    LOCATION_ON_GOOGLE_MAPS_ONLY = "location-on-google-maps-only", Sense, true, false,
        "Google's terms allow the positions it finds on Google's maps alone";
    /// An encrypted pool whose keys are in a vault a TPM opens, which only
    /// the installer seals (M8.4).
    UNBUILT_STORAGE_POOLS = "unbuilt-storage-pools", Unbuilt, true, false,
        "An encrypted pool's keys are not loaded at boot";
    /// A network without `socket:`, whose socket only the installer knows.
    UNBUILT_NETWORK_SOCKETS = "unbuilt-network-sockets", Unbuilt, true, false,
        "A network without a socket does not come up";
    /// A vault opened at boot by a TPM, which only the installer seals.
    UNBUILT_VAULT_AT_BOOT = "unbuilt-vault-at-boot", Unbuilt, true, false,
        "The vault is not opened at boot";
    /// A machine its site's hub would pull, whose backup nothing runs yet
    /// (Q-454).
    UNBUILT_BACKUP = "unbuilt-backup", Unbuilt, true, false,
        "The machine is not backed up yet";
    /// The SSH host key kept in the vault, which is not opened at boot.
    UNBUILT_SSH_HOST_KEY = "unbuilt-ssh-host-key", Unbuilt, true, false,
        "The SSH host key is not kept from one boot to the next";
    /// A machine an administrator pushes versions to with no vault to give
    /// its receiver the key its project made for it, or a class, whose
    /// devices would share that key (decision 0098).
    UNBUILT_RECEIVER = "unbuilt-receiver", Unbuilt, true, false,
        "Versions an administrator pushes do not reach the machine yet";
    /// A journal kept on a pool that is not sealed: no keyring in the image
    /// to escrow its verification key, or nobody to escrow it to (Q-439).
    UNBUILT_JOURNAL_SEALING = "unbuilt-journal-sealing", Unbuilt, true, false,
        "The journal is kept unsealed";
    /// A machine of a project that names a telemetry receiver, which does
    /// not ship its journal to it: no vault opened at boot to give the
    /// shipper its certificate, or a class's device (roadmap M7.5).
    UNBUILT_TELEMETRY = "unbuilt-telemetry", Unbuilt, true, false,
        "The machine does not ship its journal to the project's receiver";
    /// The Debian this atomos builds on nears the end of its support, or
    /// passed it (round 15's 3.5, decision 0044).
    DEBIAN_SUPPORT_ENDING = "debian-support-ending", Build, false, false,
        "The Debian this atomos builds on nears the end of its security support";
    /// The initramfs carries no rescue shell (Q-094).
    NO_RESCUE_SHELL = "no-rescue-shell", Build, false, false,
        "The initramfs carries no rescue shell";
    /// The archive's package indexes could not be read.
    INDEXES_UNREAD = "indexes-unread", Build, false, false,
        "The archive's package indexes could not be read";
    /// Something built was not kept in the cache.
    NOT_KEPT = "not-kept", Build, false, false,
        "Something built was not kept in the cache";
    /// A publication pushed and proven its version, and could not take
    /// away a version its store no longer keeps (decision 0098): kept a
    /// while longer, tried again by every later publication.
    NOT_PRUNED = "not-pruned", Build, false, false,
        "A version the publication store no longer keeps could not be taken away";
    /// A build from a record of an atomos built from a tree that was not its
    /// commit, which this atomos's own mark equals (decision 0068): taken,
    /// and the mark does not show the changes beneath it to be the same.
    RECORD_OF_A_DIRTY_BUILD = "record-of-a-dirty-build", Build, false, false,
        "The record was built by an atomos whose tree was not its commit";
    /// A machine with less memory than its image recommends (the owner's
    /// decision of 2026-12-16).
    BELOW_RECOMMENDED_MEMORY = "below-recommended-memory", Hardware, true, true,
        "The machine has less memory than its image recommends";
    /// A machine with fewer processors than its image recommends.
    BELOW_RECOMMENDED_PROCESSORS = "below-recommended-processors", Hardware, true, true,
        "The machine has fewer processors than its image recommends";
    /// A machine without a capability its image recommends.
    BELOW_RECOMMENDED_CAPABILITIES = "below-recommended-capabilities", Hardware, true, true,
        "The machine lacks a capability its image recommends";
    /// A machine with fewer or smaller disks than its image recommends.
    BELOW_RECOMMENDED_DISKS = "below-recommended-disks", Hardware, true, true,
        "The machine has fewer or smaller disks than its image recommends";
    /// A machine with fewer network ports than its image recommends.
    BELOW_RECOMMENDED_PORTS = "below-recommended-ports", Hardware, true, true,
        "The machine has fewer network ports than its image recommends";
    /// `atomos install` onto disks whose machine is not the one installing
    /// them -- from the build PC onto a disk it carries to the machine, a
    /// file, or `--for-another-machine` -- or whose settings name sockets
    /// this machine does not have: the settings' hardware selection is the
    /// configured machine's and was not detected here (decision 0133).
    HARDWARE_SELECTION_NOT_DETECTED = "hardware-selection-not-detected", Hardware, false, false,
        "The hardware selection was not detected on the machine that installs it";
    /// `build --test` built the image and could not test it (Q-185).
    NOT_TESTED = "not-tested", Test, false, false,
        "The image was built and not tested";
    /// The prober's claims about itself did not all hold.
    PROBER_DOUBTS_ITSELF = "prober-doubts-itself", Test, false, false,
        "The prober's claims about itself did not all hold";
    /// A part of an image's bill of materials the scan could not assess:
    /// a package that names no source, a component of an ecosystem the
    /// scan has no feed for yet, a package atomos built (decision 0075).
    NOT_ASSESSED = "not-assessed", Scan, false, false,
        "Part of an image could not be assessed for vulnerabilities";
    /// A feed older than a scan takes as today's knowledge: the feeds of an
    /// earlier report, taken again (decision 0075).
    FEEDS_OUT_OF_DATE = "feeds-out-of-date", Scan, false, false,
        "The scan's feeds are older than a day";
    /// A unit a plain package's script enabled, left disabled: a plain
    /// package brings programs, and a service runs only through a module
    /// (Q-398).
    PACKAGE_UNIT_DISABLED = "package-unit-disabled", Notice, false, false,
        "A package's unit is left disabled: a service runs only through a module";
    /// A scan that took exactly the feeds an earlier report names, and
    /// fetched none: a reproduction of that report (decision 0075).
    FEEDS_REPRODUCED = "feeds-reproduced", Notice, false, false,
        "The scan took the feeds an earlier report names, and fetched none";
    /// A write of several files -- a project's file and its vault -- that a
    /// crash cut short, finished by this command from its journal (decision
    /// 0101).
    WRITE_FINISHED = "write-finished", Notice, false, false,
        "A write of several files that a crash cut short was finished";
}

/// A warning as a command says it: with the reason the configuration
/// acknowledged it with, where it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// The warning.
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

/// The acknowledgement that answers `warning`: the machine's own, by its
/// identifier, or -- where it is raised at a line of the project's file --
/// the project's; none for a warning nobody may acknowledge.
fn acknowledgement<'a>(
    config: &'a crate::schema::Config,
    warning: &Warning,
) -> Option<&'a crate::schema::acknowledge::Acknowledgement> {
    let by_id = |acknowledge: &'a [crate::schema::acknowledge::Acknowledgement]| {
        acknowledge
            .iter()
            .find(|acknowledged| acknowledged.warning.value == warning.id())
    };
    if !warning.entry.acknowledgeable {
        return None;
    }
    by_id(&config.acknowledge).or_else(|| {
        of_the_project(config, warning)
            .then(|| by_id(&config.project_acknowledge))
            .flatten()
    })
}

/// The warnings `raised`, each with the reason the configuration
/// acknowledged it with, if it did -- the machine's file, or the project's
/// for what is raised at its lines -- and, where `raised` is every warning
/// the build raised, each acknowledgement of the machine's that nothing
/// answered, as a warning of its own: a reason that answers nothing would
/// silence the warning unread the day the configuration raises it again.
/// The project's are answered by all its machines together
/// ([`unanswered_by_the_project`]).
#[must_use]
pub fn said(config: &crate::schema::Config, raised: Vec<Warning>, every: bool) -> Vec<Said> {
    let reason = |warning: &Warning| {
        acknowledgement(config, warning).map(|acknowledged| {
            // Carried where the weighing no longer asks for it, and said
            // so: the file shows which exceptions are still deliberate.
            if warning.required == Some(false) && warning.entry.weakens {
                format!(
                    "{} -- acknowledged, but not required at this risk",
                    acknowledged.because.value
                )
            } else {
                acknowledged.because.value.clone()
            }
        })
    };
    let unanswered: Vec<Warning> = if every {
        config
            .acknowledge
            .iter()
            .filter(|acknowledged| {
                !raised
                    .iter()
                    .any(|warning| warning.id() == acknowledged.warning.value)
                    && entry(&acknowledged.warning.value)
                        .is_none_or(|known| known.category != Category::Hardware)
            })
            .map(|acknowledged| {
                Warning::new(
                    &ACKNOWLEDGED_BUT_NOT_RAISED,
                    format!(
                        "{:?} is acknowledged (acknowledge, line {}), and this build did not \
                         raise it: take the acknowledgement out",
                        acknowledged.warning.value,
                        acknowledged.warning.defined.line()
                    ),
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    raised
        .into_iter()
        .chain(unanswered)
        .map(|warning| Said {
            because: reason(&warning),
            warning,
        })
        .collect()
}

/// The identifiers of the project's acknowledgements a warning of `raised`
/// answers: one raised at a line of the project's file, which a machine of
/// it may acknowledge too.
#[must_use]
pub fn answered_by_the_project<'a>(
    config: &crate::schema::Config,
    raised: impl IntoIterator<Item = &'a Warning>,
) -> std::collections::BTreeSet<&'static str> {
    raised
        .into_iter()
        .filter(|warning| warning.entry.acknowledgeable && of_the_project(config, warning))
        .map(Warning::id)
        .filter(|id| {
            config
                .project_acknowledge
                .iter()
                .any(|acknowledged| acknowledged.warning.value == *id)
        })
        .collect()
}

/// Each of the project's acknowledgements, in the file at `path`, that no
/// warning of its machines answered -- `answered`, every machine's
/// [`answered_by_the_project`] together -- as a warning of its own; said
/// only of every machine of the project, as a part cannot say what the rest
/// raises.
#[must_use]
pub fn unanswered_by_the_project(
    path: &str,
    acknowledge: &[crate::schema::acknowledge::Acknowledgement],
    answered: &std::collections::BTreeSet<&str>,
) -> Vec<Warning> {
    acknowledge
        .iter()
        .filter(|acknowledged| !answered.contains(acknowledged.warning.value.as_str()))
        .map(|acknowledged| {
            Warning::new(
                &ACKNOWLEDGED_BUT_NOT_RAISED,
                format!(
                    "{:?} is acknowledged ({path}: acknowledge, line {}), and no machine of the \
                     project raises it at a line of that file: take the acknowledgement out -- \
                     what a machine's own lines raise is acknowledged in its file",
                    acknowledged.warning.value,
                    acknowledged.warning.defined.line()
                ),
            )
        })
        .collect()
}

/// One entry, by its identifier.
#[must_use]
pub fn entry(id: &str) -> Option<&'static Entry> {
    CATALOGUE.iter().copied().find(|entry| entry.id == id)
}

/// The warnings no build raises any more, each with why: an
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

/// Refuse a setting that weakens the machine and that the configuration does
/// not acknowledge (round 15, rule 3.1): what was a warning is a build error
/// until the configuration says, by the warning's identifier and with a
/// reason, that it is right anyway.
///
/// # Errors
///
/// [`crate::error::Error::Invalid`] at the first such setting.
pub fn weakening(path: &str, config: &crate::schema::Config) -> Result<(), crate::error::Error> {
    // Every such warning is raised at its setting, which is where it is
    // refused: a test holds each of them to it.
    let Some(((field, location), warning)) = crate::caveats::derive(config)
        .into_iter()
        .filter(|warning| warning.weakens() && acknowledgement(config, warning).is_none())
        .find_map(|warning| Some((warning.at.clone()?, warning)))
    else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location,
        field,
        problem: format!(
            "{} -- which weakens the machine, and is not acknowledged",
            warning.entry.title
        ),
        expected: format!(
            "an acknowledgement: `acknowledge: [{{ warning: {}, because: <the reason> }}]`",
            warning.id()
        ),
        found: warning.text.clone(),
        remedy: format!(
            "say why this machine is right anyway, or take the setting out: \
             docs/warnings/{}.md says what it costs",
            warning.id()
        ),
    }
    .at())
}

#[cfg(test)]
mod tests {
    use super::{CATALOGUE, entry};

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
    fn what_is_about_one_build_cannot_be_acknowledged() {
        use super::Category;
        for one in CATALOGUE {
            if matches!(
                one.category,
                Category::Build | Category::Test | Category::Scan | Category::Notice
            ) {
                assert!(!one.acknowledgeable, "{}", one.id);
            }
        }
    }

    #[test]
    fn a_notice_is_information_and_weakens_nothing() {
        use super::{Category, PACKAGE_UNIT_DISABLED, Warning};
        let notice = Warning::new(&PACKAGE_UNIT_DISABLED, "iperf3 brings iperf3.service");
        assert!(notice.is_notice() && !notice.weakens());
        assert_eq!(Category::Notice.to_string(), "notice");
        for one in CATALOGUE {
            if one.category == Category::Notice {
                assert!(!one.weakens, "{}", one.id);
            }
        }
        // A warning is none.
        assert!(!Warning::new(&super::NOT_KEPT, "the disk is full").is_notice());
    }
}
