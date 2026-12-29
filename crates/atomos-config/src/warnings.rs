// SPDX-License-Identifier: Apache-2.0

//! The catalogue of findings (CONTRIBUTING §6a, the owner's rule of
//! 2026-10-18; [decision 0154](../../../docs/decisions/0154-one-taxonomy-of-findings.md)):
//! every finding an atomos command raises, by an identifier, in a category,
//! of one [`Kind`], with a page of its own under `docs/warnings/` that says
//! why it is raised and what to do.
//!
//! A finding is raised as one of these entries and nothing else -- a
//! [`Warning`] cannot be made without one -- and said with its identifier,
//! `warning[clients-not-isolated]: ...`, so that a person can look it
//! up. Its kind decides everything else (decision 0154):
//!
//! - [`Kind::Held`]: about the configuration's described desired state --
//!   every security, reliability or correctness finding about it -- and the
//!   command stops until the configuration acknowledges it with a reason
//!   ([`Acknowledgement`](crate::schema::acknowledge::Acknowledgement),
//!   Q-225), bound to its subject where the entry raises once per subject.
//!   One held entry is raised as said alone where its facts hold nothing
//!   ([`Warning::said_alone`]): `unbuilt-tpm-staging` on the passphrase's
//!   and the hypervisor's ways, which no installer takes either (the
//!   coordinator's ruling of 2026-12-28 on devicekeypassphrase).
//! - [`Kind::Operational`]: what the operation met -- one build's archive
//!   answer, a key's validity, a use of the recovery key, a test that did not
//!   run. Recorded with the run and shown, never acknowledged: an
//!   acknowledgement is for the described desired state alone (the owner,
//!   2026-12-20).
//! - [`Kind::Information`]: what has no bearing on security, reliability or
//!   correctness, said as `note[<id>]`.
//! - [`Kind::Refused`]: an error at its line, never acknowledged.

use std::fmt;

use atomos_catalogue::{Category, Entry, Kind, Known, Severity};

/// The domain of the digest a finding's facts are named by
/// ([`Warning::digest`]): what kind of name it is, the framing's first field.
const FACTS_DOMAIN: &str = "atomos finding facts";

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
    /// How severe it is, where the risk analysis weighed it
    /// ([`crate::risk::judged`]): every finding about a configuration is, and
    /// what an operation met is not.
    pub severity: Option<Severity>,
    /// The facts it is raised for, as its producer names them apart from
    /// what it says ([`Warning::held`]): what its digest binds
    /// ([`Warning::digest`]). None where it is acknowledged for no facts --
    /// a finding not held, or the hardware's.
    pub facts: Option<Box<str>>,
    /// Whether a held entry's finding is said alone, holding nothing
    /// ([`Warning::said_alone`]): false for every other finding.
    pub said_alone: bool,
}

impl Warning {
    /// A finding of `entry`, saying `text`: of an entry that is not held, or
    /// of the hardware's, acknowledged for no facts. A held finding of the
    /// configuration names its facts ([`Warning::held`]).
    #[must_use]
    pub fn new(entry: &'static Entry, text: impl Into<String>) -> Self {
        debug_assert!(
            entry.kind != Kind::Held || entry.known == Known::Hardware,
            "{} is held: raised with its facts, by Warning::held",
            entry.id
        );
        Self {
            entry,
            text: text.into(),
            at: None,
            subject: None,
            severity: None,
            facts: None,
            said_alone: false,
        }
    }

    /// A finding of `entry`, a held entry, saying `text` and holding
    /// nothing: said by every command as the entry's finding, acknowledged
    /// by nothing -- an acknowledgement of it is refused -- and stopping no
    /// command ([`Warning::holds`]). Where the entry's own facts hold
    /// elsewhere and not here -- `unbuilt-tpm-staging` holds the build of a
    /// machine its TPM opens, which would stop at every start, and is said
    /// alone for one whose passphrase or hypervisor opens it, which no
    /// installer takes either until 06-setupseals (the coordinator's ruling
    /// of 2026-12-28 on devicekeypassphrase).
    #[must_use]
    pub fn said_alone(entry: &'static Entry, text: impl Into<String>) -> Self {
        debug_assert!(entry.kind == Kind::Held, "{} is not held", entry.id);
        Self {
            entry,
            text: text.into(),
            at: None,
            subject: None,
            severity: None,
            facts: None,
            said_alone: true,
        }
    }

    /// Whether it holds the command until the configuration acknowledges
    /// it: a held entry's finding, but one said alone.
    #[must_use]
    pub fn holds(&self) -> bool {
        self.entry.kind == Kind::Held && !self.said_alone
    }

    /// A held finding of `entry`, raised for `facts` and saying `text`: its
    /// producer names what it is raised for -- the ports, the setting, the
    /// accounts -- in words of its own, apart from what it says, so that
    /// rewording a finding, or a line added above it, lapses no
    /// acknowledgement and a change of the facts lapses every one
    /// ([`Warning::digest`], evening item 3.4 (a)).
    #[must_use]
    pub fn held(entry: &'static Entry, facts: impl Into<String>, text: impl Into<String>) -> Self {
        debug_assert!(entry.kind == Kind::Held, "{} is not held", entry.id);
        Self {
            entry,
            text: text.into(),
            at: None,
            subject: None,
            severity: None,
            facts: Some(facts.into().into_boxed_str()),
            said_alone: false,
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

    /// The same, raised at a line of the file of the project `project`,
    /// which every machine of it answers to: its facts name the project, so
    /// that an acknowledgement copied with a project's file -- an example's
    /// -- into another project answers nothing there, and the finding holds
    /// it again (the coordinator, fix round 1 of keyrefusal, 2026-12-26).
    /// Nothing for a finding with no facts.
    #[must_use]
    pub fn in_the_project(self, project: &str) -> Self {
        Self {
            facts: self
                .facts
                .map(|facts| format!("{facts}; project: {project}").into_boxed_str()),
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

    /// The same, of `severity`: what the risk analysis weighed it as.
    #[must_use]
    pub fn weighed(self, severity: Severity) -> Self {
        Self {
            severity: Some(severity),
            ..self
        }
    }

    /// Its identifier.
    #[must_use]
    pub fn id(&self) -> &'static str {
        self.entry.id
    }

    /// The digest of its facts, where its producer named them
    /// ([`Warning::held`]): the finding named by its parts -- its identifier,
    /// its subject and its facts -- in the one framing every such name takes
    /// ([`atomos_cryptography::digest::framed`], §13), in lower-case
    /// hexadecimal. An acknowledgement of it names the digest and answers
    /// these facts alone
    /// ([`crate::schema::acknowledge::Acknowledgement::lapse`]). None for a
    /// finding acknowledged for no facts: one not held, or the hardware's.
    #[must_use]
    pub fn digest(&self) -> Option<String> {
        let facts = self.facts.as_deref()?;
        Some(atomos_hexadecimal::encode(
            atomos_cryptography::digest::framed(
                FACTS_DOMAIN,
                &[
                    self.id().as_bytes(),
                    self.subject.as_deref().unwrap_or_default().as_bytes(),
                    facts.as_bytes(),
                ],
            ),
        ))
    }

    /// The item of an `acknowledge:` list that answers it, for the reason
    /// `because`, one field a line: its identifier opening the item (`- `),
    /// then its subject where it has one, the digest of its facts where it
    /// has them ([`Warning::digest`]) and the reason, each indented beneath
    /// it. The hardware's finding has no facts: the installer's record keeps
    /// its reason alone, and a digest there is refused. The one text an acknowledgement of a finding is written as: what
    /// the refusal of it says to copy ([`Stopped`]), and what every test that
    /// acknowledges a finding it raised writes -- so that a change of its
    /// facts changes the acknowledgement with them.
    #[must_use]
    pub fn acknowledgement_item(&self, because: &str) -> String {
        let subject = self
            .subject
            .as_ref()
            .map(|subject| format!("  subject: {subject}\n"));
        let digest = self.digest().map(|digest| format!("  digest: {digest}\n"));
        format!(
            "- warning: {}\n{}{}  because: {because}\n",
            self.id(),
            subject.unwrap_or_default(),
            digest.unwrap_or_default()
        )
    }

    /// Whether it is information, said as a note rather than a warning.
    #[must_use]
    pub fn is_information(&self) -> bool {
        self.entry.kind == Kind::Information
    }
}

/// An entry, declared once: its constant, and its line in [`CATALOGUE`]. A
/// held entry names its own impact beside its kind -- `Held(High)` -- and
/// no other entry does ([`Entry::impact`]). Its identifier is a literal, or
/// the constant of a crate the configuration reaches where a program that
/// does not reach it names the entry too: one definition both read
/// (CONTRIBUTING §5d rule 28). An entry a crate beneath the configuration
/// raises by its `&'static Entry` -- a fitness rule of the hardware's,
/// which cannot reach this crate -- is declared in the catalogue's leaf and
/// listed here after the others, `=> beneath: [..];`, led by `=>`, which no
/// entry begins with: one declaration, in this catalogue all the same.
macro_rules! entries {
    (@impact) => { None };
    (@impact $impact:ident) => { Some(Severity::$impact) };
    ($($(#[$doc:meta])* $name:ident = $id:expr, $category:ident, $kind:ident $(($impact:ident))?, $known:ident, $subject:expr, $title:literal;)+ $(=> beneath: [$($beneath:path),+ $(,)?];)?) => {
        $(
            $(#[$doc])*
            pub static $name: Entry = Entry {
                id: $id,
                category: Category::$category,
                kind: Kind::$kind,
                known: Known::$known,
                subject: $subject,
                title: $title,
                impact: entries!(@impact $($impact)?),
                check: None,
                message_id: None,
                logged: None,
            };
        )+

        /// Every entry, in the order of their pages: those declared here,
        /// then those declared beneath.
        pub static CATALOGUE: &[&Entry] = &[$(&$name),+ $($(, &$beneath)+)?];
    };
}

entries! {
    /// `isolation: none` on a network a machine provides: its clients reach
    /// each other unfiltered, where atomos's standard keeps them apart
    /// (Q-492, Q-518).
    CLIENTS_NOT_ISOLATED = "clients-not-isolated", Security, Held(Medium), Configuration, Some("network"),
        "A network's clients reach each other unfiltered";
    /// A machine that keeps the clients of wired networks apart (Q-492):
    /// on a wire, they are apart only where the switch keeps its ports
    /// apart, which nothing detects until the wiring is known at run time
    /// (M5.74) -- once per machine, naming every such network (Q-338).
    CLIENTS_ISOLATED_ON_A_WIRE = "clients-isolated-on-a-wire", Security, Operational, Configuration, None,
        "Clients kept apart on a wire depend on the switch";
    /// A machine that serves networks through one socket each (Q-446,
    /// D-20261229-2137-4): their link's control
    /// plane -- who answers DHCP, who advertises a router, whose ARP
    /// answers stand -- is the switch's or access point's beyond the
    /// socket, which atomos does not run; once per machine, naming every
    /// such network (Q-338, Q-617).
    CONTROL_PLANE_AT_THE_SWITCH = "control-plane-at-the-switch", Security, Operational, Configuration, None,
        "A served network's link is guarded by the switch";
    /// The machines of a project are to trust the project's CA root, and
    /// there is none to give them yet (round 15): made by the build of a
    /// machine of the project.
    INSTANCE_ROOT_NOT_MADE = "instance-root-not-made", Security, Operational, Configuration, None,
        "The project's machines are to trust a root that is not made yet";
    /// The project's CA root the project's machines trust ends within
    /// `crate::project::Trust::WARNED_DAYS` days, or has ended
    /// (Q-485: "the CLI warns well before expiry"): every machine's issuing
    /// intermediate ends with it, and no build issues past it.
    CA_ROOT_ENDING = "ca-root-ending", Security, Operational, Configuration, None,
        "The project's CA root ends within two months, or has ended";
    /// A machine's issuing intermediate, as the newest build of it left it
    /// beside the project's keys, ends within
    /// `atomos_pki::authority::LAGGING_WITHIN` days (decision 0392,
    /// REQ-VAULT-366): its NTS and its DNS over TLS stop that day unless
    /// it is built and updated before.
    ISSUING_INTERMEDIATE_ENDING = "issuing-intermediate-ending", Security, Operational, Configuration, None,
        "A machine's issuing intermediate ends within thirty days";
    /// A machine's issuing intermediate, as the newest build of it left it
    /// beside the project's keys, has ended (decision 0392,
    /// REQ-VAULT-366): its NTS and its DNS over TLS stopped, and the
    /// machines behind it are answered no name over TLS until it is built
    /// and updated -- the stronger finding of `issuing-intermediate-ending`.
    ISSUING_INTERMEDIATE_ENDED = "issuing-intermediate-ended", Security, Operational, Configuration, None,
        "A machine's issuing intermediate has ended";
    /// An entry of a project's vault no machine of the project refers to
    /// (round 15): the vault's contents, not the configuration.
    VAULT_ENTRY_UNUSED = "vault-entry-unused", Security, Operational, Configuration, None,
        "The project's vault holds an entry no machine refers to";
    /// `/dev/zfs` left open to every account on a machine whose backup's
    /// accounts act on its pools through it (attack-r35-1, roadmap M19.76):
    /// what atomos builds, not what the configuration describes, until
    /// those accounts act through a service of root's (00-backupzfsright)
    /// -- recorded and shown, never acknowledged.
    ZFS_DEVICE_OPEN = "zfs-device-open", Security, Operational, Configuration, None,
        "ZFS's device stays open to every account where the backup acts on the pools";
    /// An administrator of the project is none of its organisation's staff
    /// (decision 0096): a contractor or a service provider, whose leaving
    /// nothing of the organisation's own records.
    EXTERNAL_ADMINISTRATOR = "external-administrator", Security, Held(High), Configuration, Some("administrator"),
        "An administrator is none of the organisation's staff";
    /// A limit of the velocity brake raised above atomos's default
    /// (decision 0097): a stolen key does that much more before any
    /// machine stops it.
    BRAKE_RAISED = "brake-raised", Security, Held(Medium), Configuration, Some("limit, by its field and window -- `brake.deletions per hour`"),
        "A limit of the velocity brake is raised above atomos's default";
    /// A minimum length of a person's password below the standard's 15
    /// (decision 0270): right only where every login also asks a second
    /// factor.
    PASSWORDS_BELOW_STANDARD = "passwords-below-standard", Security, Held(Medium), Configuration, None,
        "A person's password may be shorter than the standard's fifteen characters";
    /// The project's Management Plane on a machine the internet reaches or
    /// that serves networks to others, where another single machine of the
    /// project is neither (the perimeter known by facts, never by kinds of
    /// machine: D-20261223-0828; Q-622 lets such a machine carry it,
    /// acknowledged).
    PLANE_ON_THE_PERIMETER = "plane-on-the-perimeter", Security, Held(High), Configuration, None,
        "The Management Plane runs on the perimeter, where another machine could carry it";
    /// Fewer than two persons hold `full` in a large project -- 250 people
    /// or machines or more (D-20261227-1912, its record drafted): nobody else
    /// notices what the one owner does, and nobody else can act when that
    /// owner is away or their key is lost.
    SOLE_OWNER_AT_ORGANISATION_SCALE = "sole-owner-at-organisation-scale", Security, Held(High), Configuration, None,
        "Fewer than two owners administer a large project";
    /// More than four persons hold `full` (D-20261225-0852; CIS Microsoft
    /// 365 Foundations 1.1.3, Microsoft): each owner's key reads every
    /// secret of the project alone (D-20261225-0846), so every one beyond
    /// what continuity needs is one more key whose theft is the whole
    /// administration.
    TOO_MANY_OWNERS = "too-many-owners", Security, Held(Medium), Configuration, None,
        "More than four owners administer the project";
    /// Every administrator in force of a team of three or more holds `full`
    /// (D-20261225-0852: "single rights are recommended"): a hint, never
    /// acknowledged, that those whose work is narrower would do it with a
    /// single right.
    EVERY_ADMINISTRATOR_AN_OWNER = "every-administrator-an-owner", Security, Information, Configuration, None,
        "Every administrator of the project holds `full`";
    /// An entry of the administrator list that no administrator admitted
    /// (D-20261228-0305-4): not in force, its key signing nothing, said so
    /// until an administrator who holds `full` admits it.
    ADMINISTRATOR_NOT_ADMITTED = "administrator-not-admitted", Security, Operational, Configuration, None,
        "An administrator's entry is not admitted and is not in force";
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
        "The recovery key was used, and no owner has confirmed it";
    /// The last print of the emergency sheet of the current recovery key
    /// says another name, domain or root than the project, or is not signed
    /// by an administrator who holds `full` (roadmap M18.28): an
    /// operational event, said as a use of the key is, until a sheet is
    /// printed anew.
    EMERGENCY_SHEET_OUTDATED = "emergency-sheet-outdated", Security, Operational, Configuration, None,
        "The emergency sheet says what the project no longer is";
    /// A grant of the project's admission register names a right, or a
    /// kind of scope, this version of atomos does not know: a later
    /// version wrote it. It gives nothing here, and the rest of the
    /// register is read (decision 0379 item 3 as the coordinator ruled on
    /// finding unknownright-1, 2026-12-29); said once a run by every command
    /// that reads the register.
    REGISTER_RIGHT_UNKNOWN = "register-right-unknown", Security, Operational, Operation, None,
        "The admission register grants a right this version does not know";
    /// A machine's SSH host certificate ends within
    /// `atomos_vault::ssh::RENEWED_DAYS`, or has ended -- or a build no
    /// owner's key opens the vault for ships none (Q-485, decision 0268):
    /// no build an owner's key opens the vault for has issued it again, and
    /// the day it ends, every client that trusts the project's authority
    /// refuses the machine.
    SSH_HOST_CERTIFICATE_ENDING = "ssh-host-certificate-ending", Security, Operational, Configuration, None,
        "A machine's SSH host certificate ends within two months, or it ships none";
    /// A running machine's vault, or its early key, did not open at this
    /// start (Q-499, roadmap M7.34): nothing sealed, a seal refused,
    /// another TPM or Secure Boot state, a credential that does not open
    /// it. Said by the keyring on the machine's console and in its journal
    /// at every start until it opens; the machine runs without the secrets,
    /// and what needs one does not start.
    VAULT_NOT_OPENED = "vault-not-opened", Security, Operational, Operation, None,
        "The machine's vault did not open: it runs without its secrets";
    /// `ssh.users` names root, which logs in by a generated key (Q-178).
    ROOT_OVER_SSH = "root-over-ssh", Security, Held(High), Configuration, None,
        "Root may log in over SSH, by key";
    /// No network reaches the receiver -- `updates.reachable_from: []`, or
    /// none named and none derived: no version reaches the machine but by
    /// somebody at it, a fix of a flaw among them (decision 0098).
    UPDATES_BY_STICK_ALONE = "updates-by-stick-alone", Security, Held(High), Configuration, None,
        "Versions reach the machine by an installer stick alone";
    /// A machine pushed to whose clock nothing it reaches can set (decision
    /// 0207): no authenticated time ever says an entry of the velocity
    /// brake's ledger is past the security evidence's period, so the ESP
    /// keeps every entry without end (decisions 0097 and 0160).
    BRAKE_EVIDENCE_WITHOUT_END = "brake-evidence-without-end", Security, Held(Low), Configuration, None,
        "The velocity brake's evidence is kept without end, as nothing sets the clock";
    /// Something the internet reaches that has no business there: SSH, a
    /// database, a resolver, a clock, DHCP, administration (Q-336).
    REACHED_FROM_THE_INTERNET = "reached-from-the-internet", Security, Held(Critical), Configuration,
        Some("thing the internet reaches -- `ssh`, `updates`, or a service, `service web`"),
        "The internet reaches something that has no business there";
    /// `external: true`: a pool whose members may be on a disk anybody can
    /// take out, carry away, or put a copy in place of (Q-370).
    POOL_ON_EXTERNAL_DISKS = "pool-on-external-disks", Security, Held(Medium), Configuration, Some("pool"),
        "A pool's disks may be ones anybody can take out";
    /// A server the project's machines ask, or a site they serve, named
    /// in `cryptographic_exceptions` for an older key exchange or TLS 1.2
    /// (decision 0066 as amended, D-20261227-2253-12, Q-412): what is sent
    /// over it can be read once a quantum computer breaks the classical
    /// curve, by whoever recorded it.
    OLDER_CRYPTOGRAPHY_EXCEPTED = "older-cryptography-excepted", Security, Held(Medium), Configuration, Some("server or site, by its name -- `s3.storage.example.net`"),
        "A server or a site is let in without a post-quantum key exchange";
    /// `dns.dnssec: false`: answers passed on unchecked (Q-151, Q-220).
    DNS_WITHOUT_DNSSEC = "dns-without-dnssec", Security, Held(Low), Configuration, None,
        "Names are passed on without their signatures checked";
    /// `dns.tls_name: none`: the resolvers upstream asked in the clear, on
    /// port 53, where anybody on the way reads and changes every question
    /// and answer (M3.55, Q-518).
    DNS_IN_THE_CLEAR = "dns-in-the-clear", Security, Held(Medium), Configuration, None,
        "The resolvers upstream are asked in the clear";
    /// `networks.pppoe.authentication: pap`: PAP admitted beside CHAP, so
    /// that the session sends its password in the clear to whoever answers
    /// the line's discovery first, where the concentrator insists on PAP
    /// (A-7, Q-547's answer) -- once for the network.
    PPPOE_PASSWORD_IN_THE_CLEAR = atomos_network_plan::PAP_ACKNOWLEDGEMENT, Security, Held(Medium), Configuration, Some("network"),
        "A PPPoE session may send its password in the clear";
    /// A free feed of the catalogue the project's `threats` leaves out where
    /// a machine of it would take it -- or `threats: []` -- so that the
    /// resolver refuses, or the firewall drops, less than it could (Q-496,
    /// Q-518, decision 0100).
    THREAT_FEED_LEFT_OUT = "threat-feed-left-out", Security, Held(Low), Configuration, None,
        "A free threat feed is left out of the project's threats";
    /// The project's security receiver (`telemetry.security`), which keeps
    /// the security events it is sent by its own rules: the project's
    /// `retention` does not reach it, and what it keeps may outlive the
    /// period of their class (decisions 0160 and 0356).
    RECEIVER_OUTSIDE_RETENTION = "receiver-outside-retention", Security, Held(Low), Configuration, None,
        "The security receiver keeps what it is sent beyond the project's retention";
    /// What the machine's services keep that protects somebody -- Kea's
    /// leases, the DNS threat feeds' zones -- in memory, on a machine with
    /// no pool, and lost at every start (decision 0094).
    STATE_IN_MEMORY = "state-in-memory", Security, Held(Low), Configuration, None,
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
    /// A mirror of Debian's archive the build machine names, whose newest
    /// release file is older than a week: one that stopped following holds
    /// back what is not a security update past the owner's bound of a week
    /// (D-20261221-0750, decision 0357).
    MIRROR_BEHIND = "mirror-behind", Security, Operational, Operation, None,
        "The mirror of Debian's archive the build machine names is more than a week behind";
    /// The raced mirror of Debian's archive gave a release file the build
    /// did not take -- another suite's, one older than this machine or the
    /// lock list hold it to -- or none, and Debian's network was asked in
    /// its place (decision 0357).
    MIRROR_PASSED_OVER = "mirror-passed-over", Security, Operational, Operation, None,
        "A mirror of Debian's archive gave an answer the build did not take";
    /// A file beside a configuration under a name the editor writes that
    /// it did not write for the running user -- its seal does not open
    /// under their journal key, or it is no regular file of theirs -- left
    /// as it is and never honoured: a project's directory comes from a
    /// repository (decision 0101).
    WRITE_FOREIGN = "write-foreign", Security, Operational, Configuration, None,
        "A file under a name atomos writes was not written by atomos for this user";
    /// A pool of one disk where the risk analysis requires a pool's
    /// redundancy -- a machine others depend on, a database on it (Q-337,
    /// the owner's rule of 2026-12-20; zfs-tuning §10.4): a checksum error
    /// found and not repaired, and the machine down with its one disk.
    POOL_WITHOUT_INTEGRITY = "pool-without-integrity", Reliability, Held(High), Configuration, Some("pool"),
        "A pool finds its checksum errors and does not repair them";
    /// A pool written to survive fewer of its disks than the table says
    /// (Q-509, decision 0100): every such `survives` held, weighed by why the
    /// risk analysis would require it redundant.
    POOL_REDUNDANCY_LOWERED = "pool-redundancy-lowered", Reliability, Held(High), Configuration, Some("pool"),
        "A pool survives fewer failed disks than the standard";
    /// A pool written to keep less of itself free than the standard
    /// (Q-509): every written `headroom` held.
    POOL_HEADROOM_LOWERED = "pool-headroom-lowered", Reliability, Held(Medium), Configuration, Some("pool"),
        "A pool keeps a written share of itself free, not its medium's";
    /// A dataset's `zfs` block that keeps only some of its metadata twice
    /// (zfs-tuning §10.3).
    DATASET_METADATA_LESS_REDUNDANT = "dataset-metadata-less-redundant", Reliability, Held(Low), Configuration, Some("dataset, as ZFS names it -- `data/odd`"),
        "A dataset keeps only some of its metadata twice";
    /// A machine that keeps data on a pool, and no hub of its site backs it
    /// up (Q-454): what a lost disk, a theft or a mistake takes is gone.
    DATA_WITHOUT_BACKUP = "data-without-backup", Reliability, Held(High), Configuration, None,
        "The machine keeps data, and nothing backs it up";
    /// A pool that holds its site's backups, the one copy of them (Q-454):
    /// a second, at another site, is not built yet (3-2-1).
    BACKUPS_HELD_ONCE = "backups-held-once", Reliability, Held(Medium), Configuration, None,
        "The site's backups are held in one copy, here";
    /// A workload that keeps its state on a local volume and runs once
    /// (the owner's runtime-data rule, 2026-12-18; F2, 2026-12-20): no copy
    /// of it carries on while its machine is down or maintained.
    LOCAL_STATE = "local-state", Reliability, Held(Medium), Configuration, Some("workload"),
        "A workload keeps its state on a local volume and runs once";
    /// A workload that migrates its database itself when it starts
    /// (DAS-1401, DAS-1404): its pods act as the database's owner, and the
    /// separation of the migrator from the runtime is given up for it.
    DATABASE_MIGRATES_AT_START = "database-migrates-at-start", Security, Held(Medium), Configuration, Some("workload"),
        "A workload migrates its database itself, as the database's owner";
    /// A database an outside system reaches with a password, SCRAM inside
    /// TLS, rather than a certificate (DAS-206).
    DATABASE_PASSWORD = "database-password", Security, Held(Medium), Configuration, Some("database"),
        "A database takes a password from an outside system";
    /// A workload's variable that holds a secret's value itself (`secret:
    /// vault:<entry>`, research `platform-services.md` §6.3): inherited by
    /// every child process, readable in `/proc/<pid>/environ` by the same
    /// user, printed by many frameworks' error pages -- where a file of it
    /// would do (roadmap M5.37).
    SECRET_IN_ENVIRONMENT = "secret-in-environment", Security, Held(Medium), Configuration, Some("workload"),
        "A workload's variable holds a secret's value";
    /// A workload's secret under a variable's name its web framework puts
    /// into the pages it serves, by design (`VITE_`, `NEXT_PUBLIC_`, ...;
    /// `projectsecrets` §2.2).
    SECRET_IN_PUBLIC_VARIABLE = "secret-in-public-variable", Security, Held(High), Configuration, Some("workload"),
        "A workload's secret goes under a name its framework makes public";
    /// A key-value store, a bucket or a volume written out of the backup
    /// (`backed_up: false`): what it holds is gone with its disks.
    NOT_BACKED_UP = "not-backed-up", Reliability, Held(High), Configuration, Some("entry"),
        "An entry that keeps data is written out of the backup";
    /// A workload's metrics read on the port people reach it on past its
    /// login (`forward_auth`): the collector reaches the whole application
    /// there, past the login that guards it (decision 0278 section 1).
    METRICS_BYPASSES_LOGIN = "metrics-bypasses-login", Security, Held(High), Configuration, Some("workload"),
        "A workload's metrics are read past its login";
    /// A workload whose metrics' endpoint asks for a bearer token (RFC
    /// 6750): a credential the collector presents across the network,
    /// where the rulebook asks for a certificate (Q-264).
    METRICS_BEARER_TOKEN = "metrics-bearer-token", Security, Held(Medium), Configuration, Some("workload"),
        "A workload's metrics are read with a bearer token";
    /// A workload's scrape keeps more series than the standard 20,000
    /// (decision 0278 section 5): the room is the plane's.
    METRICS_SERIES_LIMIT_RAISED = "metrics-series-limit-raised", Reliability, Held(Low), Configuration, Some("workload"),
        "A workload may keep more series than the standard";
    /// A service of the project's own that no test of the project's asks
    /// anything of beyond what atomos derives, on a machine the risk
    /// analysis rates elevated or above (decision 0277 §9, the owner's F5
    /// (a), roadmap M3.162): what it answers is shown by nothing -- once
    /// for each service.
    APPLICATION_WITHOUT_TESTS = "application-without-tests", Reliability, Held(Medium), Configuration, Some("service"),
        "An application of the project's own has no test of its behaviour";
    /// A person's own file of `tmpfiles.d`, or a service of theirs, that
    /// sets the state of a place that outlives a start again at every start
    /// (D-20261226-1659, D-20261226-1701): atomos refuses it of everything
    /// but a person's own (`atomos_engine::audit`), and says it of theirs,
    /// once for each file or unit.
    STATE_SET_AGAIN_AT_START = "state-set-again-at-start", Reliability, Held(Low), Tree, Some("file"),
        "A person's own file or service sets a persistent place's state at every start";
    /// A machine whose TPM opens its vault, in a project with no recovery
    /// key (decision 0258 as amended 2026-12-24, the coordinator's ruling
    /// Q3; roadmap M8.48): the unlock key atomos Setup makes for it is
    /// escrowed to nobody, and a new mainboard or a cleared TPM takes every
    /// key derived from it -- its encrypted pools' among them -- for good.
    UNLOCK_KEY_WITHOUT_ESCROW = "unlock-key-without-escrow", Reliability, Held(High), Configuration, None,
        "The machine's unlock key is escrowed nowhere: its TPM alone holds it";
    /// A place -- a room, or a site's machines that name no room -- whose
    /// machines others depend on draw from one power feed, stated or
    /// assumed (Q-613, roadmap M4.95): one finding for the place, naming
    /// each, where the risk analysis finds it in proportion
    /// ([`crate::single_points`]).
    SINGLE_POWER_FEED = "single-power-feed", Reliability, Held(Medium), Configuration,
        Some("place -- a site, `site berlin`, or a room of one, `room berlin/server-room`"),
        "Machines others depend on draw from one power feed";
    /// A place whose machines others depend on reach their networks through
    /// one switch each -- a socket that is no bond, or a bond that states
    /// no second switch (Q-613, roadmap M4.95): one finding for the place,
    /// naming each machine and why, where the risk analysis finds it in
    /// proportion ([`crate::single_points`]).
    SINGLE_SWITCH = "single-switch", Reliability, Held(Medium), Configuration,
        Some("place -- a site, `site berlin`, or a room of one, `room berlin/server-room`"),
        "Machines others depend on reach their networks through one switch";
    /// An acknowledgement that answers no finding: a reason that answers
    /// nothing would silence the finding unread the day it is raised again.
    ACKNOWLEDGED_BUT_NOT_RAISED = "acknowledged-but-not-raised", Sense, Refused, Configuration, None,
        "A finding is acknowledged that nothing raises";
    /// A file that does not fit the configuration's schema: no YAML, a key
    /// the block does not take, a value of another shape (decision 0282,
    /// E1).
    SCHEMA_MISMATCH = "schema-mismatch", Sense, Refused, Configuration, None,
        "A file does not fit the configuration's schema";
    /// A value no declaration of its kind takes, on its own terms (decision
    /// 0282, E1: a refused value): what was expected, what was found and what
    /// to write.
    VALUE_REFUSED = "value-refused", Sense, Refused, Configuration, None,
        "A value is refused on its own terms";
    /// Declarations that are each valid and cannot both hold, every line of
    /// them named (decision 0282, E1).
    CONTRADICTION = "contradiction", Sense, Refused, Configuration, None,
        "Declarations contradict each other";
    /// A choice the configuration has to make and does not write -- or a
    /// required fact, a site's people -- every one of them at once (Q-518,
    /// decision 0282, E1: missing).
    CHOICE_NOT_WRITTEN = "choice-not-written", Sense, Refused, Configuration, None,
        "A choice the configuration has to make is not written";
    /// A held finding no acknowledgement answers -- none names it, or the
    /// one that does has lapsed -- which holds the command (decision 0154).
    FINDING_NOT_ACKNOWLEDGED = "finding-not-acknowledged", Sense, Refused, Configuration, None,
        "A held finding is not acknowledged";
    /// Another machine's file of the project is refused, and the machine a
    /// command is about is told nothing it says (archreview-r82 R82-12,
    /// R89-5): the refusal said whole, the command going on
    /// ([`crate::project::told`]).
    ANOTHER_MACHINE_REFUSED = "another-machine-refused", Sense, Operational, Configuration, None,
        "Another machine's file is refused, and tells this one nothing";
    /// `location.lookup: google` on a machine with a desktop session: the
    /// Geolocation API's terms allow its positions to be shown on Google's
    /// maps alone, and a desktop's applications show them on any (decision
    /// 0201, the owner's P-1).
    LOCATION_ON_GOOGLE_MAPS_ONLY = "location-on-google-maps-only", Sense, Held(Low), Configuration, None,
        "Google's terms allow the positions it finds on Google's maps alone";
    /// An emergency contact whose duty reads like a person's name -- two or
    /// three words, each a capital and small letters (Q-504): a contact is
    /// written by the duty it holds, and the project's history holds no
    /// person's name (Q-489) -- once for each duty.
    CONTACT_NAMED_LIKE_A_PERSON = "contact-named-like-a-person", Sense, Held(Low), Configuration, Some("emergency contact, by its duty or mail address"),
        "An emergency contact reads like a person's name";
    /// A test of the project's that asks exactly what a claim atomos derives
    /// asks (Q-566: every property tested once; decision 0277 §9): a
    /// repetition, with no bearing on security, reliability or correctness.
    TEST_REPEATS_A_CLAIM = "test-repeats-a-claim", Sense, Information, Configuration, None,
        "A test asks exactly what a claim atomos derives asks";
    /// A consumer that reads a kind of data further back than its class's
    /// period keeps it (decision 0160): it would read what is no longer
    /// there, or keep it past what the project agreed.
    RETENTION_OUTLIVED = "retention-outlived", Sense, Refused, Configuration, None,
        "A consumer reads data further back than its class keeps it";
    /// The workload's units declare more tasks than the workload's bound
    /// holds at the image's least memory (decision 0152 §4): each unit's
    /// `TasksMax=`, times the instances a socket of its starts, summed --
    /// a unit that declares none shares what is left, and is not counted.
    WORKLOAD_TASKS_BEYOND_ITS_BOUND = "workload-tasks-beyond-its-bound", Sense, Refused, Tree, None,
        "The workload's units declare more tasks than its bound holds";
    /// A unit whose `TasksMax=` is below the tasks its start holds before
    /// its program runs (decision 0152 §4): systemd's executor and the
    /// helpers it forks beside itself while it sets the unit up -- a start
    /// that fails at every attempt, before its program runs.
    UNIT_TASKS_BELOW_ITS_START = "unit-tasks-below-its-start", Sense, Refused, Tree, None,
        "A unit's task ceiling is below what its start holds";
    /// What the person adds takes an object atomos holds over by a written
    /// precedence or an explicit stand-down -- `replaces_atomos` over a
    /// file a module of atomos writes -- or atomos's claim takes effect over
    /// the person's (decision 0276 point 6, CD-F1 (a), CD-F5 (b), CD-F8
    /// (a); roadmap M3.169): atomos's component stands down there, or the
    /// addition does, and what was expected of it no longer holds. Never on
    /// the locked core, where it is a contradiction. Once for each root
    /// cause, its facts both holders and every object they meet at; known
    /// by the build, whose tree shows what atomos writes.
    CONFLICT_DISPLACEMENT = "conflict-displacement", Security, Held(Medium), Tree,
        Some("object the addition claims, in decision 0275's spelling -- `path:/etc/issue`, `listen:inet:host:udp/53:[::]`, `unit:`, `dbus:`, `control:`"),
        "An addition and atomos's component meet, and one takes effect over the other";
    /// What an addition takes where it runs is bounded by what it may do,
    /// not derived -- a command whose effect is unread, a program whose
    /// configuration no reader of atomos's reads -- and meets what atomos
    /// holds (decision 0276 point 6): never passed as safe.
    CONFLICT_UNKNOWN = "conflict-unknown", Security, Held(Medium), Tree,
        Some("object the addition claims, in decision 0275's spelling -- `control:clock`"),
        "An addition may take what atomos holds, and what it takes is not known";
    /// An addition would take what atomos holds, and nothing runs or
    /// activates it (decision 0276 point 6, CD-F2 (a)): a note, which
    /// holds nothing.
    CONFLICT_DORMANT = "conflict-dormant", Sense, Information, Tree, None,
        "An addition would take what atomos holds, and nothing starts it";
    /// A dataset's `zfs` block that writes it uncompressed (zfs-tuning
    /// §10.3): it weighs nothing for safety, and is said, as it costs room
    /// and saves no time.
    DATASET_UNCOMPRESSED = "dataset-uncompressed", Sense, Held(Low), Configuration, Some("dataset, as ZFS names it -- `data/odd`"),
        "A dataset is written uncompressed";
    /// A network without `socket:`, whose socket only the installer knows:
    /// about the build run, which was given no machine's settings to bind
    /// it -- the installer's settings, or `--settings`, end it -- never
    /// about what the configuration describes.
    UNBUILT_NETWORK_SOCKETS = "unbuilt-network-sockets", Unbuilt, Operational, Configuration, None,
        "A network without a socket does not come up";
    /// A vault that opens at boot -- by the TPM, a passphrase or the
    /// hypervisor -- opens with the device's own key, which only atomos
    /// Setup makes as it installs the machine (decision 0258,
    /// D-20261224-0120), and Setup does not make it yet (06-setupseals,
    /// M8.30): every installer refuses the machine until it does. Held where
    /// the TPM opens it, which installed any other way would stop at every
    /// start; said alone where a passphrase or the hypervisor opens it
    /// ([`Warning::said_alone`]), which no installer takes either.
    /// 06-setupseals ends both.
    UNBUILT_TPM_STAGING = "unbuilt-tpm-staging", Unbuilt, Held(High), Configuration, None,
        "Nothing makes the device's own vault key but atomos Setup, which does not make it yet";
    /// A machine an administrator pushes versions to with no vault to give
    /// its receiver the key its project made for it, or a class, whose
    /// devices would share that key (decision 0098).
    UNBUILT_RECEIVER = "unbuilt-receiver", Unbuilt, Held(High), Configuration, None,
        "Versions an administrator pushes do not reach the machine yet";
    /// A journal kept on a pool, which nothing seals until atomos's own
    /// sealer is built (Q-439 as amended 2026-12-22, roadmap M4.123).
    UNBUILT_JOURNAL_SEALING = "unbuilt-journal-sealing", Unbuilt, Operational, Configuration, None,
        "The journal is not tamper-evident";
    /// A machine whose image raises the detail of its components (decision
    /// 0352): their programs say what whoever looks for a fault needs, more
    /// of what the machine's people do among it, until the day it expires.
    DIAGNOSTIC_DETAIL_RAISED = "diagnostic-detail-raised", Security, Operational, Configuration, None,
        "The machine says its components' detail at debug";
    /// A machine whose image's raised detail has expired (decision 0352):
    /// the machine says its programs' detail at normal again by itself,
    /// and a build of the file is refused until the block goes or moves on.
    DIAGNOSTIC_DETAIL_PAST_ITS_DATE = "diagnostic-detail-past-its-date", Security, Operational, Configuration, None,
        "The image's raised detail is past the day it expires";
    /// A machine whose image raises `system`'s detail, whose main journal's
    /// largest room no longer holds the security evidence's days beside
    /// the service manager's and the kernel's debug (decision 0352,
    /// measurement 0351 §4).
    DIAGNOSTIC_DETAIL_CROWDS_THE_JOURNAL = "diagnostic-detail-crowds-the-journal", Security, Operational, Configuration, None,
        "Raised detail leaves the journal fewer days than the security evidence's";
    /// A machine of a project that names a telemetry receiver, which does
    /// not ship its journal to it: no vault opened at boot to give the
    /// shipper its certificate, or a class's device (roadmap M7.5), until
    /// the key a machine's TPM makes for itself (M18.10).
    UNBUILT_TELEMETRY = "unbuilt-telemetry", Unbuilt, Held(Low), Configuration, None,
        "The machine does not ship its journal to the project's receiver";
    /// A project's password policy, which no image holds yet: nothing lays
    /// the login daemon or a way to set a person's password (decision
    /// 0270, roadmap M6.29).
    UNBUILT_PASSWORD_POLICY = "unbuilt-password-policy", Unbuilt, Held(Medium), Configuration, None,
        "The project's password policy is not held on the machine yet";
    /// A project's workloads and the entries that keep their data, given to
    /// its cluster as objects while what runs them is not all built: the
    /// images' delivery (roadmap M5.35), each kind of entry's provider, a
    /// cluster where no site writes one.
    UNBUILT_WORKLOADS = "unbuilt-workloads", Unbuilt, Held(Medium), Configuration, None,
        "What runs the project's workloads and their entries is not all there yet";
    /// A native service's `metrics` or `dashboards`, read, checked and
    /// derived into its observation plan, which nothing scrapes or
    /// provisions yet: the plane's stores and Grafana run it (roadmap
    /// M5.168).
    UNBUILT_OBSERVATION = "unbuilt-observation", Unbuilt, Held(Low), Configuration, None,
        "A service's metrics and dashboards are not observed yet";
    /// The project's roles, which nothing holds yet: no Identity assigns
    /// one, and no kind of thing a role permits is built (Q-356, roadmap
    /// M3.34, M6.10, M7.6, M12.2).
    UNBUILT_ROLES = "unbuilt-roles", Unbuilt, Held(Low), Configuration, None,
        "The project's roles give nobody anything yet";
    /// A person's home a dataset of an encrypted pool holds, which stays
    /// root's: the dataset is mounted once the pool has its key, after the
    /// start's rules gave each home to its person, and nothing gives it to
    /// them after (roadmap M6.39) -- their Secret Service fails.
    UNBUILT_ENCRYPTED_HOME = "unbuilt-encrypted-home", Unbuilt, Held(Medium), Configuration, None,
        "A person's home on an encrypted pool stays root's";
    /// The Debian this atomos builds on nears the end of its support, or
    /// passed it (round 15's 3.5, decision 0044).
    DEBIAN_SUPPORT_ENDING = "debian-support-ending", Build, Operational, Operation, None,
        "The Debian this atomos builds on nears the end of its security support";
    /// The image's systemd is older than 263, under which a unit confined
    /// by `ProtectSystem=strict` can still write `/run` -- the host's,
    /// where it shares it -- and `/sys` where it has no `PrivateNetwork=`:
    /// one finding for the one cause, said until the image takes the
    /// line's systemd (roadmap M24.78; the coordinator's ruling of
    /// 2026-12-25 on systemdrecipe's review, decision 1).
    SYSTEMD_WALLS_OPEN = "systemd-walls-open", Security, Operational, Tree, None,
        "The image's systemd leaves /run writable to the services it confines";
    /// A service of a package the project alone adds sends its output or
    /// its errors where no journal reads them: the person's own choice,
    /// told and not refused, as a unit of atomos's or of a package a module
    /// brings is (CONTRIBUTING section 12d, STD-DIAG-04).
    STREAM_PAST_THE_JOURNAL = "stream-past-the-journal", Reliability, Operational, Tree, None,
        "A service of a package the project adds logs past the journal";
    /// The archive's package indexes could not be read.
    INDEXES_UNREAD = "indexes-unread", Build, Operational, Operation, None,
        "The archive's package indexes could not be read";
    /// A timezone the copy of tzdata atomos carries does not have (Q-105):
    /// a newer zone is real, and the image's own zoneinfo decides at the
    /// build.
    ZONE_UNKNOWN_TO_THE_BUNDLED_TZDATA = "zone-unknown-to-the-bundled-tzdata", Sense, Information, Configuration, None,
        "A timezone is not one the bundled tzdata has";
    /// A resolver upstream that did not answer the machine `validate` ran
    /// on: the machine that boots the image is on another network, and its
    /// own claim asks there.
    RESOLVER_SILENT_FROM_HERE = "resolver-silent-from-here", Build, Information, Operation, None,
        "A resolver did not answer the machine the check ran on";
    /// A project with no vault, whose secrets' names `validate` checks
    /// against none: `atomos vault init` makes one.
    NO_VAULT_TO_CHECK_AGAINST = "no-vault-to-check-against", Build, Information, Configuration, None,
        "The secrets' names are checked against no vault";
    /// A check of a reading that builds no image whose place holds the
    /// value of a variable whose command it did not run (R139-7): judged
    /// by the build, which runs it.
    WAITS_FOR_THE_BUILD = "waits-for-the-build", Build, Information, Configuration, None,
        "A check waits for a command's value the build runs";
    /// A directory a killed build left beside the build sandbox, which this
    /// build could not take away: files under subordinate ids, which only
    /// the package path's sandbox removes, where that sandbox cannot run --
    /// under `no_new_privs` (roadmap M24.6). Left where it is, and
    /// the build goes on.
    SANDBOX_LEFTOVER = "sandbox-leftover", Build, Operational, Operation, None,
        "What a killed build left beside the sandbox could not be taken away";
    /// A file of the project's directory nothing the build reads, which a
    /// version of the project leaves out (decision 0375): said by
    /// `validate` of every machine of the project.
    PROJECT_FILE_UNREFERENCED = "project-file-unreferenced", Build, Information, Configuration, None,
        "A file in the project's directory is read by nothing";
    /// Something built was not kept in the cache: the next build makes it
    /// again.
    NOT_KEPT = "not-kept", Build, Information, Operation, None,
        "Something built was not kept in the cache";
    /// A publication pushed and proven its version, and could not take
    /// away a version its store no longer keeps (decision 0098): kept a
    /// while longer, tried again by every later publication.
    NOT_PRUNED = "not-pruned", Build, Information, Operation, None,
        "A version the publication store no longer keeps could not be taken away";
    /// A version the publication store keeps whose record names it and
    /// whose generation does not read -- a record without the package
    /// atomos's release is read from: passed over by the chain and the
    /// prune, and said naming its directory and why (decision 0098).
    VERSION_PASSED_OVER = "version-passed-over", Build, Operational, Operation, None,
        "A version the publication store keeps was passed over: its generation does not read";
    /// Packages of a project's lock that run a script when they are
    /// installed -- npm's `install` scripts, node-gyp's native build --
    /// whose scripts stay off: nothing runs, and a script runs only where
    /// the project's command allows its package by name (decision 0326
    /// point 21, `atomos_engine::ecosystem`).
    INSTALL_SCRIPTS_OFF = "install-scripts-off", Build, Information, Operation, None,
        "Packages of the project's lock have install scripts, which stay off";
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
    /// A component's line that asks for a kernel module the machine keeps
    /// from loading -- an alias, a command in its place, its options --,
    /// left inert: the module stays blocked (the coordinator's ruling on
    /// decision 0276 point 2, 2026-12-29; roadmap M3.164).
    BLOCKED_MODULE_ASKED_FOR = "blocked-module-asked-for", Build, Information, Operation, None,
        "A component asks for a kernel module the machine blocks, which stays blocked";
    /// A directory laying a package's archive made below a symbolic link
    /// that names nothing yet, so that the package's member could be laid:
    /// one no package laid, said with the package, its member and the link
    /// (M3.253).
    DIRECTORY_MADE_FOR_A_LINK = "directory-made-for-a-link", Build, Operational, Operation, None,
        "A directory was made where a package's link names nothing";
    /// A program the build ran in its sandbox left a process running as
    /// it ended -- an agent, a daemon its script started --, which ended
    /// with it (roadmap M15.93, the study's D-17).
    COMMAND_LEFT_A_PROCESS = "command-left-a-process", Build, Operational, Operation, None,
        "A program the build ran left a process running, which ended with it";
    /// A program action left what every machine of the image would share
    /// and none may: a private key, a keystore, an SSH host key, or the
    /// bytes of a secret it was granted, raw, in base64 or in hexadecimal
    /// (decision 0326 points 9 and 14, roadmap M15.95).
    GENERATED_SECRET = "generated-secret", Security, Refused, Tree, None,
        "A program action left a key or a secret's bytes in the tree";
    /// A program action laid a path naming the kernel of the machine the
    /// build ran on: what it built is that machine's, not the image's
    /// (decision 0326 point 14, the study's section 4.2).
    BUILD_HOST_LEAKED = "build-host-leaked", Security, Refused, Tree, None,
        "A program action laid a path naming the build machine's kernel";
    /// A program action laid an activation point or a trust anchor of the
    /// closed list -- a generator, PAM, sudoers, a trust store and the rest
    /// -- that has no typed form: held until acknowledged, path by path
    /// (decision 0326 point 13).
    ACTIVATION_POINT_LAID = "activation-point-laid", Security, Held(High), Tree, Some("path"),
        "A program action laid an activation point or a trust anchor";
    /// A program action laid something where it may not: outside what it
    /// claims, in a typed kind's place and not in its form, an activation
    /// point that has a typed form, what the package step owns, or a
    /// program, library or link leading into a place a booted machine
    /// writes (decision 0326 points 13 and 14, the study's D-30).
    LANDED_OUT_OF_PLACE = "landed-out-of-place", Security, Refused, Tree, None,
        "A program action laid something where it may not land";
    /// A program action left a file owned by an identifier no account or
    /// group of the image has (decision 0326 point 18).
    OWNER_NOT_ALLOCATED = "owner-not-allocated", Security, Refused, Tree, None,
        "A program action left a file whose owner no account is";
    /// A program action laid a cron table or an init script, which atomos
    /// does not run: what it says is never done (decision 0326 point 14).
    CRON_OR_INIT_SCRIPT = "cron-or-init-script", Sense, Held(Low), Tree, Some("path"),
        "A program action laid a cron table or an init script, which never runs";
    /// A file or a directory a program action laid that every account may
    /// write, a directory without its sticky bit (decision 0326 point 14).
    WORLD_WRITABLE_LAID = "world-writable-laid", Security, Held(Medium), Tree, Some("path"),
        "A program action laid a path every account may write";
    /// A link a program action laid that starts, names or masks a unit,
    /// taken back: a service runs only as its module enables it (Q-398,
    /// decision 0326 point 14).
    ENABLEMENT_TAKEN_BACK = "enablement-taken-back", Build, Information, Tree, None,
        "A unit a program action enabled is left as its module decides";
    /// A write of several files -- a project's file and its vault -- that a
    /// crash cut short, finished by this command from its journal (decision
    /// 0101).
    WRITE_FINISHED = "write-finished", Build, Information, Configuration, None,
        "A write of several files that a crash cut short was finished";
    /// The machine a build or `atomos doctor` runs on short of a
    /// requirement of a build that warns -- room in the cache below a first
    /// build's, memory below a cold build's peak, the clock not
    /// synchronised, the archive not answering -- each by its id in the one
    /// requirements table (Q-318, M15.54): what one operation met on the
    /// machine, not the configuration (decision 0154).
    BUILD_MACHINE_SHORT = "build-machine-short", Build, Operational, Operation, None,
        "The machine falls short of what a build needs";
    /// A machine below its image's minimum in one dimension -- memory,
    /// processors, a capability, disks, ports (decision 0099): the
    /// installer and every update refuse it, and `atomos doctor` says each
    /// shortfall.
    BELOW_IMAGE_MINIMUM = "below-image-minimum", Hardware, Refused, Hardware, None,
        "The machine falls short of its image's minimum";
    /// Secure Boot off, or in setup mode: the firmware starts whatever it is
    /// given, and nothing holds the machine to atomos's signed images.
    SECURE_BOOT_NOT_ENFORCED = "secure-boot-not-enforced", Hardware, Refused, Hardware, None,
        "Secure Boot does not hold the machine to signed images";
    /// A disk the settings name that holds anything -- an atomos
    /// installation or anything else atomos recognises -- whose erasure was
    /// not confirmed by the machine's name typed out at the console (roadmap
    /// M8.50): refused, nothing written. Said by atomos Setup, which reaches
    /// no catalogue, by its identifier.
    ERASURE_UNCONFIRMED = atomos_hardware::ERASURE_UNCONFIRMED, Hardware, Refused, Hardware, None,
        "A disk the settings name holds data its erasure was not confirmed for";
    /// A machine with less memory than its image recommends (the owner's
    /// decision of 2026-12-16).
    BELOW_RECOMMENDED_MEMORY = "below-recommended-memory", Hardware, Held(Medium), Hardware, None,
        "The machine has less memory than its image recommends";
    /// A machine with fewer processors than its image recommends.
    BELOW_RECOMMENDED_PROCESSORS = "below-recommended-processors", Hardware, Held(Low), Hardware, None,
        "The machine has fewer processors than its image recommends";
    /// A machine without a capability its image recommends.
    BELOW_RECOMMENDED_CAPABILITIES = "below-recommended-capabilities", Hardware, Held(Medium), Hardware, None,
        "The machine lacks a capability its image recommends";
    /// A machine with fewer or smaller disks than its image recommends.
    BELOW_RECOMMENDED_DISKS = "below-recommended-disks", Hardware, Held(Medium), Hardware, None,
        "The machine has fewer or smaller disks than its image recommends";
    /// A machine with fewer network ports than its image recommends.
    BELOW_RECOMMENDED_PORTS = "below-recommended-ports", Hardware, Held(Low), Hardware, None,
        "The machine has fewer network ports than its image recommends";
    /// A fact of the machine's hardware an image or a rule needed was
    /// there and could not be read, or said what its writer never writes
    /// (decision 0308's `unread`: detected and warned of, never repaired;
    /// D-20261224-0220): judged neither way, and said with its file and
    /// error.
    HARDWARE_UNREAD = "hardware-unread", Hardware, Operational, Hardware, None,
        "A fact of the machine's hardware could not be read";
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
    /// The version a machine runs in the field, by its report, is not kept
    /// whole in its store of versions (roadmap M16.3).
    FIELD_VERSION_NOT_KEPT = "field-version-not-kept", Test, Operational, Operation, None,
        "The version a machine runs in the field is not kept whole here";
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
    /// An urgent vulnerability of a component the finished image holds --
    /// by the owner's one definition, a warning on every machine (decision
    /// 0162, Q-479) -- once for each such vulnerability of each package,
    /// its facts the version held, what mends it and its urgency. Its own
    /// impact is critical, as an urgent finding weighs (the owner's fleet
    /// part 4: "KEV-with-fix first").
    KNOWN_VULNERABILITY = "known-vulnerability", Security, Held(Critical), Image,
        Some("vulnerability, by its identifier, package and version held -- `CVE-2024-6387 openssh 1:9.2p1-2`"),
        "The image holds an urgent known vulnerability";
    /// A package of the finished image at the version it holds, of which
    /// the software-advisory step levels known vulnerabilities, none urgent,
    /// a warning (decision 0162, Q-479): mended by a released version the
    /// image does not hold, or of high weight on this machine by the risk
    /// analysis (Q-338) -- once for the package, one root cause (Q-617), its
    /// facts each vulnerability's. The step weighs it as its most severe
    /// vulnerability's rating on the machine, a producer's weight
    /// [`crate::risk::judged`] keeps; its own impact, high, weighs it where
    /// nothing did.
    VULNERABLE_PACKAGE = "vulnerable-package", Security, Held(High), Image,
        Some("package, by its name and the version held -- `openssh 1:9.2p1-2`"),
        "A package of the image holds known vulnerabilities";
    /// A package of the hand list "against atomos's principles", versioned
    /// with atomos (decision 0162): once for each such package the finished
    /// image holds.
    SOFTWARE_AGAINST_PRINCIPLES = "software-against-principles", Security, Held(Medium), Image, Some("package"),
        "The image holds software that runs against atomos's principles";
    /// Malicious code in the finished image: a component published to
    /// attack whoever builds with it or runs it -- an error no
    /// acknowledgement passes (evening item 4.9, Q9).
    MALICIOUS_COMPONENT = "malicious-component", Security, Refused, Image, None,
        "The image holds malicious code";
    /// The vulnerabilities of the finished image the step levels a hint:
    /// mended by no released version, of little weight on this machine,
    /// or held unimportant by its distribution -- said once for the image,
    /// never acknowledged (Q-479's info).
    VULNERABILITIES_OF_LITTLE_WEIGHT = "vulnerabilities-of-little-weight", Security, Information, Image, None,
        "Vulnerabilities the image holds weigh little on this machine";
    /// An advisory of a component that is no vulnerability: the component
    /// unmaintained, or a notice of its maintainers (decision 0287) -- a
    /// hint, never acknowledged.
    COMPONENT_UNMAINTAINED = "component-unmaintained", Security, Information, Image, None,
        "A component of the image is unmaintained, or its maintainers give notice";
    /// A document a copy's supplier attached (decision 0281, R3) that holds
    /// something of the image from every feed: what it declares the copy
    /// holds and the software-advisory step cannot assess -- a package of
    /// an ecosystem it has no feed for, a component named by no package
    /// URL -- or the document itself, which the image's bill refers to and
    /// the step could not read. Once for each such document: what it alone
    /// would hold at "no verdict" is a finding of its own (R7), and the
    /// image's verdict stays what atomos measured. Its facts the document's
    /// digest and what it leaves unassessed, so that another release of the
    /// document, or another component unassessed, asks again.
    SUPPLIER_DOCUMENT_UNASSESSED = "supplier-document-unassessed", Security, Held(High), Image,
        Some("document, by the copy and where the configuration names it -- `/usr/local/bin/shop vendor/shop.cdx.json`"),
        "A supplier's document holds part of the image from the advisory step";
    /// A run of a scanner of the project's own -- its SARIF log attached to
    /// a copy with `security_documents` (decision 0281, R2 and R7; roadmap
    /// M4.107) -- that leaves results open bearing on security or
    /// correctness, or that may: of a rule tagged neither way, or of none.
    /// Or a run that did not end, which says nothing of what is open. Once
    /// for each run and copy, with its count and its rules (Q-617); what the
    /// log suppresses itself is counted open all the same -- a log raises a
    /// finding and never lowers one. Its facts the log's digest and each
    /// rule's count, so that another run of the scanner asks again.
    SCANNER_RESULTS_OPEN = "scanner-results-open", Security, Held(High), Image,
        Some("run, by the copy, where the configuration names the log, and the tool -- `/usr/local/bin/shop reports/shop.sarif CodeQL`"),
        "A scanner of the project's own leaves results open in a copy";
    /// The same of a run whose open results bear on neither security nor
    /// correctness, as their rules' tags say: information (decision 0154).
    SCANNER_RESULTS_NOTED = "scanner-results-noted", Scan, Information, Image, None,
        "A scanner of the project's own leaves results open that bear on neither security nor correctness";
    /// A browser of the finished image behind its maker's newest release
    /// of the channel it follows (roadmap M4.257, decision 0162): past the
    /// day the one upstream watch's intake had a release it lacks due --
    /// more than a week after it came out, or at once for an urgent
    /// vulnerability of the browser; the milestones it lacks are said and
    /// decide nothing of their own. Once for each browser at the version
    /// held, its facts the version held, the milestone of its maker's
    /// newest and what makes a release due at once. Its own impact is high; the step weighs it critical
    /// where a release is due at once, as an urgent finding weighs.
    BROWSER_BEHIND = "browser-behind", Security, Held(High), Image,
        Some("browser's package, by its name and the version held -- `chromium 156.0.8078.159-1~deb13u1`"),
        "The image's browser is behind its maker's newest release";
    /// A browser of the finished image that lacks only releases the intake
    /// still holds by its week (roadmap M4.257): a hint, never
    /// acknowledged -- the image is as current as the intake keeps it.
    BROWSER_RELEASE_PENDING = "browser-release-pending", Security, Information, Image, None,
        "The image's browser lacks a release the intake takes within its week";
    // The entries the hardware's fitness rules raise, each by its entry
    // (`atomos_hardware::fitness::RULES`).
    => beneath: [
        atomos_catalogue::fitness::PROCESSOR_VULNERABLE,
        atomos_catalogue::fitness::MEMORY_READABLE_AFTER_RESET,
        atomos_catalogue::fitness::GRAPHICS_REFUSED_BY_MEMORY_ENCRYPTION,
    ];
}

/// A finding as a command says it: with the reason the configuration
/// acknowledged it with, where it did, and why an acknowledgement that names
/// it answers it no more, where one lapsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// The finding.
    pub warning: Warning,
    /// The configuration's reason, where an acknowledgement answers it
    /// (Q-225).
    pub because: Option<String>,
    /// Why the acknowledgement that names it answers it no more: its facts
    /// changed, or its last day passed.
    pub lapsed: Option<crate::schema::acknowledge::Lapse>,
}

/// Whether `warning` is raised at a line of the project's file: at a value a
/// machine of a project takes from it ([`crate::project::FromTheProject`]).
#[must_use]
pub fn of_the_project(config: &crate::schema::Config, warning: &Warning) -> bool {
    raised_in_the_project(&config.from_the_project, warning)
}

/// Whether `warning` is raised at a place of the project's file, of a
/// machine that takes `from_the_project` from it: at one of those values,
/// or within one, as [`crate::schema::Config::written_in_the_project`]
/// reads a place.
#[must_use]
pub fn raised_in_the_project(
    from_the_project: &[crate::project::FromTheProject],
    warning: &Warning,
) -> bool {
    warning.at.as_ref().is_some_and(|(field, location)| {
        crate::schema::written_in_the_project(from_the_project, field, *location).is_some()
    })
}

/// Whether `acknowledged` names `warning`: its identifier, and its subject
/// where it has one -- never another subject's finding of the same entry
/// (decision 0154) -- whether or not it has lapsed.
fn answers(acknowledged: &crate::schema::acknowledge::Acknowledgement, warning: &Warning) -> bool {
    acknowledged.names(warning.id(), warning.subject.as_deref())
}

/// The acknowledgement that names `warning`: the machine's own, or --
/// where it is raised at a line of the project's file -- the project's;
/// none for a finding that is not held. The release document says who
/// signed it and until when (decision 0314, REQ-DOCUMENT-23).
#[must_use]
pub fn acknowledgement<'a>(
    config: &'a crate::schema::Config,
    warning: &Warning,
) -> Option<&'a crate::schema::acknowledge::Acknowledgement> {
    if !warning.holds() {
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

/// `acknowledged`, which answers no finding raised: the one way
/// `acknowledged-but-not-raised` is said, by every command that knows.
#[must_use]
pub fn not_raised(acknowledged: &crate::schema::acknowledge::Acknowledgement) -> Warning {
    Warning::new(
        &ACKNOWLEDGED_BUT_NOT_RAISED,
        format!(
            "{} is acknowledged (acknowledge, line {}), and nothing raises it: take the \
             acknowledgement out",
            named(acknowledged),
            acknowledged.warning.defined.line()
        ),
    )
    .at(
        "acknowledge.warning",
        crate::schema::at(&acknowledged.warning),
    )
}

/// `acknowledged`, which names a finding said without holding the build
/// ([`Warning::said_alone`]): `acknowledged-but-not-raised` as well, as it
/// answers nothing, in words of its own.
fn holds_nothing(acknowledged: &crate::schema::acknowledge::Acknowledgement) -> Warning {
    Warning::new(
        &ACKNOWLEDGED_BUT_NOT_RAISED,
        format!(
            "{} is acknowledged (acknowledge, line {}), and here it is said without holding the \
             build, so the acknowledgement answers nothing -- and would silence it unread the \
             day it holds the build again: take the acknowledgement out",
            named(acknowledged),
            acknowledged.warning.defined.line()
        ),
    )
    .at(
        "acknowledge.warning",
        crate::schema::at(&acknowledged.warning),
    )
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
    said_where(config, raised, |id| {
        read.is_some_and(|read| knowable(id, read))
    })
}

/// The findings `raised` by the software-advisory step, each with the
/// reason the machine's file acknowledged it with, if it did, and each
/// acknowledgement of the machine's of a finding only the step knows
/// ([`Known::Image`]) that nothing answered, refused as a finding of its
/// own -- of what the step raises alone, never of the configuration's or
/// the tree's, which `validate` and `build` answer (decision 0162: the step
/// runs again by itself, and reads the configuration only for its
/// acknowledgements and its risk). Refused only where the step held
/// `every` image whole to today's feeds: a run that assessed less, or
/// reproduced an earlier report, cannot say that nothing raises a finding,
/// and keeps the acknowledgement ([`unanswered_of_the_image`] counts them).
#[must_use]
pub fn said_of_the_image(
    config: &crate::schema::Config,
    raised: Vec<Warning>,
    every: bool,
) -> Vec<Said> {
    said_where(config, raised, |id| {
        every && entry(id).is_some_and(|entry| entry.known == Known::Image)
    })
}

/// How many of the machine's acknowledgements of the finished image's
/// findings ([`Known::Image`]) nothing of `raised` answers.
#[must_use]
pub fn unanswered_of_the_image(config: &crate::schema::Config, raised: &[Warning]) -> usize {
    config
        .acknowledge
        .iter()
        .filter(|acknowledged| {
            entry(&acknowledged.warning.value).is_some_and(|entry| entry.known == Known::Image)
                && !raised.iter().any(|warning| answers(acknowledged, warning))
        })
        .count()
}

/// [`said`], each acknowledgement nothing answered refused where `answerable`
/// says the command knows every finding of its identifier.
fn said_where(
    config: &crate::schema::Config,
    raised: Vec<Warning>,
    answerable: impl Fn(&str) -> bool,
) -> Vec<Said> {
    // An acknowledgement answers a finding that holds the build; one of a
    // finding said alone answers nothing, and would silence it unread the
    // day it holds again.
    let unanswered: Vec<Warning> = config
        .acknowledge
        .iter()
        .filter(|acknowledged| {
            !raised
                .iter()
                .any(|warning| warning.holds() && answers(acknowledged, warning))
                && answerable(&acknowledged.warning.value)
        })
        .map(|acknowledged| {
            if raised.iter().any(|warning| answers(acknowledged, warning)) {
                holds_nothing(acknowledged)
            } else {
                not_raised(acknowledged)
            }
        })
        .collect();
    let today = atomos_vault::administrator::Day::today();
    raised
        .into_iter()
        .chain(unanswered)
        .map(|warning| {
            let named = acknowledgement(config, &warning);
            let lapsed = named.and_then(|acknowledged| lapsed(acknowledged, &warning, today));
            Said {
                because: named
                    .filter(|_| lapsed.is_none())
                    .map(|acknowledged| acknowledged.because.value.clone()),
                lapsed,
                warning,
            }
        })
        .collect()
}

/// How many days at the most an acknowledgement of a declared
/// cryptographic exception answers it for: a year, after which the
/// exception is reviewed again or the build refuses it (Q-412).
pub const EXCEPTION_REVIEWED_WITHIN: i64 = 365;

/// Why `acknowledged` answers `warning` no more on `today`, if it does
/// not: as every acknowledgement lapses
/// ([`crate::schema::acknowledge::Acknowledgement::lapse`]), and, for a
/// declared cryptographic exception's, without a last day within
/// [`EXCEPTION_REVIEWED_WITHIN`] days.
fn lapsed(
    acknowledged: &crate::schema::acknowledge::Acknowledgement,
    warning: &Warning,
    today: atomos_vault::administrator::Day,
) -> Option<crate::schema::acknowledge::Lapse> {
    acknowledged
        .lapse(warning.digest().as_deref(), today)
        .or_else(|| {
            (warning.id() == OLDER_CRYPTOGRAPHY_EXCEPTED.id)
                .then(|| acknowledged.reviewed(today, EXCEPTION_REVIEWED_WITHIN))
                .flatten()
        })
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
    let today = atomos_vault::administrator::Day::today();
    let mut answered = std::collections::BTreeSet::new();
    let said = raised
        .into_iter()
        .map(|warning| {
            let named = (warning.entry.kind == Kind::Held)
                .then(|| {
                    acknowledge
                        .iter()
                        .find(|acknowledged| answers(acknowledged, &warning))
                })
                .flatten();
            // Named, it is raised -- whether or not it answers still -- as a
            // machine's acknowledgement is ([`said`]).
            if named.is_some() {
                answered.insert((warning.id(), warning.subject.clone()));
            }
            let lapsed = named.and_then(|acknowledged| lapsed(acknowledged, &warning, today));
            Said {
                because: named
                    .filter(|_| lapsed.is_none())
                    .map(|acknowledged| acknowledged.because.value.clone()),
                lapsed,
                warning,
            }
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
/// `read`: an identifier of no entry is, as nothing raises it anywhere; one
/// of the finished image's is known to the software-advisory step alone,
/// which holds the image to the feeds -- no command before it or after it
/// does ([`Known::Image`]).
fn knowable(id: &str, read: Known) -> bool {
    entry(id).is_none_or(|known| match known.known {
        Known::Image => read == Known::Image,
        before_or_after => before_or_after <= read,
    })
}

/// One entry of the one catalogue, by its identifier: a finding a command
/// raises, of [`CATALOGUE`], or a check a running machine judges itself
/// by, of the runtime part beneath every program
/// (`atomos_catalogue::runtime`, roadmap M7.18) -- one space of
/// identifiers, so that `atomos explain <id>` answers both alike.
#[must_use]
pub fn entry(id: &str) -> Option<&'static Entry> {
    CATALOGUE
        .iter()
        .chain(atomos_catalogue::runtime::entries::ENTRIES)
        .copied()
        .find(|entry| entry.id == id)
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
        "single-administrator",
        "one owner is judged by proportion now, and is a finding only where the project's scale \
         makes it severe: `sole-owner-at-organisation-scale` (decision 0097 as amended \
         2026-12-23)",
    ),
    (
        "databases-in-memory",
        "no machine runs a PostgreSQL of its own any more: PostgreSQL runs only through \
         CloudNativePG in k3s (Q-362, the owner's decision of 2026-12-16)",
    ),
    (
        "proprietary-left-out",
        "no project leaves out what is proprietary any more: every image carries the \
         microcode, firmware and codecs its hardware needs (the owner, 2026-12-29, \
         D-20261229-1147-10; decision 0118 as amended)",
    ),
];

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
    /// Why the acknowledgement that names it answers it no more, where one
    /// lapsed.
    pub lapsed: Option<crate::schema::acknowledge::Lapse>,
}

impl Stopped {
    /// The entry its label names: the refused finding's own, or -- a held
    /// one no acknowledgement answers -- `finding-not-acknowledged`.
    #[must_use]
    pub fn entry(&self) -> &'static Entry {
        if self.warning.entry.kind == Kind::Refused {
            self.warning.entry
        } else {
            &FINDING_NOT_ACKNOWLEDGED
        }
    }
}

impl Stopped {
    /// The diagnostic it is: what it holds, where it is raised, what it
    /// says and weighs, and the acknowledgement that answers it, a block
    /// to copy into the file it names.
    #[must_use]
    pub fn diagnostic(&self) -> crate::diagnostic::Diagnostic {
        let Self {
            path,
            warning,
            in_the_project,
            lapsed,
        } = self;
        let id = warning.id();
        let refused = warning.entry.kind == Kind::Refused;
        // Its label, `error[<id>]`, is the entry's (`Stopped::entry`), said
        // where the command says it.
        let header = if refused {
            format!("{path}: {}", warning.entry.title)
        } else {
            // What it holds: the build, or -- a finding of the finished
            // image, which the software-advisory step raises after the build
            // -- the image (decision 0162).
            let held = if warning.entry.known == Known::Image {
                "the image back"
            } else {
                "the build"
            };
            format!("{path}: warning[{id}] holds {held} until it is acknowledged")
        };
        let mut said = crate::diagnostic::Diagnostic::new(self.entry(), header);
        let (file, its) = if *in_the_project {
            ("the project's file", "the project's file")
        } else {
            (path.as_str(), "the machine's file")
        };
        said.at = Some(match &warning.at {
            Some((field, location)) => format!("{file}, line {}, {field}", location.line),
            None => file.to_owned(),
        });
        said.notes.push(warning.text.clone());
        if refused {
            return said;
        }
        if let Some(severity) = warning.severity {
            said.notes.push(format!(
                "severity: {severity} -- what is at stake on the machine, against its project's \
                 scale"
            ));
        }
        if let Some(lapse) = lapsed {
            said.notes
                .push(format!("its acknowledgement answers it no more: {lapse}"));
        }
        said.notes.push(format!(
            "mend it -- docs/warnings/{id}.md says how -- or acknowledge it in {its}, with why \
             it is right anyway:"
        ));
        let item = warning.acknowledgement_item("<why it is right anyway>");
        let indented: String = item.lines().flat_map(|line| ["  ", line, "\n"]).collect();
        said.block = Some(atomos_output::Verbatim::new(&format!(
            "acknowledge:\n{indented}"
        )));
        said
    }
}

impl fmt::Display for Stopped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.diagnostic().rendered(&|_: &str| None))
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
        Kind::Held => said.warning.holds() && said.because.is_none(),
        Kind::Refused => true,
        Kind::Operational | Kind::Information => false,
    }
}

/// Stop where `said`, the findings of the configuration `config` read from
/// `path`, hold a held finding no acknowledgement answers or a refused one
/// (decision 0154): every finding about the configuration's described
/// desired state stops the command until the configuration acknowledges it
/// with a reason, whatever the risk analysis weighs -- the analysis decides
/// whether a finding exists, never that one stops being a stop. The one
/// exception is a finding said alone ([`Warning::said_alone`]), which the
/// catalogue's entry holds elsewhere and its facts here do not (the
/// coordinator's ruling of 2026-12-28).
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
            let written = warning
                .at
                .as_ref()
                .and_then(|(field, location)| config.written_in_the_project(field, *location));
            let in_the_project = written.is_some();
            if let (Some(written), Some((field, _))) = (written, warning.at.as_mut()) {
                *field = written;
            }
            Stopped {
                path: path.to_owned(),
                in_the_project,
                lapsed: said.lapsed.clone(),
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
pub fn acknowledged(
    path: &str,
    config: &crate::expectations::Claimed,
) -> Result<(), crate::error::Error> {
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

/// Every finding the configuration raises by itself: its caveats, what it
/// says that nothing builds yet -- what `validate` and `build` hold it to
/// before anything is built -- and what its own tests leave: the
/// information that one repeats a derived claim, and an application of its
/// own no test asks ([`crate::coverage::findings`]), read off the
/// configuration's one derivation of its claims; and the conflicts between
/// what it adds and what atomos holds
/// ([`crate::conflicts::of_the_configuration`]); each raised at a line of
/// the project's file with the project named among its facts
/// ([`Warning::in_the_project`]).
#[must_use]
pub fn of_the_configuration(config: &crate::expectations::Claimed) -> Vec<Warning> {
    crate::risk::judged(
        config,
        crate::caveats::derive(config)
            .into_iter()
            .chain(
                crate::unbuilt::derive(config)
                    .iter()
                    .map(|unbuilt| of_its_project(config, unbuilt.warning())),
            )
            .chain(crate::coverage::findings(config))
            .chain(crate::observation::of_services(config))
            .chain(crate::conflicts::of_the_configuration(config))
            .chain(crate::schema::diagnostics::raised(config))
            .chain(crate::schema::diagnostics::crowds_the_journal(config))
            .chain(crate::schema::diagnostics::past_its_date(
                config,
                atomos_vault::administrator::Day::of(std::time::SystemTime::now()),
            ))
            .collect(),
    )
}

/// `warning` as `config` raises it: where it is raised at a line of the
/// project's file ([`of_the_project`]), with the project named among its
/// facts ([`Warning::in_the_project`]) -- what every producer of a machine's
/// findings hands on.
#[must_use]
pub fn of_its_project(config: &crate::schema::Config, warning: Warning) -> Warning {
    if of_the_project(config, &warning) {
        warning.in_the_project(&config.project)
    } else {
        warning
    }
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

    /// Verifies: REQ-OBSERVE-369. Technique: exhaustive. Oracle:
    /// specification.
    #[test]
    fn the_runtime_entries_are_of_the_one_catalogue_and_its_one_space_of_identifiers() {
        // Every runtime entry is found by the one lookup, and no identifier
        // names both a finding a command raises and a check a running
        // machine judges (roadmap M7.18; decision 0042's one catalogue).
        for one in atomos_catalogue::runtime::entries::ENTRIES {
            assert_eq!(entry(one.id), Some(*one));
            assert!(
                CATALOGUE.iter().all(|built| built.id != one.id),
                "{:?} twice",
                one.id
            );
        }
        // Nor does a foreign entry, systemd's message read by its entry,
        // take an identifier of the findings' or the checks' (decision 0256
        // as amended 2026-12-29).
        for foreign in atomos_catalogue::journal::systemd::ENTRIES {
            assert_eq!(entry(foreign.id), None, "{:?} twice", foreign.id);
        }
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

    /// Error guessing (CONTRIBUTING §6a: a rendering never says less than
    /// it was asked without failing): a stop written to a writer that
    /// takes `accepted` writes and refuses the next fails, whichever write
    /// that is -- its severity's and its lapse's lines among them -- and
    /// one that takes every write gets the whole rendering.
    #[test]
    fn a_stop_fails_where_what_it_is_written_to_fails_at_any_of_its_lines() {
        use std::fmt::Write as _;

        use super::{CLIENTS_NOT_ISOLATED, Severity, Stopped, Warning};
        use crate::schema::acknowledge::Lapse;

        /// Takes `left` writes, and refuses every one after.
        struct Taking {
            left: usize,
            taken: String,
        }
        impl std::fmt::Write for Taking {
            fn write_str(&mut self, text: &str) -> std::fmt::Result {
                if self.left == 0 {
                    return Err(std::fmt::Error);
                }
                self.left -= 1;
                self.taken.push_str(text);
                Ok(())
            }
        }
        let stopped = Stopped {
            path: "gw.atomos.yaml".to_owned(),
            warning: Warning::held(
                &CLIENTS_NOT_ISOLATED,
                "networks.isolation: none",
                "the clients reach each other unfiltered",
            )
            .of("lan")
            .weighed(Severity::High),
            in_the_project: false,
            lapsed: Some(Lapse::Expired {
                on: "2026-01-31".parse().expect("a day"),
            }),
        };
        let whole = stopped.to_string();
        assert!(
            whole.contains("\n  = severity: high -- ")
                && whole.contains(
                    "\n  = its acknowledgement answers it no more: it expired on 2026-01-31"
                ),
            "{whole}"
        );
        let mut accepted = 0;
        loop {
            let mut taking = Taking {
                left: accepted,
                taken: String::new(),
            };
            if write!(taking, "{stopped}").is_ok() {
                assert_eq!(taking.taken, whole);
                break;
            }
            assert!(whole.starts_with(&taking.taken), "{accepted}");
            accepted += 1;
        }
        assert!(
            accepted > 10,
            "every line is a write of its own: {accepted}"
        );
        // A finding the risk analysis does not weigh -- the hardware's, the
        // installer's -- is said with what it says and how to answer it.
        let unweighed = Stopped {
            path: "gw.atomos.yaml".to_owned(),
            warning: Warning::new(&super::BELOW_RECOMMENDED_MEMORY, "4 GiB, and 8 recommended"),
            in_the_project: false,
            lapsed: None,
        };
        assert_eq!(
            unweighed.to_string(),
            "gw.atomos.yaml: warning[below-recommended-memory] holds the build until it is \
             acknowledged\n --> gw.atomos.yaml\n  = 4 GiB, and 8 recommended\n  = mend it -- \
             docs/warnings/below-recommended-memory.md says how -- or acknowledge it in the \
             machine's file, with why it is right anyway:\n      acknowledge:\n        - \
             warning: below-recommended-memory\n          because: <why it is right anyway>"
        );
        assert_eq!(unweighed.entry().id, "finding-not-acknowledged");
        let refused = Stopped {
            warning: Warning::new(&super::ACKNOWLEDGED_BUT_NOT_RAISED, "nothing raises it"),
            ..unweighed
        };
        assert_eq!(refused.entry().id, "acknowledged-but-not-raised");
        // A finding of the finished image holds the image back, never the
        // build, which the step runs after (decision 0162).
        let of_the_image = Stopped {
            warning: Warning::held(&super::VULNERABLE_PACKAGE, "openssh 1:9.2p1-2", "CVE-1")
                .of("openssh 1:9.2p1-2"),
            ..refused
        };
        assert!(
            of_the_image.to_string().starts_with(
                "gw.atomos.yaml: warning[vulnerable-package] holds the image back until it is \
                 acknowledged\n"
            ),
            "{of_the_image}"
        );
    }

    /// Partition of the facts a digest binds (evening item 3.4 (a), the
    /// review's finding 3): its identifier, its subject and the facts its
    /// producer names -- a change of any is another digest -- in SHA-256's 64
    /// lower-case hexadecimal digits; what it says, where it was raised and
    /// how severe it is are no facts of it. A finding acknowledged for no
    /// facts has none.
    #[test]
    fn a_finding_s_digest_binds_its_identifier_subject_and_facts() {
        use super::{BELOW_RECOMMENDED_MEMORY, POOL_ON_EXTERNAL_DISKS, Severity, Warning};
        let held = |facts: &str, text: &str| {
            Warning::held(&POOL_ON_EXTERNAL_DISKS, facts, text).of("data")
        };
        let one = held("pools.external: true", "data may be taken out");
        let digest = one.digest().expect("a held finding's");
        // The framed digest (`digest::framed`, domain "atomos finding facts") of
        // "pool-on-external-disks", "data", "pools.external: true", as an independent
        // implementation (Python's hashlib over the length-prefixed fields) computes it.
        assert_eq!(
            digest,
            "f1cd8b0d49e8e0028fb7c5aa9e7e1b96b3cb146725bf2a121545015b3253f896"
        );
        assert_ne!(one.clone().of("backup").digest(), Some(digest.clone()));
        assert_ne!(
            held("pools.external: false", "data may be taken out").digest(),
            Some(digest.clone())
        );
        // Reworded, weighed, or raised at another line: the same facts.
        assert_eq!(
            held("pools.external: true", "other words, line 268").digest(),
            Some(digest.clone())
        );
        assert_eq!(
            one.clone().weighed(Severity::High).digest(),
            Some(digest.clone())
        );
        assert_eq!(
            one.at(
                "pools.external",
                crate::error::Location { line: 4, column: 3 }
            )
            .digest(),
            Some(digest)
        );
        assert_eq!(
            Warning::new(&BELOW_RECOMMENDED_MEMORY, "4 GiB, and 8 recommended").digest(),
            None
        );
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
