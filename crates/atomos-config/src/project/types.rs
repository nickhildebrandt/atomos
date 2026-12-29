// SPDX-License-Identifier: Apache-2.0

//! The project file's types and their reading: the project file,
//! `atomos.project.yaml` -- its sites, its networks, its machines' entries --
//! and a machine's own file, each read into its type, with the questions a
//! read project answers of itself (a machine's site, an administrator's
//! appointment).

use std::collections::BTreeSet;
use std::fmt;

use atomos_yaml::Spanned;
use serde::Deserialize;
use serde::de::{self, Deserializer};

use super::{EmergencyContact, HostKey, Link, Membership, cluster, pair, refused};
use crate::error::Error;
use crate::schema::acknowledge::Acknowledgement;
use crate::schema::at;
use crate::schema::networks::{Internet, Isolation, Pppoe, Role, Wifi};
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};
use crate::schema::variables::Variable;
use crate::substitution::Scope;

/// The project file's name, one in a project's directory.
pub const FILE: &str = "atomos.project.yaml";

/// What each device of a class adds to the class's name to make its host
/// name (Q-273): a dash, and eight digits that `atomos-init` fills from the
/// device's machine ID at every boot.
pub const DEVICE: &str = "-????????";

/// The project file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    /// The project's name.
    pub name: Spanned<String>,
    /// For a human reader.
    #[serde(default)]
    pub description: Option<Spanned<String>>,
    /// The organisation the project is of, as it names itself: the release
    /// document's first line (Q-504).
    #[serde(default)]
    pub organisation: Option<Spanned<String>>,
    /// The project's title for a human reader: the release document's title
    /// (Q-504).
    #[serde(default)]
    pub title: Option<Spanned<String>>,
    /// The organisation's language, a BCP 47 tag (RFC 5646): the language of
    /// the release document's first page (Q-504).
    #[serde(default)]
    pub language: Option<Spanned<String>>,
    /// Whom to reach in an emergency, each by the duty they hold, never by a
    /// person's name (Q-504, Q-489): optional.
    #[serde(default)]
    pub emergency_contacts: Vec<EmergencyContact>,
    /// Values looked up before the file is read: each `${name}` in this file
    /// and in every machine's file of the project (decision 0282, T4).
    #[serde(default)]
    pub variables: Vec<Spanned<Variable>>,
    /// The names of the variables this file uses: its own, each of which
    /// is used here or in an image file ([`assemble_every`](super::assemble_every)).
    #[serde(skip)]
    pub used: BTreeSet<String>,
    /// The one name the instance answers to, inside and out.
    #[serde(default)]
    pub domain: Option<Spanned<String>>,
    /// The places the machines are, each with its timezone: a choice,
    /// one site at least (Q-518) -- a cloud project's says `UTC`.
    #[serde(default)]
    pub sites: Vec<Site>,
    /// Every network, once.
    #[serde(default)]
    pub networks: Vec<ProjectNetwork>,
    /// Every machine: its name, file, site and how many there are.
    pub machines: Vec<Entry>,
    /// The machine the project's atomos Management Plane runs on, whole: a
    /// single machine of `machines`, or one member of a router pair, by its
    /// name -- written in a managed project, and making one of a project that
    /// writes it (Q-511, Q-621, Q-622; [`super::plane`]).
    #[serde(default)]
    pub plane: Option<Spanned<String>>,
    /// What the project knows it is warned of: each a warning raised at a
    /// line of this file, for any of its machines -- what a machine's own
    /// lines raise is acknowledged in its file.
    #[serde(default)]
    pub acknowledge: Vec<Acknowledgement>,
    /// Tests of its machines, each saying which with `on` (round 15).
    #[serde(default)]
    pub tests: Vec<crate::schema::operator_tests::Test>,
    /// `WireGuard` between two sites' machines, each declared once (round
    /// 15, Q-274).
    #[serde(default)]
    pub links: Vec<Link>,
    /// How often the project's machines are backed up, and how long their
    /// hub keeps a backup (Q-454): choices, written where a pool of the
    /// project holds backups (Q-518).
    #[serde(default)]
    pub backup: Option<Spanned<crate::schema::backup::Settings>>,
    /// The project's administrators, each with their key: the one list of
    /// who is one (decision 0057).
    #[serde(default)]
    pub administrators: Vec<crate::schema::administrators::Administrator>,
    /// The project's one recovery key (Q-384): its public half, who vouched
    /// for it, and every use of it.
    #[serde(default)]
    pub recovery: Option<crate::schema::recovery::Recovery>,
    /// Each single machine's SSH host key, as an administrator vouched for
    /// it: what the project's SSH host authority certifies (decision 0268).
    #[serde(default)]
    pub host_keys: Vec<HostKey>,
    /// The SSH host keys the project revoked: every machine and every
    /// administrator's client refuses each, certified or not (decision
    /// 0268).
    #[serde(default)]
    pub revoked_host_keys: Vec<Spanned<String>>,
    /// The one password policy of the project's persons (decision 0270):
    /// the standard where it writes none.
    #[serde(default)]
    pub passwords: Option<crate::schema::passwords::Passwords>,
    /// What the project's people may use, each role once (Q-356): the
    /// catalogue Identity's assignments name at run time (roadmap M6.10).
    #[serde(default)]
    pub roles: Vec<crate::schema::roles::Role>,
    /// The velocity brake's limits (decision 0097): for each class of
    /// security-critical acts, how many one administrator may make in an
    /// hour and a day before the next waits for an approval.
    #[serde(default)]
    pub brake: Option<crate::schema::brake::Brake>,
    /// What the project's machines were used for: removed, and refused
    /// where written ([`crate::schema::removed::UseOfFeeds`]).
    #[serde(default, rename = "use")]
    pub usage: crate::schema::removed::Removed<crate::schema::removed::UseOfFeeds>,
    /// The names the threat feeds never block, each with why it is safe:
    /// on every machine of the project, for every client or the clients of
    /// the networks each names -- their one home (decision 0089; decision
    /// 0282's layout, L4).
    #[serde(default)]
    pub allowances: Vec<crate::schema::dns::Allowance>,
    /// The servers and sites named for what they allow below atomos's
    /// cryptography -- each one host, acknowledged: no post-quantum key
    /// exchange, or TLS 1.2 (decision 0066 as amended,
    /// D-20261227-2253-12, Q-412). Every machine of the project applies
    /// them all.
    #[serde(default)]
    pub cryptographic_exceptions: Vec<crate::schema::cryptography::CryptographicException>,
    /// Whose clocks the project trusts: the servers every machine of it
    /// that takes time from the internet keeps time from, over NTS -- a
    /// choice written where one does (Q-150, Q-518).
    #[serde(default)]
    pub time: Option<Spanned<crate::schema::time::Time>>,
    /// The threat feeds the project takes, for the resolver and the
    /// firewall alike -- a choice written where a machine of it resolves
    /// upstream or forwards (Q-496, Q-518, decision 0100).
    #[serde(default)]
    pub threats: Option<Spanned<Vec<crate::schema::threats::Threat>>>,
    /// Whom the project's desktops ask where they are: a choice written
    /// where a machine of it has a desktop session (decision 0201).
    #[serde(default)]
    pub location: Option<Spanned<crate::schema::location::Location>>,
    /// How much of the build machine's disk the project's builds may keep
    /// in atomos's cache; without it, what an image or a record still uses
    /// is kept and nothing else (the owner, 2026-12-15).
    #[serde(default)]
    pub cache: Option<crate::schema::cache::Cache>,
    /// Where the project's telemetry is received: the OTLP/HTTP receiver
    /// every machine of it ships its journal to (roadmap M7.5). Without it,
    /// nothing leaves a machine.
    #[serde(default)]
    pub telemetry: Option<Spanned<crate::schema::telemetry::Telemetry>>,
    /// How long the project keeps each class of the data its machines
    /// hold (decision 0160): choices, each written where the project keeps
    /// a kind of data of its class (Q-518).
    #[serde(default)]
    pub retention: Option<Spanned<crate::schema::retention::Retention>>,
    /// The firewall's threat protection's switch: removed, and refused
    /// where written ([`crate::schema::removed::ProjectFirewall`]).
    #[serde(default)]
    pub firewall: crate::schema::removed::Removed<crate::schema::removed::ProjectFirewall>,
    /// The one consent for everything proprietary: removed, and refused
    /// where written ([`crate::schema::removed::Proprietary`]).
    #[serde(default)]
    pub proprietary: crate::schema::removed::Removed<crate::schema::removed::Proprietary>,
    /// What the project runs in its cluster (roadmap M5.87): each workload,
    /// referring by name to the entries that keep its data.
    #[serde(default)]
    pub workloads: Vec<crate::schema::workloads::Workload>,
    /// The database clusters, each with its databases: entries of their
    /// own, created by their lines and by nothing else.
    #[serde(default)]
    pub database_clusters: Vec<crate::schema::database_clusters::DatabaseCluster>,
    /// The key-value stores.
    #[serde(default)]
    pub key_value_stores: Vec<crate::schema::key_value_stores::KeyValueStore>,
    /// The buckets of object storage.
    #[serde(default)]
    pub buckets: Vec<crate::schema::buckets::Bucket>,
    /// The volumes.
    #[serde(default)]
    pub volumes: Vec<crate::schema::volumes::Volume>,
    /// The file's last line: where a choice it does not write is to be
    /// added, said by its refusal. Never in the file.
    #[serde(skip)]
    pub ends: u64,
    /// Whether this is no project a person wrote but the one a machine's
    /// file is read in alone ([`super::lone`]): never a managed one, whatever the
    /// machine provides, as no file is there to write its plane in (Q-511).
    /// Never in the file.
    #[serde(skip)]
    pub lone: bool,
    /// The active generation of each entry of the project's vault, as its
    /// lines say it in the clear (decision 0060 as amended 2026-12-30): what
    /// a workload's pod template carries of each secret projected into it
    /// ([`crate::workload::projection`]). Never in the file: given by
    /// whoever reads the project beside its vault, empty where none is.
    #[serde(skip)]
    pub generations: crate::workload::projection::Generations,
}

impl Described for Project {
    const BLOCK: &'static Block = {
        let (
            name,
            description,
            organisation,
            title,
            language,
            emergency_contacts,
            variables,
            domain,
            sites,
            networks,
            machines,
            plane,
            acknowledge,
            tests,
            links,
            backup,
            administrators,
            recovery,
            host_keys,
            revoked_host_keys,
            passwords,
            roles,
            brake,
            usage,
            allowances,
            cryptographic_exceptions,
            time,
            threats,
            proprietary,
            location,
            cache,
            telemetry,
            retention,
            firewall,
            workloads,
            database_clusters,
            key_value_stores,
            buckets,
            volumes,
        ) = match None::<&Self> {
            Some(Self {
                name,
                description,
                organisation,
                title,
                language,
                emergency_contacts,
                variables,
                used: _,
                domain,
                sites,
                networks,
                machines,
                plane,
                acknowledge,
                tests,
                links,
                backup,
                administrators,
                recovery,
                host_keys,
                revoked_host_keys,
                passwords,
                roles,
                brake,
                usage,
                allowances,
                cryptographic_exceptions,
                time,
                threats,
                proprietary,
                location,
                cache,
                telemetry,
                retention,
                firewall,
                workloads,
                database_clusters,
                key_value_stores,
                buckets,
                volumes,
                ends: _,
                lone: _,
                generations: _,
            }) => (
                Some(name),
                Some(description),
                Some(organisation),
                Some(title),
                Some(language),
                Some(emergency_contacts),
                Some(variables),
                Some(domain),
                Some(sites),
                Some(networks),
                Some(machines),
                Some(plane),
                Some(acknowledge),
                Some(tests),
                Some(links),
                Some(backup),
                Some(administrators),
                Some(recovery),
                Some(host_keys),
                Some(revoked_host_keys),
                Some(passwords),
                Some(roles),
                Some(brake),
                Some(usage),
                Some(allowances),
                Some(cryptographic_exceptions),
                Some(time),
                Some(threats),
                Some(proprietary),
                Some(location),
                Some(cache),
                Some(telemetry),
                Some(retention),
                Some(firewall),
                Some(workloads),
                Some(database_clusters),
                Some(key_value_stores),
                Some(buckets),
                Some(volumes),
            ),
            None => (
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None, None, None, None, None, None, None, None, None, None, None,
            ),
        };
        &Block {
            name: "Project",
            help: "The project file.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("what the file builds; nothing names it otherwise"),
                    "The project's name.",
                ),
                Field::of(
                    description,
                    "description",
                    Kind::Fact,
                    Absence::Nothing("none: the project is known by its name alone"),
                    "For a human reader.",
                ),
                Field::of(
                    organisation,
                    "organisation",
                    Kind::Fact,
                    Absence::Nothing(
                        "none is assumed: `atomos validate` refuses a project without it, but a \
                            lone machine's, all at once with the line to copy and nothing \
                            recommended -- a fact only the project knows (Q-504, decision 0314)",
                    ),
                    "The organisation the project is of, as it names itself: the release \
                        document's first line (Q-504).",
                ),
                Field::of(
                    title,
                    "title",
                    Kind::Fact,
                    Absence::Nothing(
                        "none is assumed: `atomos validate` refuses a project without it, but a \
                            lone machine's, all at once with the line to copy and nothing \
                            recommended -- a fact only the project knows (Q-504, decision 0314)",
                    ),
                    "The project's title for a human reader: the release document's title \
                        (Q-504).",
                ),
                Field::of(
                    language,
                    "language",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: in every project but a lone machine's; `en` is \
                            recommended, the language a reader anywhere is likeliest to read",
                    ),
                    "The organisation's language, a BCP 47 tag (RFC 5646): the language of the \
                        release document's first page (Q-504).",
                )
                .recommending(crate::choices::recommended_language),
                Field::of(
                    emergency_contacts,
                    "emergency_contacts",
                    Kind::List,
                    Absence::Nothing(
                        "none: the release document names nobody to reach in an emergency (Q-504)",
                    ),
                    "Whom to reach in an emergency, each by the duty they hold, never by a \
                        person's name (Q-504, Q-489): optional.",
                ),
                Field::of(
                    variables,
                    "variables",
                    Kind::List,
                    Absence::Nothing(
                        "none: no value is looked up, and a `${name}` no file declares is refused \
                            at its `${`",
                    ),
                    "Values looked up before the file is read, for each `${name}` in this file and \
                        in every machine's file of the project.",
                ),
                Field::of(
                    domain,
                    "domain",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: the instance has no name of its own, and a router pair, which \
                            needs one, is refused",
                    ),
                    "The one name the instance answers to, inside and out.",
                ),
                Field::of(
                    sites,
                    "sites",
                    Kind::List,
                    Absence::Nothing(
                        "choice-not-written: a project writes its sites, each its clock",
                    ),
                    "The places the machines are, each with its timezone: a choice, one site at \
                        least (Q-518) -- a cloud project's says `UTC`.",
                ),
                Field::of(
                    networks,
                    "networks",
                    Kind::List,
                    Absence::Nothing("none, and no network at all"),
                    "Every network, once.",
                ),
                Field::of(
                    machines,
                    "machines",
                    Kind::List,
                    Absence::Refused("a project of no machine builds nothing"),
                    "Every machine: its name, file, site and how many there are.",
                ),
                Field::of(
                    plane,
                    "plane",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: in a managed project -- a machine of it offers a \
                            service, ends a site link or holds its site's backups, or a site of \
                            it runs a cluster (Q-511, Q-621; a network served is no reason, \
                            D-20261229-2348-3, nor a WireGuard access whose peers the project \
                            writes, D-20261231-0202, and a project without a plane has one \
                            administrator, D-20261229-2152-16) -- the single machine, or the \
                            router pair's member by its own name, its atomos Management Plane \
                            runs on, whole and indivisible; the refusal proposes the machine the \
                            placement model picks, which depends on the project -- no desktop \
                            session, off the perimeter, a redundant pool, never asleep -- and a \
                            class, a router pair by the pair's name or an unknown machine is \
                            refused at its line; nothing in an image project, which a plane \
                            written makes a managed one",
                    ),
                    "The machine the project's atomos Management Plane runs on, whole: a single \
                        machine of `machines`, or one member of a router pair (`<pair>-a`, \
                        `<pair>-b`), by its name -- written in a managed project, and making one \
                        of a project that writes it (Q-511, Q-621, Q-622).",
                ),
                Field::of(
                    acknowledge,
                    "acknowledge",
                    Kind::List,
                    Absence::Nothing(
                        "none: nothing acknowledged, so each held warning a line of this file \
                            raises stops the build",
                    ),
                    "What the project knows it is warned of: each a warning raised at a line of \
                        this file, for any of its machines -- what a machine's own lines raise is \
                        acknowledged in its file.",
                ),
                Field::of(
                    tests,
                    "tests",
                    Kind::List,
                    Absence::Nothing(
                        "none: no test of the operator's own; atomos's own claims are asked all \
                            the same",
                    ),
                    "Tests of its machines, each saying which with `on` (round 15).",
                ),
                Field::of(
                    links,
                    "links",
                    Kind::List,
                    Absence::Nothing("none: no tunnel between sites"),
                    "`WireGuard` between two sites' machines, each declared once (round 15, \
                        Q-274).",
                ),
                Field::of(
                    backup,
                    "backup",
                    Kind::Part,
                    Absence::Unwritten(
                        "choice-not-written: where a pool of the project holds its site's backups, \
                            its `every` and `keep`; nothing elsewhere",
                    ),
                    "How often the project's machines are backed up, and how long their hub keeps \
                        a backup (Q-454): choices, written where a pool of the project holds \
                        backups (Q-518).",
                ),
                Field::of(
                    administrators,
                    "administrators",
                    Kind::Record,
                    Absence::Nothing(
                        "none: nobody is an administrator until atomos's admin commands write one",
                    ),
                    "The project's administrators, each with their key: the one list of who is one \
                        (decision 0057).",
                ),
                Field::of(
                    recovery,
                    "recovery",
                    Kind::Record,
                    Absence::Nothing("none, before `atomos admin init` makes the recovery key"),
                    "The project's one recovery key (Q-384): its public half, who vouched for it, \
                        and every use of it.",
                ),
                Field::of(
                    host_keys,
                    "host_keys",
                    Kind::List,
                    Absence::Nothing(
                        "none: no machine is certified, and every client that trusts the project's \
                            SSH host authority refuses its key -- the project's machines, and each \
                            administrator's computer `atomos ssh trust` wrote for; a client \
                            without the authority asks about it, as OpenSSH's default does",
                    ),
                    "Each single machine's SSH host key, as an administrator vouched for it: what \
                        the project's SSH host authority certifies (decision 0268).",
                ),
                Field::of(
                    revoked_host_keys,
                    "revoked_host_keys",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: no key revoked; `atomos ssh revoke` moves a machine's key here \
                            (decision 0268)",
                    ),
                    "The SSH host keys the project revoked: every machine and every \
                        administrator's client refuses each, certified or not (decision 0268).",
                ),
                Field::of(
                    passwords,
                    "passwords",
                    Kind::Part,
                    Absence::Standard(
                        "the standard, NIST SP 800-63B-4's, for every password a person of the \
                            project chooses: fifteen characters at least, up to 120 of all of \
                            Unicode in its normal form, no rule of composition, no expiry, the \
                            shipped list of compromised passwords and a growing wait after \
                            failures that never locks for good (decision 0270)",
                    ),
                    "The one password policy of the project's persons (decision 0270): the \
                        standard where it writes none.",
                ),
                Field::of(
                    roles,
                    "roles",
                    Kind::List,
                    Absence::Nothing(
                        "none: no role; nothing holds one before Identity assigns it at run time \
                            (roadmap M6.10)",
                    ),
                    "What the project's people may use, each role once (Q-356): the catalogue \
                        Identity's assignments name at run time (roadmap M6.10).",
                ),
                Field::of(
                    brake,
                    "brake",
                    Kind::Part,
                    Absence::Standard(
                        "its defaults: atomos's limits for every class of security-critical acts, \
                            for one administrator and for the project (decision 0097)",
                    ),
                    "The velocity brake's limits (decision 0097): for each class of \
                        security-critical acts, how many one administrator may make in an hour and \
                        a day before the next waits for an approval.",
                ),
                Field::of(
                    usage,
                    "use",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written: the feeds a project takes, under \
                            their terms, are its `threats` (Q-496, Q-518, decision 0100)",
                    ),
                    "What the project's machines were used for: removed, and refused where \
                        written; the feeds a project takes are its `threats`.",
                ),
                Field::of(
                    allowances,
                    "allowances",
                    Kind::List,
                    Absence::Nothing(
                        "none: every name a threat feed lists is refused, but those the machines \
                            and atomos need",
                    ),
                    "The names the threat feeds never block, each with why it is safe: on every \
                        machine of the project, for every client or the clients of the networks \
                        each names -- their one home (decision 0089; decision 0282's layout, L4).",
                ),
                Field::of(
                    cryptographic_exceptions,
                    "cryptographic_exceptions",
                    Kind::List,
                    Absence::Nothing(
                        "none: every server the machines ask, and every visitor of a site they \
                            serve, is asked as atomos's cryptography says -- SecP384r1MLKEM1024 \
                            between atomos's machines, with X25519MLKEM768 towards the outside -- \
                            and one that offers less is refused, but for the servers atomos \
                            itself fetches from, which it approves without an exception (decision \
                            0066 as amended)",
                    ),
                    "The servers the machines' clients ask, and the sites they serve, that speak \
                        nothing atomos agrees -- no post-quantum key exchange, or nothing newer \
                        than TLS 1.2 -- each one host, named with what it allows there and \
                        acknowledged; every machine of the project applies them all.",
                ),
                Field::of(
                    time,
                    "time",
                    Kind::Part,
                    Absence::Unwritten(
                        "choice-not-written: where a machine of the project reaches the internet, \
                            its `servers`; nothing elsewhere",
                    ),
                    "Whose clocks the project trusts: the servers every machine of it that takes \
                        time from the internet keeps time from, over NTS -- a choice written where \
                        one does (Q-150, Q-518).",
                ),
                Field::of(
                    threats,
                    "threats",
                    Kind::List,
                    Absence::Nothing(
                        "choice-not-written: where a machine of the project resolves upstream or \
                            forwards for others; the free feeds are recommended, and one left out \
                            is `threat-feed-left-out`; refused where no machine would take one",
                    ),
                    "The threat feeds the project takes, for the resolver and the firewall alike \
                        -- a choice written where a machine of it resolves upstream or forwards \
                        (Q-496, Q-518, decision 0100).",
                ),
                Field::of(
                    proprietary,
                    "proprietary",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written: every image carries the \
                            proprietary parts its hardware needs (decision 0118 as amended)",
                    ),
                    "The one consent for everything proprietary: removed, and refused where \
                        written (`crate::schema::removed::Proprietary`).",
                ),
                Field::of(
                    location,
                    "location",
                    Kind::Part,
                    Absence::Unwritten(
                        "choice-not-written: where a machine of the project has a desktop session, \
                            its `lookup`; refused where none has (decision 0201)",
                    ),
                    "Whom the project's desktops ask where they are: a choice written where a \
                        machine of it has a desktop session (decision 0201).",
                ),
                Field::of(
                    cache,
                    "cache",
                    Kind::Part,
                    Absence::Standard("its defaults: no cap"),
                    "How much of the build machine's disk the project's builds may keep in \
                        atomos's cache; without it, what an image or a record still uses is kept \
                        and nothing else (the owner, 2026-12-15).",
                ),
                Field::of(
                    telemetry,
                    "telemetry",
                    Kind::Feature,
                    Absence::Nothing("none: no machine ships its journal"),
                    "Where the project's telemetry is received: the OTLP/HTTP receiver every \
                        machine of it ships its journal to (roadmap M7.5). Without it, nothing \
                        leaves a machine.",
                ),
                Field::of(
                    retention,
                    "retention",
                    Kind::Part,
                    Absence::Unwritten(
                        "choice-not-written: in every project, with the period of each class of \
                            data it keeps a kind of (decision 0160) -- the security evidence's in \
                            every one, its machines keeping their journals",
                    ),
                    "How long the project keeps each class of the data its machines hold \
                        (decision 0160): choices, each written where the project keeps a kind of \
                        data of its class (Q-518).",
                ),
                Field::of(
                    firewall,
                    "firewall",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written: the threat feeds a machine that \
                            forwards takes are the project's `threats` (Q-518, decision 0100)",
                    ),
                    "The firewall's threat protection's switch: removed, and refused where written \
                        (`crate::schema::removed::ProjectFirewall`).",
                ),
                Field::of(
                    workloads,
                    "workloads",
                    Kind::List,
                    Absence::Nothing("none: the project runs nothing in a cluster"),
                    "The applications the project runs in its cluster, each referring by name \
                        to the entries that keep its data.",
                ),
                Field::of(
                    database_clusters,
                    "database_clusters",
                    Kind::List,
                    Absence::Nothing("none: no database cluster"),
                    "The PostgreSQL database clusters, each with its databases.",
                ),
                Field::of(
                    key_value_stores,
                    "key_value_stores",
                    Kind::List,
                    Absence::Nothing("none: no key-value store"),
                    "The key-value stores, one Valkey instance each, which workloads refer to \
                        by name: a cache or a queue.",
                ),
                Field::of(
                    buckets,
                    "buckets",
                    Kind::List,
                    Absence::Nothing("none: no bucket"),
                    "The buckets of object storage, served by atomos's own S3, which workloads \
                        refer to by name.",
                ),
                Field::of(
                    volumes,
                    "volumes",
                    Kind::List,
                    Absence::Nothing("none: no volume"),
                    "The volumes: each a dataset of a machine's pool that a workload mounts, for \
                        an application that cannot keep its state in the platform's services.",
                ),
            ],
        }
    };
}

/// A place machines are at.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// Its name.
    pub name: Spanned<String>,
    /// The clock of every machine at it.
    pub timezone: Spanned<String>,
    /// The country it is in, where its timezone is several countries' and a
    /// radio is at it: the regulatory domain the radios obey (Q-067, Q-518).
    #[serde(default)]
    pub country: Option<Spanned<String>>,
    /// Where it is, and the radius its machines are within: the project's
    /// own data, for managing its machines -- the fleet, the risk analysis,
    /// physical security -- and never a source of the position an
    /// application is given (decision 0201, amended 2026-12-22).
    #[serde(default)]
    pub position: Option<Spanned<crate::schema::location::Position>>,
    /// Its parts -- a building, a floor, a room -- each a machine's entry
    /// may name (decision 0201): failure domains, with the project's
    /// own position of each where one is written.
    #[serde(default)]
    pub rooms: Vec<crate::schema::location::Room>,
    /// How many independent power feeds supply its machines that name no
    /// room: a fact of the building atomos cannot know
    /// ([`crate::schema::location::POWER_FEEDS`]).
    #[serde(default)]
    pub power_feeds: Option<Spanned<u8>>,
    /// How many people work from it: its headcount, a fact only the project
    /// knows, required (the owner's decision of 2026-12-20, amending
    /// decision 0084) -- the input of the continuity model's derivations.
    /// Read through [`crate::choices`], which refuses a site without it.
    #[serde(default)]
    pub people: Option<Spanned<u32>>,
    /// When its people work, a weekly time: a fact the continuity model
    /// counts an outage's hours within (decision 0084), assumed `always`
    /// where it is not written -- assuming closing hours would make an
    /// outage look free (rules.md, D5).
    #[serde(default)]
    pub hours: Option<Spanned<crate::schema::weekly_time::WeeklyTime>>,
    /// The machines of the site that run its Kubernetes cluster together
    /// (roadmap M5.1, decision 0148): one cluster per site at most, never
    /// across sites (Q-361).
    #[serde(default)]
    pub cluster: Option<Spanned<cluster::SiteCluster>>,
}

impl Described for Site {
    const BLOCK: &'static Block = {
        let (name, timezone, country, position, rooms, power_feeds, people, hours, cluster) =
            match None::<&Self> {
                Some(Self {
                    name,
                    timezone,
                    country,
                    position,
                    rooms,
                    power_feeds,
                    people,
                    hours,
                    cluster,
                }) => (
                    Some(name),
                    Some(timezone),
                    Some(country),
                    Some(position),
                    Some(rooms),
                    Some(power_feeds),
                    Some(people),
                    Some(hours),
                    Some(cluster),
                ),
                None => (None, None, None, None, None, None, None, None, None),
            };
        &Block {
            name: "Site",
            help: "A place machines are at.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("the site's name, which a machine's `site` names"),
                    "Its name.",
                ),
                Field::of(
                    timezone,
                    "timezone",
                    Kind::Fact,
                    Absence::Refused("the site's clock, the one thing a site is for"),
                    "The clock of every machine at it.",
                ),
                Field::of(
                    country,
                    "country",
                    Kind::Fact,
                    Absence::Derived(
                        "derived from the timezone where tzdata names it one country's alone, else \
                            00, the world domain; refused where a machine at the site has a radio \
                            and the zone is several countries' (D4)",
                    ),
                    "The country it is in, where its timezone is several countries' and a radio is \
                        at it: the regulatory domain the radios obey (Q-067, Q-518).",
                ),
                Field::of(
                    position,
                    "position",
                    Kind::Feature,
                    Absence::Nothing(
                        "none: the project keeps no position of the site for managing its \
                            machines; an application's position never comes from it either way \
                            (decision 0201, amended 2026-12-22)",
                    ),
                    "Where it is, and the radius its machines are within: the project's own data, \
                        for managing its machines -- the fleet, the risk analysis, physical \
                        security -- and never a source of the position an application is given \
                        (decision 0201, amended 2026-12-22).",
                ),
                Field::of(
                    rooms,
                    "rooms",
                    Kind::List,
                    Absence::Nothing(
                        "none: no part of the site is told apart, and its machines' entries name \
                            no room",
                    ),
                    "Its parts -- server rooms, floors, buildings -- each a machine's entry may \
                        name (decision 0201): failure domains, with the project's own position of \
                        each where one is written.",
                ),
                Field::of(
                    power_feeds,
                    "power_feeds",
                    Kind::Fact,
                    Absence::Assumed(
                        "one (D5): how many independent power feeds supply the site's machines \
                            that name no room is a fact of the building atomos cannot know, and \
                            where machines others depend on draw from one the risk analysis raises \
                            `single-power-feed` in proportion (Q-613); refused at none",
                    ),
                    "How many independent power feeds supply its machines that name no room: a \
                        fact of the building atomos cannot know (Q-613).",
                ),
                Field::of(
                    people,
                    "people",
                    Kind::Fact,
                    Absence::Nothing(
                        "none is assumed: `atomos validate` refuses a site without it, all at once \
                            with the line to copy -- how many people work from the site is a fact \
                            only the project knows, the headcount the continuity model weighs an \
                            outage by (decision 0084, decision 0154)",
                    ),
                    "How many people work from it: its headcount, a fact only the project knows, \
                        required (the owner's decision of 2026-12-20, amending decision 0084) -- \
                        the input of the continuity model's derivations. Read through \
                        `crate::choices`, which refuses a site without it.",
                ),
                Field::of(
                    hours,
                    "hours",
                    Kind::Fact,
                    Absence::Assumed(
                        "`always`: assuming closing hours would make an outage look free (D5)",
                    ),
                    "When its people work, a weekly time, `monday-friday 07:00-19:00`: a fact the \
                        continuity model counts an outage's hours within (decision 0084).",
                ),
                Field::of(
                    cluster,
                    "cluster",
                    Kind::Feature,
                    Absence::Nothing(
                        "none: the site runs no cluster, and no machine of it runs k3s (decision \
                            0148)",
                    ),
                    "The machines of the site that run its Kubernetes cluster together; a \
                        cluster never spans sites.",
                ),
            ],
        }
    };
}

/// A network, as the project declares it: what is the network's own.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectNetwork {
    /// Its name.
    pub name: Spanned<String>,
    /// Its addresses, `192.168.10.0/24`; on a network somebody else runs,
    /// where it is said: what an inward service is accepted from where the
    /// internet is behind it (Q-330), and where it is not, what the lease's
    /// table answers for beside the private ranges (finding acts-r5-1).
    #[serde(default)]
    pub range: Option<Spanned<String>>,
    /// What the internet is to it, for every machine on it (Q-330).
    #[serde(default)]
    pub internet: Option<Spanned<Internet>>,
    /// Its VLAN id.
    #[serde(default)]
    pub vlan: Option<Spanned<u16>>,
    /// Its names below the domain.
    #[serde(default)]
    pub subdomain: Option<Spanned<String>>,
    /// What it keeps apart: its clients from each other, the standard and
    /// never written (Q-492), or nothing, `none`, a weakening acknowledged.
    #[serde(default)]
    pub isolation: Option<Spanned<Isolation>>,
    /// A limit on what its clients start through its provider, every route
    /// from it taken together, each way alike (roadmap M5.64).
    #[serde(default)]
    pub rate: Option<Spanned<crate::schema::units::Rate>>,
    /// What its clients may send through the routes from it, held apart.
    #[serde(default)]
    pub upload: Option<Spanned<crate::schema::units::Rate>>,
    /// What may come back to them through those routes, held apart.
    #[serde(default)]
    pub download: Option<Spanned<crate::schema::units::Rate>>,
    /// What each of its clients may have forwarded through its provider,
    /// where it is not what every client may (roadmap M5.64).
    #[serde(default)]
    pub connections: Option<Spanned<crate::schema::firewall::Connections>>,
    /// The run of addresses its provider hands out.
    #[serde(default)]
    pub dhcp: Option<Spanned<String>>,
    /// What its provider does not serve on it of all atomos would: DNS,
    /// NTP or both (roadmap M3.172), a narrowing -- absent, its provider
    /// serves both.
    #[serde(default)]
    pub without: Option<Spanned<Vec<Spanned<crate::schema::networks::Served>>>>,
    /// A wireless network machines join.
    #[serde(default)]
    pub wifi: Option<Wifi>,
    /// The devices that reach it through a tunnel, whose end is its
    /// provider; said at the tunnel's first line, the one below
    /// `wireguard:`.
    #[serde(default)]
    pub wireguard: Option<Spanned<Tunnelled>>,
    /// The security level its asset owner set as the zone's target (IEC
    /// 62443-3-2's SL-T): what the release document holds the level the
    /// zone is capable of against, and nothing atomos enforces.
    #[serde(default)]
    pub target_security_level: Option<TargetSecurityLevel>,
}

/// A security level a zone's asset owner sets as its target, 1 to 4 --
/// IEC 62443-3-3's levels a target is set to; level 0 asks nothing and is
/// no target. Read as its number, and nothing else is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetSecurityLevel {
    /// SL 1.
    One,
    /// SL 2.
    Two,
    /// SL 3.
    Three,
    /// SL 4.
    Four,
}

/// A target is a whole number, of which the reader takes 1 to 4: level 0
/// asks nothing and is no target ([`TargetSecurityLevel::ALL`]).
impl Shaped for TargetSecurityLevel {
    const SHAPE: Shape = Shape::Value(Value::Count(4));
}

impl TargetSecurityLevel {
    /// Every target, SL 1 to SL 4.
    pub const ALL: [Self; 4] = [Self::One, Self::Two, Self::Three, Self::Four];

    /// What a target is, for a refusal that says what was expected.
    pub const EXPECTED: &'static str =
        "a target security level: 1, 2, 3 or 4, IEC 62443-3-3's levels (level 0 asks nothing)";

    /// Its number, as a file writes it.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
            Self::Three => 3,
            Self::Four => 4,
        }
    }

    /// The target `number` is: none for a number of no target.
    #[must_use]
    pub fn of(number: u64) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|level| u64::from(level.number()) == number)
    }
}

impl<'de> Deserialize<'de> for TargetSecurityLevel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Targets)
    }
}

/// The reader of a target: a number of one, and nothing else.
struct Targets;

impl de::Visitor<'_> for Targets {
    type Value = TargetSecurityLevel;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(TargetSecurityLevel::EXPECTED)
    }

    fn visit_u64<E: de::Error>(self, written: u64) -> Result<TargetSecurityLevel, E> {
        TargetSecurityLevel::of(written).ok_or_else(|| {
            E::custom(format!(
                "expected {}, and found {written}",
                TargetSecurityLevel::EXPECTED
            ))
        })
    }

    fn visit_i64<E: de::Error>(self, written: i64) -> Result<TargetSecurityLevel, E> {
        u64::try_from(written)
            .ok()
            .and_then(TargetSecurityLevel::of)
            .ok_or_else(|| {
                E::custom(format!(
                    "expected {}, and found {written}",
                    TargetSecurityLevel::EXPECTED
                ))
            })
    }
}

impl Described for ProjectNetwork {
    const BLOCK: &'static Block = {
        let (
            name,
            range,
            internet,
            vlan,
            subdomain,
            isolation,
            rate,
            upload,
            download,
            connections,
            dhcp,
            without,
            wifi,
            wireguard,
            target_security_level,
        ) = match None::<&Self> {
            Some(Self {
                name,
                range,
                internet,
                vlan,
                subdomain,
                isolation,
                rate,
                upload,
                download,
                connections,
                dhcp,
                without,
                wifi,
                wireguard,
                target_security_level,
            }) => (
                Some(name),
                Some(range),
                Some(internet),
                Some(vlan),
                Some(subdomain),
                Some(isolation),
                Some(rate),
                Some(upload),
                Some(download),
                Some(connections),
                Some(dhcp),
                Some(without),
                Some(wifi),
                Some(wireguard),
                Some(target_security_level),
            ),
            None => (
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None,
            ),
        };
        &Block {
            name: "ProjectNetwork",
            help: "A network, as the project declares it: what is the network's own.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("the network's name, its interface's"),
                    "Its name.",
                ),
                Field::of(
                    range,
                    "range",
                    Kind::Fact,
                    Absence::Nothing(
                        "none, where somebody else runs it and hands out an address on it",
                    ),
                    "Its addresses, `192.168.10.0/24`; on a network somebody else runs, where it \
                        is said: what an inward service is accepted from where the internet is \
                        behind it, and where it is not, what the lease's table answers for beside \
                        the private ranges.",
                ),
                Field::of(
                    internet,
                    "internet",
                    Kind::Fact,
                    Absence::Nothing(
                        "none, where a machine of the project provides the network; where none \
                            does, refused: only its provider knows, and `none` would be the less \
                            careful answer (D5)",
                    ),
                    "What the internet is to it, for every machine on it (Q-330).",
                ),
                Field::of(
                    vlan,
                    "vlan",
                    Kind::Fact,
                    Absence::Nothing("none: its frames are untagged"),
                    "Its VLAN id.",
                ),
                Field::of(
                    subdomain,
                    "subdomain",
                    Kind::Consequence,
                    Absence::Derived(
                        "the network's name, where its provider hands addresses out (decision \
                            0076); none where it hands none out",
                    ),
                    "Its names below the domain.",
                ),
                Field::of(
                    isolation,
                    "isolation",
                    Kind::Standard,
                    Absence::Standard(
                        "clients, the standard (Q-492): its provider keeps its clients apart, and \
                            one reaches another only on what a machine of the project there opens \
                            to it; written only as `none`, which lets them reach each other \
                            unfiltered (`clients-not-isolated`); `clients` written states nothing, \
                            and is turned away",
                    ),
                    "What it keeps apart: its clients from each other, the standard and never \
                        written (Q-492), or nothing, `none`, a weakening acknowledged.",
                ),
                Field::of(
                    rate,
                    "rate",
                    Kind::Narrowing,
                    Absence::Nothing("none, not held"),
                    "A limit on what its clients start through its provider, every route from it \
                        taken together, each way alike (roadmap M5.64).",
                ),
                Field::of(
                    upload,
                    "upload",
                    Kind::Narrowing,
                    Absence::Nothing("none, not held"),
                    "What its clients may send through the routes from it, held apart.",
                ),
                Field::of(
                    download,
                    "download",
                    Kind::Narrowing,
                    Absence::Nothing("none, not held"),
                    "What may come back to them through those routes, held apart.",
                ),
                Field::of(
                    connections,
                    "connections",
                    Kind::Part,
                    Absence::Standard("8192 at once and 256 new a second, what every client may"),
                    "What each of its clients may have forwarded through its provider, where it is \
                        not what every client may (roadmap M5.64).",
                ),
                Field::of(
                    dhcp,
                    "dhcp",
                    Kind::Opening,
                    Absence::Nothing("none, and nothing handed out"),
                    "The run of addresses its provider hands out.",
                ),
                Field::of(
                    without,
                    "without",
                    Kind::Narrowing,
                    Absence::Nothing("none left out: its provider serves DNS and NTP on it"),
                    "What its provider does not serve on it of all atomos would: DNS, NTP or both \
                        (roadmap M3.172).",
                ),
                Field::of(
                    wifi,
                    "wifi",
                    Kind::Feature,
                    Absence::Nothing("none: no machine joins it over the air"),
                    "A wireless network machines join.",
                ),
                Field::of(
                    wireguard,
                    "wireguard",
                    Kind::Feature,
                    Absence::Nothing("none: no device reaches it through a tunnel"),
                    "The devices that reach it through a tunnel, whose end is its provider; said \
                        at the tunnel's first line, the one below `wireguard:`.",
                ),
                Field::of(
                    target_security_level,
                    "target_security_level",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: no target is set, which the release document says beside the \
                            security level the zone is capable of (IEC 62443-3-2's SL-T; decision \
                            0088, roadmap M14.30)",
                    ),
                    "The security level its asset owner set as the zone's target, 1 to 4 (IEC \
                        62443-3-2's SL-T): what the release document holds the level the zone is \
                        capable of against, and nothing atomos enforces.",
                ),
            ],
        }
    };
}

impl ProjectNetwork {
    /// The subdomain its own names are under: the one it declares, or, where
    /// its provider hands addresses out and it declares none, its name -- as
    /// [`crate::schema::networks::Network::own_subdomain`] says of a machine's
    /// network (decision 0076).
    #[must_use]
    pub fn own_subdomain(&self) -> Option<&Spanned<String>> {
        crate::schema::networks::subdomain_of(
            &self.name,
            self.subdomain.as_ref(),
            self.dhcp.is_some(),
            self.without(crate::schema::networks::Served::Dns),
        )
    }

    /// Whether its `without` names `service`: its provider does not serve
    /// it there (roadmap M3.172).
    #[must_use]
    pub fn without(&self, service: crate::schema::networks::Served) -> bool {
        self.without
            .as_ref()
            .is_some_and(|without| without.value.iter().any(|written| written.value == service))
    }

    /// The field [`ProjectNetwork::own_subdomain`] is written in.
    #[must_use]
    pub fn own_subdomain_field(&self) -> &'static str {
        if self.subdomain.is_some() {
            "networks.subdomain"
        } else {
            "networks.name"
        }
    }
}

/// A network devices reach through a tunnel: the port its provider answers
/// on, and who may join (round 15, projects' `WireGuard`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tunnelled {
    /// The UDP port the provider answers on from the exposed network;
    /// `WireGuard`'s own unless written.
    #[serde(default)]
    pub port: Option<Spanned<u16>>,
    /// The devices that may join.
    pub peers: Spanned<Vec<crate::schema::wireguard::Peer>>,
}

impl Described for Tunnelled {
    const BLOCK: &'static Block = {
        let (port, peers) = match None::<&Self> {
            Some(Self { port, peers }) => (Some(port), Some(peers)),
            None => (None, None),
        };
        &Block {
            name: "Tunnelled",
            help: "A network devices reach through a tunnel: the port its provider answers on, and \
                who may join (round 15, projects' `WireGuard`).",
            closed: true,
            fields: &[
                Field::of(
                    port,
                    "port",
                    Kind::Fact,
                    Absence::Filled(
                        "51820, `WireGuard`'s own: the UDP port a router in front of the provider \
                            forwards",
                    ),
                    "The UDP port the provider answers on from the exposed network; `WireGuard`'s \
                        own unless written.",
                ),
                Field::of(
                    peers,
                    "peers",
                    Kind::List,
                    Absence::Refused("a tunnel's devices; a tunnel to nobody is no tunnel"),
                    "The devices that may join.",
                ),
            ],
        }
    };
}

/// How many machines an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Instances {
    /// One machine, with an identity in the project.
    One,
    /// A class: any number, told apart by the installer.
    Many,
    /// A router pair (Q-378, decision 0128): two machines, `<name>-a` and
    /// `<name>-b`, built from one file, that provide its networks together.
    Pair,
}

impl Shaped for Instances {
    const SHAPE: Shape = {
        let (Some(Self::One | Self::Many | Self::Pair) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "one",
                help: "One machine, with an identity in the project.",
            },
            Word {
                word: "many",
                help: "A class: any number, told apart by the installer.",
            },
            Word {
                word: "pair",
                help: "A router pair (Q-378, decision 0128): two machines, `<name>-a` and \
                    `<name>-b`, built from one file, that provide its networks together.",
            },
        ]))
    };
}

/// A machine of the project.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Its name: the host name of a single machine, a class's name --
    /// identity alone, never read for what it says ([`crate::name`]).
    pub name: Spanned<crate::name::MachineName>,
    /// Its file, `<name>.atomos.yaml` unless written.
    #[serde(default)]
    pub file: Option<Spanned<String>>,
    /// Its site; derived where the project has one.
    #[serde(default)]
    pub site: Option<Spanned<String>>,
    /// The room of its site it is in, where the site has rooms (decision
    /// 0201).
    #[serde(default)]
    pub room: Option<Spanned<String>>,
    /// How many power supplies of its own this machine draws through -- a
    /// fact of the machine atomos cannot know
    /// ([`crate::schema::location::POWER_SUPPLIES`]): its own, another
    /// fact than its place's `power_feeds` (decision 0282, one home per
    /// key), and the two read together, as a server with two supplies on a
    /// room's A and B feeds ([`crate::single_points`]).
    #[serde(default)]
    pub power_supplies: Option<Spanned<u8>>,
    /// One, many or a pair -- no default (round 15, 1.5).
    pub instances: Spanned<Instances>,
    /// Refused: who can physically reach the machine is no fact of the
    /// project's ([`crate::schema::removed::PhysicalAccess`], decision 0080).
    #[serde(default)]
    pub physical_access: crate::schema::removed::Removed<crate::schema::removed::PhysicalAccess>,
    /// The pair it is a member of, where it is one: never written, made as
    /// the project is read from an entry `instances: pair`, which becomes
    /// its two members.
    #[serde(skip)]
    pub pair: Option<Membership>,
}

impl Described for Entry {
    const BLOCK: &'static Block = {
        let (name, file, site, room, power_supplies, instances, physical_access) = match None::<&Self>
        {
            Some(Self {
                name,
                file,
                site,
                room,
                power_supplies,
                instances,
                physical_access,
                pair: _,
            }) => (
                Some(name),
                Some(file),
                Some(site),
                Some(room),
                Some(power_supplies),
                Some(instances),
                Some(physical_access),
            ),
            None => (None, None, None, None, None, None, None),
        };
        &Block {
            name: "Entry",
            help: "A machine of the project.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("the machine's name, its host name and its file's"),
                    "Its name: the host name of a single machine, a class's name.",
                ),
                Field::of(
                    file,
                    "file",
                    Kind::Fact,
                    Absence::Derived("`<name>.atomos.yaml`, the file named after the machine"),
                    "Its file, `<name>.atomos.yaml` unless written.",
                ),
                Field::of(
                    site,
                    "site",
                    Kind::Fact,
                    Absence::Derived("the project's one site; refused where it has several"),
                    "Its site; derived where the project has one.",
                ),
                Field::of(
                    room,
                    "room",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: the machine is in no particular room of its site, its failure \
                            domain the site's; refused where its site has no room of the name \
                            (decision 0201)",
                    ),
                    "The room of its site it is in, where the site has rooms (decision 0201).",
                ),
                Field::of(
                    power_supplies,
                    "power_supplies",
                    Kind::Fact,
                    Absence::Assumed(
                        "one (D5): how many power supplies of its own the machine draws \
                            through, each on another of its place's feeds, is a fact of the \
                            machine atomos cannot know; read together with its place's \
                            `power_feeds`, one supply or two on one feed is one feed, and where \
                            others depend on the machine the risk analysis raises \
                            `single-power-feed` in proportion (Q-613, decision 0282); refused at \
                            none",
                    ),
                    "How many power supplies of its own this machine draws through, each on \
                        another of its place's feeds: a fact of the machine atomos cannot know \
                        (Q-613), read together with its place's `power_feeds`.",
                ),
                Field::of(
                    instances,
                    "instances",
                    Kind::Fact,
                    Absence::Refused(
                        "`one`, `many` or `pair` -- a router pair, two machines `<name>-a` and \
                            `<name>-b` from one file (Q-378, decision 0128), read and assembled \
                            but refused where it would be built until roadmap M21.11; a member's \
                            name may be no other machine's or network's, the pair provides only \
                            networks with a `range`, and its virtual address lies outside the \
                            `dhcp` run and is no other machine's: a wrong guess silently clones \
                            one identity or renames a server (D4)",
                    ),
                    "One, many or a pair -- no default (round 15, 1.5).",
                ),
                Field::of(
                    physical_access,
                    "physical_access",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written -- it served the start PIN \
                            alone, and no machine has one (D-20261230-0026, decision 0080)",
                    ),
                    "Who could reach the machine: removed, and refused where written \
                        (`PhysicalAccess`).",
                ),
            ],
        }
    };
}

impl Entry {
    /// The file it is described in, relative to the project's directory.
    #[must_use]
    pub fn file(&self) -> String {
        self.file.as_ref().map_or_else(
            || format!("{}.atomos.yaml", self.name.value),
            |file| file.value.clone(),
        )
    }

    /// The name the project file knows it by: a member of a router pair by
    /// its pair's, as rights are held on it (decision 0128), any other
    /// machine by its own.
    #[must_use]
    pub fn known_as(&self) -> String {
        self.pair.as_ref().map_or_else(
            || self.name.value.to_string(),
            |membership| membership.pair.value.clone(),
        )
    }
}

/// An image file, `<name>.atomos.yaml`, as a person writes it: what one
/// build is and does -- one image, which one machine or many devices
/// install (decision 0282's layout, the owner's word). Its name, its site
/// and how many there are are its entry's in the project file, and the
/// networks it is on, the domain, the clock and the country the project's;
/// none of them is a field here, so a file that writes one is refused at
/// it, with the keys it takes and the home that takes it
/// ([`crate::layout`]).
///
/// What everything after the check reads is the [`crate::schema::Config`] [`super::assemble_every`]
/// makes of this, its entry and the project's blocks: nothing reads a
/// machine from any other text.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageFile {
    /// Free text for a human reader, on one line: it becomes
    /// `PRETTY_HOSTNAME` in `/etc/machine-info`, the machine's name for a
    /// person (`os-release` names the system, atomos, M24.56).
    #[serde(default)]
    pub description: Option<Spanned<String>>,
    /// Values this file looks up once, before anything is built: each
    /// `${name}` in it, put into the file as read (§14b, decision 0282 T4).
    #[serde(default)]
    pub variables: Vec<Spanned<Variable>>,
    /// The names of the variables this file uses: its own, every one of
    /// which it must, and its project's ([`assemble_every`](super::assemble_every)).
    #[serde(skip)]
    pub used: BTreeSet<String>,
    /// Console and X keyboard layout, e.g. `de`: a choice.
    #[serde(default)]
    pub keyboard: Option<Spanned<String>>,
    /// Locale, e.g. `de_DE.UTF-8`: a choice.
    #[serde(default)]
    pub locale: Option<Spanned<String>>,
    /// Whether the machine may sleep, `allowed` or `never`: a choice where
    /// it provides nothing.
    #[serde(default)]
    pub sleep: Option<Spanned<crate::schema::Sleep>>,
    /// Debian packages to install. Recommends are never pulled in.
    #[serde(default)]
    pub packages: Vec<Spanned<String>>,
    /// Files copied into the image at build time.
    #[serde(default)]
    pub files: Vec<crate::schema::FileCopy>,
    /// Accounts and their groups.
    #[serde(default)]
    pub users: Vec<crate::schema::User>,
    /// The project's networks the machine is on, and what is its own on each.
    #[serde(default)]
    pub networks: Vec<Attachment>,
    /// Sockets bundled into one, for a network's `socket` to name (Q-119).
    #[serde(default)]
    pub bonds: Vec<crate::schema::bonds::Bond>,
    /// Which hardware the machine has to work with, in coarse categories.
    #[serde(default)]
    pub hardware: Vec<Spanned<crate::schema::hardware::Hardware>>,
    /// Where the machine forwards the names it does not serve.
    #[serde(default)]
    pub dns: Option<Spanned<crate::schema::dns::Dns>>,
    /// What one network may reach of another through the machine.
    #[serde(default)]
    pub firewall: crate::schema::firewall::Firewall,
    /// The operator's own tests (Q-186).
    #[serde(default)]
    pub tests: Vec<crate::schema::operator_tests::Test>,
    /// One page or program, shown on the machine's screen as one user.
    #[serde(default)]
    pub kiosk: Option<Spanned<crate::schema::kiosk::Kiosk>>,
    /// A desktop session, for the people it names (Q-465).
    #[serde(default)]
    pub desktop: Option<Spanned<crate::schema::desktop::Desktop>>,
    /// Remote access by SSH.
    #[serde(default)]
    pub ssh: Option<crate::schema::Ssh>,
    /// The components whose detail the image raises, and until when
    /// (decision 0352).
    #[serde(default)]
    pub diagnostics: Option<Spanned<crate::schema::diagnostics::Diagnostics>>,
    /// The instance's domain kept pointing at the machine (Q-135).
    #[serde(default)]
    pub dyndns: Option<crate::schema::dyndns::Dyndns>,
    /// Refused: PostgreSQL runs only through `CloudNativePG` in k3s (Q-362).
    #[serde(default)]
    pub postgres: crate::schema::removed::Removed<crate::schema::removed::Postgres>,
    /// Programs run as services of the operator's own (M3.22, Q-314).
    #[serde(default)]
    pub services: Vec<crate::schema::services::Service>,
    /// How the vault opens (Q-123): required once anything needs a vault.
    #[serde(default)]
    pub vault: Option<Spanned<crate::schema::vault::Vault>>,
    /// The ZFS pools, and the datasets mounted from them.
    #[serde(default)]
    pub pools: Vec<crate::schema::storage::Pool>,
    /// The mounts' block: removed, and refused where written
    /// ([`crate::schema::removed::Mounts`]); a dataset of a pool keeps what
    /// outlives a start (D-20261229-1348).
    #[serde(default)]
    pub mounts: crate::schema::removed::Removed<crate::schema::removed::Mounts>,
    /// The journal's block: removed, and refused where written
    /// ([`crate::schema::removed::Journal`]); the project's `retention`
    /// says how long the journal keeps (decision 0160).
    #[serde(default)]
    pub journal: crate::schema::removed::Removed<crate::schema::removed::Journal>,
    /// The share of the memory left once what the machine runs has its
    /// share that its file cache may take: a choice on a machine with a
    /// pool (Q-518).
    #[serde(default)]
    pub file_cache: Option<Spanned<crate::schema::units::Share>>,
    /// How the image reaches the machine it runs on, `installation` or
    /// `vm`: a choice.
    #[serde(default)]
    pub target: Option<Spanned<crate::schema::Target>>,
    /// How versions reach the machine (decision 0098, amended by 0100): the
    /// networks its receiver answers on, a choice where it applies.
    #[serde(default)]
    pub updates: Option<Spanned<crate::schema::update::Updates>>,
    /// The warnings the file's lines raise that it knows of, each with why
    /// the machine is right anyway (Q-225).
    #[serde(default)]
    pub acknowledge: Vec<Acknowledgement>,
    /// A field the file writes with nothing in it: found as it is read
    /// ([`super::image`]) and said once the assembled machine's own fields are
    /// checked -- a field's own check says more of an empty list it
    /// requires. Never in the file.
    #[serde(skip)]
    pub written_empty: Option<Box<Error>>,
    /// The file's last line: where a choice it does not write is to be
    /// added, said by its refusal. Never in the file.
    #[serde(skip)]
    pub ends: u64,
}

impl Described for ImageFile {
    const BLOCK: &'static Block = {
        let (
            description,
            variables,
            keyboard,
            locale,
            sleep,
            packages,
            files,
            users,
            networks,
            bonds,
            hardware,
            dns,
            firewall,
            tests,
            kiosk,
            desktop,
            ssh,
            diagnostics,
            dyndns,
            postgres,
            services,
            vault,
            pools,
            mounts,
            journal,
            file_cache,
            target,
            updates,
            acknowledge,
        ) = match None::<&Self> {
            Some(Self {
                description,
                variables,
                used: _,
                keyboard,
                locale,
                sleep,
                packages,
                files,
                users,
                networks,
                bonds,
                hardware,
                dns,
                firewall,
                tests,
                kiosk,
                desktop,
                ssh,
                diagnostics,
                dyndns,
                postgres,
                services,
                vault,
                pools,
                mounts,
                journal,
                file_cache,
                target,
                updates,
                acknowledge,
                written_empty: _,
                ends: _,
            }) => (
                Some(description),
                Some(variables),
                Some(keyboard),
                Some(locale),
                Some(sleep),
                Some(packages),
                Some(files),
                Some(users),
                Some(networks),
                Some(bonds),
                Some(hardware),
                Some(dns),
                Some(firewall),
                Some(tests),
                Some(kiosk),
                Some(desktop),
                Some(ssh),
                Some(diagnostics),
                Some(dyndns),
                Some(postgres),
                Some(services),
                Some(vault),
                Some(pools),
                Some(mounts),
                Some(journal),
                Some(file_cache),
                Some(target),
                Some(updates),
                Some(acknowledge),
            ),
            None => (
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None,
            ),
        };
        &Block {
            name: "ImageFile",
            help: "An image file, `<name>.atomos.yaml`, as a person writes it: what one build is \
                and does -- one image, which one machine or many devices install (decision 0282's \
                layout). Its name, its site and how many there are are its entry's in the project \
                file, and the networks it is on, the domain, the clock and the country the \
                project's; none of them is a field here, so a file that writes one is refused at \
                it, with the keys it takes and the home that takes it. What everything after the check reads is the `Config` \
                `assemble_every` makes of this, its entry and the project's blocks: nothing reads \
                a machine from any other text.",
            closed: true,
            fields: &[
                Field::of(
                    description,
                    "description",
                    Kind::Fact,
                    Absence::Nothing("none: the machine is known to a person by its name alone"),
                    "Free text for a human reader, on one line: it becomes `PRETTY_HOSTNAME` in \
                        `/etc/machine-info`, the machine's name for a person (`os-release` names \
                        the system, atomos, M24.56).",
                ),
                Field::of(
                    variables,
                    "variables",
                    Kind::List,
                    Absence::Nothing(
                        "none: it looks up the project's alone, and a `${name}` no file declares \
                            is refused at its `${`",
                    ),
                    "Values this file looks up once, before anything is built, for each `${name}` \
                        in it.",
                ),
                Field::of(
                    keyboard,
                    "keyboard",
                    Kind::Choice,
                    Absence::Unwritten("choice-not-written: on every machine; us is recommended"),
                    "Console and X keyboard layout, e.g. `de`: a choice.",
                )
                .recommending(crate::choices::recommended_keyboard),
                Field::of(
                    locale,
                    "locale",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on every machine; C.UTF-8 is recommended",
                    ),
                    "Locale, e.g. `de_DE.UTF-8`: a choice.",
                )
                .recommending(crate::choices::recommended_locale),
                Field::of(
                    sleep,
                    "sleep",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on a machine that provides nothing; allowed is \
                            recommended; refused on one that provides something, which never \
                            sleeps",
                    ),
                    "Whether the machine may sleep, `allowed` or `never`: a choice where it \
                        provides nothing.",
                )
                .recommending(crate::choices::recommended_sleep),
                Field::of(
                    packages,
                    "packages",
                    Kind::Fact,
                    Absence::Nothing("none: no Debian package beyond the image's own"),
                    "Debian packages to install. Recommends are never pulled in.",
                ),
                Field::of(
                    files,
                    "files",
                    Kind::List,
                    Absence::Nothing("none: no file copied in"),
                    "Files copied into the image at build time.",
                ),
                Field::of(
                    users,
                    "users",
                    Kind::List,
                    Absence::Nothing("none: no account of the operator's own"),
                    "Accounts and their groups.",
                ),
                Field::of(
                    networks,
                    "networks",
                    Kind::List,
                    Absence::Nothing("none, and no network at all"),
                    "The project's networks the machine is on, and what is its own on each.",
                ),
                Field::of(
                    bonds,
                    "bonds",
                    Kind::List,
                    Absence::Nothing("none: no sockets bundled"),
                    "Sockets bundled into one, for a network's `socket` to name (Q-119).",
                ),
                Field::of(
                    hardware,
                    "hardware",
                    Kind::Fact,
                    Absence::Nothing("none: the Debian standard and no more"),
                    "Which hardware the machine has to work with, in coarse categories.",
                ),
                Field::of(
                    dns,
                    "dns",
                    Kind::Feature,
                    Absence::Nothing(
                        "none: the machine resolves what it does not serve itself, from the root; \
                            refused on a machine that serves a network and has a way out, which \
                            needs resolvers to forward to",
                    ),
                    "Where the machine forwards the names it does not serve.",
                ),
                Field::of(
                    firewall,
                    "firewall",
                    Kind::Part,
                    Absence::Nothing("nothing is permitted"),
                    "What one network may reach of another through the machine.",
                ),
                Field::of(
                    tests,
                    "tests",
                    Kind::List,
                    Absence::Nothing(
                        "none: no test of the operator's own; atomos's own claims are asked all \
                            the same",
                    ),
                    "The operator's own tests (Q-186).",
                ),
                Field::of(
                    kiosk,
                    "kiosk",
                    Kind::Feature,
                    Absence::Nothing("nothing"),
                    "One page or program, shown on the machine's screen as one user.",
                ),
                Field::of(
                    desktop,
                    "desktop",
                    Kind::Feature,
                    Absence::Nothing("nothing"),
                    "A desktop session, for the people it names (Q-465).",
                ),
                Field::of(
                    ssh,
                    "ssh",
                    Kind::Feature,
                    Absence::Nothing("none, and SSH off"),
                    "Remote access by SSH.",
                ),
                Field::of(
                    diagnostics,
                    "diagnostics",
                    Kind::Feature,
                    Absence::Nothing(
                        "none: nothing debugs, the standard (CONTRIBUTING §12d, decision 0352): \
                         every program says what somebody needs the morning after",
                    ),
                    "The components whose detail the image raises, and until when (decision \
                     0352).",
                ),
                Field::of(
                    dyndns,
                    "dyndns",
                    Kind::Feature,
                    Absence::Nothing(
                        "none: nothing on this machine keeps the domain pointing at it",
                    ),
                    "The instance's domain kept pointing at the machine (Q-135).",
                ),
                Field::of(
                    postgres,
                    "postgres",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written -- PostgreSQL runs only through \
                            `CloudNativePG` in k3s (Q-362, the owner's decision of 2026-12-16; \
                            roadmap M5.9), and the native module is removed",
                    ),
                    "Refused: PostgreSQL runs only through `CloudNativePG` in k3s (Q-362).",
                ),
                Field::of(
                    services,
                    "services",
                    Kind::List,
                    Absence::Nothing("none: no service of the operator's own"),
                    "Programs run as services of the operator's own (M3.22, Q-314).",
                ),
                Field::of(
                    vault,
                    "vault",
                    Kind::Feature,
                    Absence::Nothing(
                        "none; refused where anything needs a vault -- a secret referenced, SSH's \
                            host key on a pool, an encrypted pool, the backup's keys -- as the way \
                            decides who can open the machine's secrets",
                    ),
                    "How the vault opens (Q-123): required once anything needs a vault.",
                ),
                Field::of(
                    pools,
                    "pools",
                    Kind::List,
                    Absence::Nothing("none, and a stateless machine"),
                    "The ZFS pools, and the datasets mounted from them.",
                ),
                Field::of(
                    mounts,
                    "mounts",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written: persistent storage is ZFS alone \
                         (D-20261229-1348), so what outlives a start lies on a dataset of a pool, \
                         never on a filesystem mounted by its UUID or its label",
                    ),
                    "The mounts' block: removed, and refused where written; a dataset of a pool \
                     keeps what outlives a start (D-20261229-1348).",
                ),
                Field::of(
                    journal,
                    "journal",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written: the journal is security evidence, \
                         kept for the period the project's `retention.security_evidence` writes \
                         once for every machine (decision 0160), and its share of the pool, a \
                         tenth at most 4 GiB, is the standard's bound (Q-518)",
                    ),
                    "The journal's block: removed, and refused where written; the project's \
                     `retention` says how long the journal keeps (decision 0160).",
                ),
                Field::of(
                    file_cache,
                    "file_cache",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on every machine with a pool, the share of the memory \
                            ZFS's file cache may take; 50% is recommended; refused on a machine \
                            without one",
                    ),
                    "The share of the memory left once what the machine runs has its share that \
                        its file cache may take: a choice on a machine with a pool (Q-518).",
                )
                .recommending(crate::choices::recommended_file_cache),
                Field::of(
                    target,
                    "target",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on every machine; installation is recommended",
                    ),
                    "How the image reaches the machine it runs on, `installation` or `vm`: a \
                        choice.",
                )
                .recommending(crate::choices::recommended_target),
                Field::of(
                    updates,
                    "updates",
                    Kind::Feature,
                    Absence::Nothing(
                        "choice-not-written: on a single machine on the project's networks where \
                            it admits an administrator, who could sign a version -- its \
                            `reachable_from`; nothing elsewhere; refused where the project admits \
                            none, and naming a network on a class",
                    ),
                    "How versions reach the machine (decision 0098, amended by 0100): the networks \
                        its receiver answers on, a choice where it applies.",
                ),
                Field::of(
                    acknowledge,
                    "acknowledge",
                    Kind::List,
                    Absence::Nothing(
                        "none: nothing acknowledged, so each held warning a line of this file \
                            raises stops the build",
                    ),
                    "The warnings the file's lines raise that it knows of, each with why the \
                        machine is right anyway (Q-225).",
                ),
            ],
        }
    };
}

impl ImageFile {
    /// What the file's fields settle once it is read, before anything is
    /// checked: how a `dyndns` block keeps its record, from the one field of
    /// two it writes.
    ///
    /// # Errors
    ///
    /// As [`crate::schema::dyndns::Dyndns::settle`].
    pub(super) fn settle(&mut self, path: &str) -> Result<(), Error> {
        self.dyndns
            .as_mut()
            .map_or(Ok(()), |dyndns| dyndns.settle(path))
    }
}

/// A machine's attachment to a network of the project: what is the
/// machine's own on it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    /// The project's network.
    pub network: Spanned<String>,
    /// Whether this machine runs it: `provider`, or `consumer`, the default
    /// -- the lesser role, which opens nothing; read it through
    /// [`Attachment::provides`] and [`Attachment::role`].
    #[serde(default)]
    pub role: Option<Spanned<Role>>,
    /// Its address on it, fixed: derived where nothing is written -- a
    /// provider's the range's first host, a single machine's on a network
    /// the project provides from its name, and DHCP everywhere else.
    #[serde(default)]
    pub address: Option<Spanned<String>>,
    /// A `PPPoE` session, and what it logs in with: the address's source
    /// where it is written, in place of `address`.
    #[serde(default)]
    pub pppoe: Option<Pppoe>,
    /// Its socket, where every machine of the entry has the same.
    #[serde(default)]
    pub socket: Option<Spanned<String>>,
    /// Whether the network arrives tagged on that socket.
    #[serde(default)]
    pub tagged: Option<Spanned<bool>>,
    /// That this network is the machine's way out, where it is on several a
    /// provider routes to a way out (Q-272).
    #[serde(default)]
    pub way_out: Option<Spanned<bool>>,
    /// The router, beside a fixed address on a network the internet is behind
    /// (Q-275).
    #[serde(default)]
    pub gateway: Option<Spanned<String>>,
    /// Its place among the machine's ways out, where it has several
    /// (Q-272, multi-WAN).
    #[serde(default)]
    pub priority: Option<Spanned<u8>>,
}

impl Described for Attachment {
    const BLOCK: &'static Block = {
        let (network, role, address, pppoe, socket, tagged, way_out, gateway, priority) =
            match None::<&Self> {
                Some(Self {
                    network,
                    role,
                    address,
                    pppoe,
                    socket,
                    tagged,
                    way_out,
                    gateway,
                    priority,
                }) => (
                    Some(network),
                    Some(role),
                    Some(address),
                    Some(pppoe),
                    Some(socket),
                    Some(tagged),
                    Some(way_out),
                    Some(gateway),
                    Some(priority),
                ),
                None => (None, None, None, None, None, None, None, None, None),
            };
        &Block {
            name: "Attachment",
            help: "A machine's attachment to a network of the project: what is the machine's own \
                on it.",
            closed: true,
            fields: &[
                Field::of(
                    network,
                    "network",
                    Kind::Fact,
                    Absence::Refused("which of the project's networks the machine is on"),
                    "The project's network.",
                ),
                Field::of(
                    role,
                    "role",
                    Kind::Fact,
                    Absence::Assumed(
                        "consumer, the lesser: it joins the network and runs nothing on it (D5)",
                    ),
                    "Whether this machine runs it: `provider`, or `consumer`, the default -- the \
                        lesser role, which opens nothing; read it through `Attachment::provides` \
                        and `Attachment::role`.",
                ),
                Field::of(
                    address,
                    "address",
                    Kind::Fact,
                    Absence::Derived(
                        "derived where atomos knows it -- a provider's is its range's first host; \
                            a single machine's on a network the project provides, from its name; a \
                            PPPoE session's, the session's -- and said among the decisions (D8); \
                            elsewhere `dhcp`, asked of the network",
                    ),
                    "Its address on it, fixed: derived where nothing is written -- a provider's \
                        the range's first host, a single machine's on a network the project \
                        provides from its name, and DHCP everywhere else.",
                ),
                Field::of(
                    pppoe,
                    "pppoe",
                    Kind::Feature,
                    Absence::Nothing(
                        "none: no session is dialled; the address is as `address` says",
                    ),
                    "A `PPPoE` session, and what it logs in with: the address's source where it is \
                        written, in place of `address`.",
                ),
                Field::of(
                    socket,
                    "socket",
                    Kind::Fact,
                    Absence::Nothing("none, the installer's to bind"),
                    "Its socket, where every machine of the entry has the same.",
                ),
                Field::of(
                    tagged,
                    "tagged",
                    Kind::Fact,
                    Absence::Nothing("none; refused beside `socket`, which needs it"),
                    "Whether the network arrives tagged on that socket.",
                ),
                Field::of(
                    way_out,
                    "way_out",
                    Kind::Fact,
                    Absence::Derived(
                        "derived where the machine has one way out, and said (D8); refused where \
                            it has several: which it goes out by, only the operator knows",
                    ),
                    "That this network is the machine's way out, where it is on several a provider \
                        routes to a way out (Q-272).",
                ),
                Field::of(
                    gateway,
                    "gateway",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: the router comes with an address handed out; refused missing \
                            beside a fixed address on a network the internet is behind",
                    ),
                    "The router, beside a fixed address on a network the internet is behind \
                        (Q-275).",
                ),
                Field::of(
                    priority,
                    "priority",
                    Kind::Fact,
                    Absence::Nothing("none; refused on each of several ways out, which need it"),
                    "Its place among the machine's ways out, where it has several (Q-272, \
                        multi-WAN).",
                ),
            ],
        }
    };
}

impl Attachment {
    /// Whether this machine runs the network: `role: provider`, written.
    #[must_use]
    pub fn provides(&self) -> bool {
        self.role
            .as_ref()
            .is_some_and(|role| role.value == Role::Provider)
    }

    /// Its role, written -- or `consumer`, the default, at the line of the
    /// network it is on.
    #[must_use]
    pub fn role(&self) -> Spanned<Role> {
        self.role
            .clone()
            .unwrap_or_else(|| Spanned::new(Role::Consumer, self.network.defined))
    }
}

/// Read a project file and check it on its own terms: its names, its sites,
/// its networks and its machines.
///
/// # Errors
///
/// [`Error`] naming the file, the line and the column.
pub fn read(path: &str, source: &str) -> Result<Project, Error> {
    read_with(path, source, &Scope::default())
}

/// Read a project file as [`read`] does, each `${name}` in it the value
/// `scope` gives its variable (decision 0282, T1-T5).
///
/// # Errors
///
/// As [`read`], and where a `${` names no variable of the file, or one
/// whose value `scope` does not give.
pub fn read_with(path: &str, source: &str, scope: &Scope<'_>) -> Result<Project, Error> {
    let (mut project, used): (Project, _) = crate::substitution::read(path, source, scope)?;
    project.used = used;
    project.ends = last_line(source);
    project.check(path)?;
    crate::nothing_written(path, source)?;
    // After the check, which knows a pair by its name: everything after
    // reads its two members.
    let networks: Vec<String> = project
        .networks
        .iter()
        .map(|network| network.name.value.clone())
        .collect();
    project.machines = pair::expanded(path, std::mem::take(&mut project.machines), &networks)?;
    // The workloads and their entries, against the machines as everything
    // after reads them: a pair's two members by their own names. Which
    // machine provides a network is its file's to say, and asked again
    // where the files are read ([`crate::choices::settle`]).
    crate::workload::Platform::of(
        &crate::workload::Context::of(&project, &[]),
        &[crate::workload::Declared::by_the_project(&project, path)],
    )?;
    Ok(project)
}

impl Project {
    /// The site a machine is at: its entry's, or the project's one -- none
    /// in a project that declares none, whose machines keep UTC.
    ///
    /// # Errors
    ///
    /// A site no site of the project's is, or none where there are several.
    pub fn site_of(&self, path: &str, machine: &Entry) -> Result<Option<&Site>, Error> {
        let known = || {
            self.sites
                .iter()
                .map(|site| site.name.value.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        match (&machine.site, &self.sites[..]) {
            (Some(named), sites) => sites
                .iter()
                .find(|site| site.name.value == named.value)
                .map(Some)
                .ok_or_else(|| {
                    refused(
                        path,
                        at(named),
                        "machines.site",
                        (
                            "a site the project does not have",
                            "one of the project's sites",
                        ),
                        format!("{:?}; the sites are {}", named.value, known()),
                        "declare the site under `sites`, or name one that is there",
                    )
                }),
            (None, []) => Ok(None),
            (None, [one]) => Ok(Some(one)),
            (None, _) => Err(refused(
                path,
                at(&machine.name),
                "machines.site",
                (
                    "a machine at no site, in a project of several",
                    "the site it is at",
                ),
                format!("no site; the sites are {}", known()),
                "where a project has one site every machine is at it; with several, each says \
                 which",
            )),
        }
    }

    /// What `act` makes of the project's machines and sites, by name: what
    /// an administrator's right is held on (decision 0096).
    pub fn with_places<T>(
        &self,
        act: impl FnOnce(crate::schema::administrators::Places<'_>) -> T,
    ) -> T {
        // A pair once, by its name: what the project file names it by.
        let mut known: Vec<String> = Vec::with_capacity(self.machines.len());
        for name in self.machines.iter().map(Entry::known_as) {
            if !known.contains(&name) {
                known.push(name);
            }
        }
        let machines: Vec<&str> = known.iter().map(String::as_str).collect();
        let sites: Vec<&str> = self
            .sites
            .iter()
            .map(|site| site.name.value.as_str())
            .collect();
        act(crate::schema::administrators::Places {
            machines: &machines,
            sites: &sites,
        })
    }

    /// What the admission of `entry`, of this project read from `path`,
    /// appoints them to (decision 0096).
    ///
    /// # Errors
    ///
    /// As [`crate::schema::administrators::appointment`].
    pub fn appointment(
        &self,
        path: &str,
        entry: &crate::schema::administrators::Administrator,
    ) -> Result<atomos_vault::administrator::Appointment, Error> {
        self.with_places(|places| crate::schema::administrators::appointment(path, entry, places))
    }

    /// Every administrator this project, read from `path`, admits, with the
    /// rights their admission grants: what the vault's one authorisation of
    /// a signer is held to
    /// ([`atomos_vault::administrator::signing_administrator`]).
    ///
    /// Read from a project its own check passed: an entry not admitted is
    /// none of them.
    #[must_use]
    pub fn admitted(&self, path: &str) -> Vec<atomos_vault::administrator::Admitted> {
        self.administrators
            .iter()
            .filter(|entry| entry.admitted.is_some())
            .filter_map(|entry| {
                Some(atomos_vault::administrator::Admitted {
                    administrator: crate::schema::administrators::read(path, entry).ok()?,
                    rights: self.appointment(path, entry).ok()?.rights,
                })
            })
            .collect()
    }

    /// The machine that asks a test, where its `machine` names one.
    pub(super) fn asked_from_a_machine(
        &self,
        test: &crate::schema::operator_tests::Test,
    ) -> Option<&Entry> {
        let asking = test.by.as_ref()?;
        self.machines
            .iter()
            .find(|entry| entry.name.value == asking.value)
    }

    /// The project's network of that name.
    #[must_use]
    pub fn network(&self, name: &str) -> Option<&ProjectNetwork> {
        self.networks
            .iter()
            .find(|network| network.name.value == name)
    }
}

/// Read an image file ([`ImageFile`]): what the machine is and does,
/// with each network it is on an [`Attachment`].
///
/// # Errors
///
/// [`Error`] naming the file, the line and the column -- for a field the
/// file does not take, among them what is its entry's or the project's to
/// say, with the keys it takes.
pub fn image(path: &str, source: &str) -> Result<ImageFile, Error> {
    image_with(path, source, &Scope::default())
}

/// Read an image file as [`image`] does, each `${name}` in it the value
/// `scope` gives its variable -- the file's own, or its project's (decision
/// 0282, T1-T5).
///
/// # Errors
///
/// As [`image`], and where a `${` names no variable known in the file, or
/// one whose value `scope` does not give, and where the file declares a
/// variable of a name its project's has.
pub fn image_with(path: &str, source: &str, scope: &Scope<'_>) -> Result<ImageFile, Error> {
    let (mut machine, used): (ImageFile, _) = crate::substitution::read(path, source, scope)?;
    machine.used = used;
    machine.settle(path)?;
    crate::schema::storage::lay_out_holds(source, &mut machine.pools);
    machine.written_empty = crate::nothing_written(path, source).err().map(Box::new);
    machine.ends = last_line(source);
    Ok(machine)
}

/// The last line of `source` that holds anything: where a line added at
/// the end of the file goes after.
fn last_line(source: &str) -> u64 {
    let lines = source
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .last()
        .map_or(0, |(index, _)| index + 1);
    u64::try_from(lines).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::{TargetSecurityLevel, read};

    /// A project of one site and one machine, its network `hall` given
    /// `target`.
    fn project(target: &str) -> Result<super::Project, crate::error::Error> {
        read(
            "atomos.project.yaml",
            &format!(
                "name: lone\norganisation: Example studio\ntitle: The studio's machine\n\
                 language: en\nsites:\n  - name: studio\n    timezone: UTC\n    people: 2\n\
                 machines:\n  - name: ws01\n    instances: one\nnetworks:\n  - name: hall\n    \
                 range: 192.168.40.0/24\n    internet: outbound\n    \
                 target_security_level: {target}\n"
            ),
        )
    }

    /// Verifies: REQ-COMPLIANCE-22. Technique: boundary (0, 1, 4, 5, -1)
    /// and partition (a word). Oracle: specification -- IEC 62443-3-3's
    /// levels a target is set to are 1 to 4, level 0 asks nothing, and the
    /// reader says what a target is where it refuses one.
    ///
    /// Class: P.
    #[test]
    fn a_network_s_target_security_level_is_one_to_four() {
        for level in TargetSecurityLevel::ALL {
            let read = project(&level.number().to_string()).expect("a target");
            let hall = read.networks.first().expect("hall");
            assert_eq!(hall.target_security_level, Some(level));
        }
        for written in ["0", "5", "-1", "three"] {
            let refused = project(written).expect_err(written);
            let said = atomos_error::said(&refused);
            assert!(
                said.contains(TargetSecurityLevel::EXPECTED),
                "{written}: {said}"
            );
        }
        assert_eq!(TargetSecurityLevel::of(0), None);
        assert_eq!(TargetSecurityLevel::of(3), Some(TargetSecurityLevel::Three));
    }
}
