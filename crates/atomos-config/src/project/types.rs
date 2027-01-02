// SPDX-License-Identifier: Apache-2.0

//! The project file's types and their reading: the project file,
//! `atomos.project.yaml` -- its sites, its networks, its machines' entries --
//! and a machine's own file, each read into its type, with the questions a
//! read project answers of itself (a machine's site, an administrator's
//! appointment).

use std::collections::BTreeSet;

use atomos_yaml::Spanned;
use serde::Deserialize;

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
    /// Described in [`Self::BLOCK`] as `name`.
    pub name: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `description`.
    #[serde(default)]
    pub description: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `organisation`.
    ///
    /// Q-504; its absence, decision 0314.
    #[serde(default)]
    pub organisation: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `title`.
    ///
    /// Q-504; its absence, decision 0314.
    #[serde(default)]
    pub title: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `language`.
    ///
    /// A BCP 47 tag (RFC 5646), Q-504.
    #[serde(default)]
    pub language: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `emergency_contacts`.
    ///
    /// Q-504, Q-489: optional.
    #[serde(default)]
    pub emergency_contacts: Vec<EmergencyContact>,
    /// Described in [`Self::BLOCK`] as `variables`.
    ///
    /// Decision 0282, T4.
    #[serde(default)]
    pub variables: Vec<Spanned<Variable>>,
    /// The names of the variables this file uses: its own, each of which
    /// is used here or in an image file ([`assemble_every`](super::assemble_every)).
    #[serde(skip)]
    pub used: BTreeSet<String>,
    /// Described in [`Self::BLOCK`] as `domain`.
    #[serde(default)]
    pub domain: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `sites`.
    ///
    /// A choice, one site at least (Q-518).
    #[serde(default)]
    pub sites: Vec<Site>,
    /// Described in [`Self::BLOCK`] as `networks`.
    #[serde(default)]
    pub networks: Vec<ProjectNetwork>,
    /// Described in [`Self::BLOCK`] as `machines`.
    pub machines: Vec<Entry>,
    /// Described in [`Self::BLOCK`] as `plane`.
    ///
    /// Q-511, Q-621, Q-622; [`super::plane`]. Its absence: a network served
    /// is no reason (D-20261229-2348-3), nor are the project's
    /// administrators, however many (D-20261227-1526-31).
    #[serde(default)]
    pub plane: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `acknowledge`.
    #[serde(default)]
    pub acknowledge: Vec<Acknowledgement>,
    /// Described in [`Self::BLOCK`] as `tests`.
    ///
    /// Round 15.
    #[serde(default)]
    pub tests: Vec<crate::schema::operator_tests::Test>,
    /// Described in [`Self::BLOCK`] as `links`.
    ///
    /// Round 15, Q-274.
    #[serde(default)]
    pub links: Vec<Link>,
    /// Described in [`Self::BLOCK`] as `backup`.
    ///
    /// Q-454: choices, written where a pool of the project holds backups
    /// (Q-518).
    #[serde(default)]
    pub backup: Option<Spanned<crate::schema::backup::Settings>>,
    /// Described in [`Self::BLOCK`] as `administrators`.
    ///
    /// Decision 0057.
    #[serde(default)]
    pub administrators: Vec<crate::schema::administrators::Administrator>,
    /// Described in [`Self::BLOCK`] as `recovery`.
    ///
    /// Q-384.
    #[serde(default)]
    pub recovery: Option<crate::schema::recovery::Recovery>,
    /// Described in [`Self::BLOCK`] as `host_keys`.
    ///
    /// Decision 0268.
    #[serde(default)]
    pub host_keys: Vec<HostKey>,
    /// Described in [`Self::BLOCK`] as `revoked_host_keys`.
    ///
    /// Decision 0268.
    #[serde(default)]
    pub revoked_host_keys: Vec<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `passwords`.
    ///
    /// Decision 0270.
    #[serde(default)]
    pub passwords: Option<crate::schema::passwords::Passwords>,
    /// Described in [`Self::BLOCK`] as `roles`.
    ///
    /// Q-356: the catalogue Identity's assignments name at run time
    /// (roadmap M6.10); until then a written `roles` is the held finding
    /// `unbuilt-roles`.
    #[serde(default)]
    pub roles: Vec<crate::schema::roles::Role>,
    /// Described in [`Self::BLOCK`] as `brake`.
    ///
    /// Decision 0097.
    #[serde(default)]
    pub brake: Option<crate::schema::brake::Brake>,
    /// Described in [`Self::BLOCK`] as `use`.
    ///
    /// Removed: [`crate::schema::removed::UseOfFeeds`].
    #[serde(default, rename = "use")]
    pub usage: crate::schema::removed::Removed<crate::schema::removed::UseOfFeeds>,
    /// Described in [`Self::BLOCK`] as `allowances`.
    ///
    /// Their one home: decision 0089; decision 0282's layout, L4.
    #[serde(default)]
    pub allowances: Vec<crate::schema::dns::Allowance>,
    /// Described in [`Self::BLOCK`] as `cryptographic_exceptions`.
    ///
    /// Decision 0066 as amended, D-20261227-2253-12, Q-412.
    #[serde(default)]
    pub cryptographic_exceptions: Vec<crate::schema::cryptography::CryptographicException>,
    /// Described in [`Self::BLOCK`] as `time`.
    ///
    /// A choice written where a machine of the project takes time from the
    /// internet (Q-150, Q-518).
    #[serde(default)]
    pub time: Option<Spanned<crate::schema::time::Time>>,
    /// Described in [`Self::BLOCK`] as `threats`.
    ///
    /// A choice written where a machine of the project resolves upstream or
    /// forwards (Q-496, Q-518, decision 0100).
    #[serde(default)]
    pub threats: Option<Spanned<Vec<crate::schema::threats::Threat>>>,
    /// Described in [`Self::BLOCK`] as `location`.
    ///
    /// Decision 0201.
    #[serde(default)]
    pub location: Option<Spanned<crate::schema::location::Location>>,
    /// Described in [`Self::BLOCK`] as `cache`.
    ///
    /// The owner, 2026-12-15.
    #[serde(default)]
    pub cache: Option<crate::schema::cache::Cache>,
    /// Described in [`Self::BLOCK`] as `telemetry`.
    ///
    /// Roadmap M7.5.
    #[serde(default)]
    pub telemetry: Option<Spanned<crate::schema::telemetry::Telemetry>>,
    /// Described in [`Self::BLOCK`] as `retention`.
    ///
    /// Decision 0160: choices, each written where the project keeps a kind
    /// of data of its class (Q-518).
    #[serde(default)]
    pub retention: Option<Spanned<crate::schema::retention::Retention>>,
    /// Described in [`Self::BLOCK`] as `firewall`.
    ///
    /// Removed: [`crate::schema::removed::ProjectFirewall`].
    #[serde(default)]
    pub firewall: crate::schema::removed::Removed<crate::schema::removed::ProjectFirewall>,
    /// Described in [`Self::BLOCK`] as `proprietary`.
    ///
    /// Removed: [`crate::schema::removed::Proprietary`].
    #[serde(default)]
    pub proprietary: crate::schema::removed::Removed<crate::schema::removed::Proprietary>,
    /// Described in [`Self::BLOCK`] as `workloads`.
    ///
    /// Roadmap M5.87.
    #[serde(default)]
    pub workloads: Vec<crate::schema::workloads::Workload>,
    /// Described in [`Self::BLOCK`] as `database_clusters`.
    ///
    /// Entries of their own, created by their lines and by nothing else.
    #[serde(default)]
    pub database_clusters: Vec<crate::schema::database_clusters::DatabaseCluster>,
    /// Described in [`Self::BLOCK`] as `key_value_stores`.
    #[serde(default)]
    pub key_value_stores: Vec<crate::schema::key_value_stores::KeyValueStore>,
    /// Described in [`Self::BLOCK`] as `buckets`.
    #[serde(default)]
    pub buckets: Vec<crate::schema::buckets::Bucket>,
    /// Described in [`Self::BLOCK`] as `volumes`.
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
                )
                .naming("a project's name"),
                Field::of(
                    description,
                    "description",
                    Kind::Fact,
                    Absence::Nothing("none: the project is known by its name alone"),
                    "What the project is, on one line, for a person who reads its file.",
                )
                .naming("a line of text"),
                Field::of(
                    organisation,
                    "organisation",
                    Kind::Fact,
                    Absence::Nothing(
                        "none is assumed: `atomos validate` refuses a project without it, but a \
                            lone machine's, all at once with the line to copy and nothing \
                            recommended: only the project knows it",
                    ),
                    "The organisation the project is of, as it names itself: the first line of \
                        the project's release document.",
                )
                .commented("the organisation the project is of, as it names itself")
                .naming("an organisation's name"),
                Field::of(
                    title,
                    "title",
                    Kind::Fact,
                    Absence::Nothing(
                        "none is assumed: `atomos validate` refuses a project without it, but a \
                            lone machine's, all at once with the line to copy and nothing \
                            recommended: only the project knows it",
                    ),
                    "The project's title for a human reader, on one line: the title of its \
                        release document.",
                )
                .commented("the project's title for a reader: the release document's")
                .naming("a title"),
                Field::of(
                    language,
                    "language",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: in every project but a lone machine's; `en` is \
                            recommended, the language a reader anywhere is likeliest to read",
                    ),
                    "The organisation's language, `en` or `de-DE`: the language the first page \
                        of the project's release document is written in.",
                )
                .commented("the organisation's language, a BCP 47 tag: its documents'")
                .naming("a BCP 47 language tag")
                .recommending(crate::choices::recommended_language),
                Field::of(
                    emergency_contacts,
                    "emergency_contacts",
                    Kind::List,
                    Absence::Nothing(
                        "none: the release document names nobody to reach in an emergency",
                    ),
                    "Whom to reach in an emergency, each by the duty they hold and never by a \
                        person's name, with a telephone number, a mailbox or both: whom the \
                        project's release document names.",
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
                    "The one domain name the project's instance answers to, inside its networks \
                        and from the internet: `home.arpa` for a home.",
                )
                .naming("a DNS name"),
                Field::of(
                    sites,
                    "sites",
                    Kind::List,
                    Absence::Nothing(
                        "choice-not-written: a project writes its sites, each its clock",
                    ),
                    "The places the project's machines are at, each with its clock: one site at \
                        least, and a cloud project's keeps `UTC`.",
                ),
                Field::of(
                    networks,
                    "networks",
                    Kind::List,
                    Absence::Nothing("none, and no network at all"),
                    "Every network of the project, once.",
                ),
                Field::of(
                    machines,
                    "machines",
                    Kind::List,
                    Absence::Refused("a project of no machine builds nothing"),
                    "Every machine of the project: its name, its file, its site and how many \
                        there are.",
                ),
                Field::of(
                    plane,
                    "plane",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: in a managed project -- a machine of it offers a \
                            service, ends a site link or holds its site's backups, or a site of \
                            it runs a cluster; a network served is no reason, nor a WireGuard \
                            access whose peers the project writes, nor are its administrators, \
                            however many -- the single machine, or the router pair's member by \
                            its own name, its atomos Management Plane runs on, whole and \
                            indivisible; the refusal proposes the machine the placement model \
                            picks, which depends on the project -- no desktop session, off the \
                            perimeter, a redundant pool, never asleep -- and a class, a router \
                            pair by the pair's name or an unknown machine is refused at its \
                            line; nothing in an image project, which a plane written makes a \
                            managed one",
                    ),
                    "The machine the project's atomos Management Plane runs on, whole, by its \
                        name -- a single machine, or one member of a router pair, `<pair>-a` or \
                        `<pair>-b`: written in a managed project, and making one of a project \
                        that writes it.",
                )
                .commented("where the atomos Management Plane runs, whole")
                .naming("a machine's name"),
                Field::of(
                    acknowledge,
                    "acknowledge",
                    Kind::List,
                    Absence::Nothing(
                        "none: nothing acknowledged, so each held warning a line of this file \
                            raises stops the build",
                    ),
                    "The warnings the project file's lines raise, for any of its machines, that \
                        it knows of -- what a machine's own lines raise is acknowledged in its \
                        file.",
                ),
                Field::of(
                    tests,
                    "tests",
                    Kind::List,
                    Absence::Nothing(
                        "none: no test of the operator's own; atomos's own claims are asked all \
                            the same",
                    ),
                    "The operator's own tests of the project's machines, each saying which with \
                        `on`.",
                ),
                Field::of(
                    links,
                    "links",
                    Kind::List,
                    Absence::Nothing("none: no tunnel between sites"),
                    "The project's WireGuard tunnels between sites, each joining two single \
                        machines that provide their sites' networks, declared once and carried by \
                        both ends.",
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
                        a backup: written where a pool of the project holds backups.",
                ),
                Field::of(
                    administrators,
                    "administrators",
                    Kind::Record,
                    Absence::Nothing(
                        "none: nobody is an administrator; atomos's admin commands write each one",
                    ),
                    "The project's administrators, each with their key: the one list of who is \
                        one.",
                ),
                Field::of(
                    recovery,
                    "recovery",
                    Kind::Record,
                    Absence::Nothing("none, before `atomos admin init` makes the recovery key"),
                    "The project's one recovery key: its public half, who vouched for it, and \
                        every use of it.",
                ),
                Field::of(
                    host_keys,
                    "host_keys",
                    Kind::List,
                    Absence::Nothing(
                        "none: no machine is certified, and every client that trusts the project's \
                            SSH host authority refuses its key -- the project's machines, and each \
                            administrator's computer `atomos ssh trust` wrote for; a client \
                            without the authority asks about it, as OpenSSH does unless told \
                            otherwise",
                    ),
                    "Each single machine's SSH host key, as an administrator vouched for it: what \
                        the project's SSH host authority certifies.",
                ),
                Field::of(
                    revoked_host_keys,
                    "revoked_host_keys",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: no key revoked; `atomos ssh revoke` moves a machine's key here",
                    ),
                    "The SSH host keys the project revoked, as OpenSSH writes them: every machine \
                        and every administrator's client refuses each, certified or not.",
                )
                .naming("OpenSSH public keys"),
                Field::of(
                    passwords,
                    "passwords",
                    Kind::Part,
                    Absence::Standard(
                        "the standard, NIST SP 800-63B-4's, for every password a person of the \
                            project chooses: fifteen characters at least, up to 120 of all of \
                            Unicode in its normal form, no rule of composition, no expiry, the \
                            shipped list of compromised passwords and a growing wait after \
                            failures that never locks for good",
                    ),
                    "The one policy for every password a person of the project chooses, written \
                        only where it departs from the standard.",
                ),
                Field::of(
                    roles,
                    "roles",
                    Kind::List,
                    Absence::Nothing("none: the project declares no role"),
                    "The roles the project's people may hold, each declared once by its name and \
                        what it is for.",
                ),
                Field::of(
                    brake,
                    "brake",
                    Kind::Part,
                    Absence::Standard(
                        "the standard: atomos's limits for every class of security-critical acts, \
                            for one administrator and for the project",
                    ),
                    "The velocity brake: for each class of security-critical acts, how many one \
                        administrator, and all administrators together, may make in an hour and \
                        in a day before the next waits for an approval.",
                ),
                Field::removed(usage),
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
                        each names.",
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
                            itself fetches from, which it approves without an exception",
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
                        time from the internet keeps its clock by, over NTS.",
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
                    "The threat feeds the project takes, for the resolver and the firewall alike.",
                ),
                Field::removed(proprietary),
                Field::of(
                    location,
                    "location",
                    Kind::Part,
                    Absence::Unwritten(
                        "choice-not-written: where a machine of the project has a desktop session, \
                            its `lookup`; refused where none has",
                    ),
                    "How the project's desktops find out where they are: the service they ask, \
                        and the key it needs.",
                ),
                Field::of(
                    cache,
                    "cache",
                    Kind::Part,
                    Absence::Standard(
                        "the standard: no cap -- the build machine's cache keeps what an image, a \
                            project or a record still uses, and nothing else",
                    ),
                    "How much of the build machine's cache what the project's own builds alone \
                        use may take.",
                ),
                Field::of(
                    telemetry,
                    "telemetry",
                    Kind::Feature,
                    Absence::Nothing("none: no machine ships its journal"),
                    "Where the project's machines ship their journals: the OpenTelemetry \
                        receiver they reach over OTLP/HTTP.",
                ),
                Field::of(
                    retention,
                    "retention",
                    Kind::Part,
                    Absence::Unwritten(
                        "choice-not-written: in every project, with the period of each class of \
                            data it keeps a kind of -- the security evidence's in every one, its \
                            machines keeping their journals",
                    ),
                    "How long the project keeps each class of the data its machines hold: a \
                        period for each class it keeps a kind of data of.",
                ),
                Field::removed(firewall),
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
    /// Described in [`Self::BLOCK`] as `name`.
    pub name: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `timezone`.
    pub timezone: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `country`.
    ///
    /// Q-067, Q-518.
    #[serde(default)]
    pub country: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `position`.
    ///
    /// Decision 0201, amended 2026-12-22.
    #[serde(default)]
    pub position: Option<Spanned<crate::schema::location::Position>>,
    /// Described in [`Self::BLOCK`] as `rooms`.
    ///
    /// Decision 0201.
    #[serde(default)]
    pub rooms: Vec<crate::schema::location::Room>,
    /// Described in [`Self::BLOCK`] as `power_feeds`.
    ///
    /// Assumed where not written: [`crate::schema::location::POWER_FEEDS`]
    /// (Q-613).
    #[serde(default)]
    pub power_feeds: Option<Spanned<u8>>,
    /// Described in [`Self::BLOCK`] as `people`.
    ///
    /// Required by the owner's decision of 2026-12-20, amending decision
    /// 0084: the input of the continuity model's derivations. Read through
    /// [`crate::choices`], which refuses a site without it.
    #[serde(default)]
    pub people: Option<Spanned<u32>>,
    /// Described in [`Self::BLOCK`] as `hours`.
    ///
    /// Decision 0084; assumed `always` where not written (rules.md, D5).
    #[serde(default)]
    pub hours: Option<Spanned<crate::schema::weekly_time::WeeklyTime>>,
    /// Described in [`Self::BLOCK`] as `cluster`.
    ///
    /// Roadmap M5.1, decision 0148: one cluster per site at most (Q-361).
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
                    "The site's name.",
                )
                .naming("a site's name"),
                Field::of(
                    timezone,
                    "timezone",
                    Kind::Fact,
                    Absence::Refused("the site's clock, the one thing a site is for"),
                    "The time zone of a site, the clock every machine at it keeps, by its name in \
                        the IANA time zone database: `Europe/Berlin`, `UTC`.",
                )
                .commented("the machines' clocks: the zone they stand in")
                .naming("an IANA time zone name"),
                Field::of(
                    country,
                    "country",
                    Kind::Fact,
                    Absence::Derived(
                        "derived from the timezone where tzdata names it one country's alone, else \
                            00, the world domain; refused where a machine at the site has a radio \
                            and the zone is several countries'",
                    ),
                    "The country a site is in, written where its time zone is several countries' \
                        and a radio is at it: the regulatory domain its radios obey.",
                )
                .naming("an ISO 3166-1 alpha-2 country code"),
                Field::of(
                    position,
                    "position",
                    Kind::Feature,
                    Absence::Nothing(
                        "none: the project keeps no position of the site for managing its \
                            machines; an application's position never comes from it either way",
                    ),
                    "Where the site is, and the radius its machines are within: the project's own \
                        data for managing its machines -- the fleet, the risk analysis, physical \
                        security -- and never the position an application is given.",
                ),
                Field::of(
                    rooms,
                    "rooms",
                    Kind::List,
                    Absence::Nothing(
                        "none: no part of the site is told apart, and its machines' entries name \
                            no room",
                    ),
                    "The parts of a site -- server rooms, floors, buildings -- each a failure \
                        domain a machine's entry may name as its `room`, with the project's own \
                        position of each where one is written.",
                ),
                Field::of(
                    power_feeds,
                    "power_feeds",
                    Kind::Fact,
                    Absence::Assumed(
                        "assumed one: atomos cannot know how many independent power feeds \
                            supply the site's machines that name no room, and where machines \
                            others depend on draw from one the risk analysis raises \
                            `single-power-feed` in proportion; refused at none",
                    ),
                    "How many independent power feeds supply the site's machines that name no \
                        room.",
                ),
                Field::of(
                    people,
                    "people",
                    Kind::Fact,
                    Absence::Nothing(
                        "none is assumed: `atomos validate` refuses a site without it, all at once \
                            with the line to copy: only the project knows how many people work \
                            from the site, the headcount the continuity model weighs an outage by",
                    ),
                    "How many people work from a site, its headcount, which the continuity model \
                        weighs an outage by.",
                )
                .commented("how many people work from the site"),
                Field::of(
                    hours,
                    "hours",
                    Kind::Fact,
                    Absence::Assumed(
                        "`always`: assuming closing hours would make an outage look free",
                    ),
                    "When a site's people work, a weekly time, `monday-friday 07:00-19:00`, within \
                        which the continuity model counts an outage's hours.",
                ),
                Field::of(
                    cluster,
                    "cluster",
                    Kind::Feature,
                    Absence::Nothing(
                        "none: the site runs no cluster, and no machine of it runs k3s",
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
    /// Described in [`Self::BLOCK`] as `name`.
    pub name: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `range`.
    #[serde(default)]
    pub range: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `internet`.
    ///
    /// Q-330.
    #[serde(default)]
    pub internet: Option<Spanned<Internet>>,
    /// Described in [`Self::BLOCK`] as `vlan`.
    #[serde(default)]
    pub vlan: Option<Spanned<u16>>,
    /// Described in [`Self::BLOCK`] as `subdomain`.
    ///
    /// Decision 0076.
    #[serde(default)]
    pub subdomain: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `isolation`.
    ///
    /// Q-492.
    #[serde(default)]
    pub isolation: Option<Spanned<Isolation>>,
    /// Described in [`Self::BLOCK`] as `rate`.
    ///
    /// Roadmap M5.64.
    #[serde(default)]
    pub rate: Option<Spanned<crate::schema::units::Rate>>,
    /// Described in [`Self::BLOCK`] as `upload`.
    #[serde(default)]
    pub upload: Option<Spanned<crate::schema::units::Rate>>,
    /// Described in [`Self::BLOCK`] as `download`.
    #[serde(default)]
    pub download: Option<Spanned<crate::schema::units::Rate>>,
    /// Described in [`Self::BLOCK`] as `connections`.
    ///
    /// Roadmap M5.64.
    #[serde(default)]
    pub connections: Option<Spanned<crate::schema::firewall::Connections>>,
    /// Described in [`Self::BLOCK`] as `dhcp`.
    #[serde(default)]
    pub dhcp: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `without`.
    ///
    /// Roadmap M3.172.
    #[serde(default)]
    pub without: Option<Spanned<Vec<Spanned<crate::schema::networks::Served>>>>,
    /// Described in [`Self::BLOCK`] as `wifi`.
    #[serde(default)]
    pub wifi: Option<Wifi>,
    /// Described in [`Self::BLOCK`] as `wireguard`.
    ///
    /// Said at the tunnel's first line, the one below `wireguard:`.
    #[serde(default)]
    pub wireguard: Option<Spanned<Tunnelled>>,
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
            ),
            None => (
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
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
                    "The network's name, which its interface takes.",
                )
                .naming("a network's name"),
                Field::of(
                    range,
                    "range",
                    Kind::Fact,
                    Absence::Nothing(
                        "none, where somebody else runs it and hands out an address on it",
                    ),
                    "A project network's addresses as an IPv4 prefix, `192.168.10.0/24`; on a \
                        network somebody else runs, where it is said: what an inward service is \
                        accepted from where the internet is behind it, and where it is not, what \
                        the lease's table answers for beside the private ranges.",
                )
                .naming("an IPv4 prefix"),
                Field::of(
                    internet,
                    "internet",
                    Kind::Fact,
                    Absence::Nothing(
                        "none, where a machine of the project provides the network; where none \
                            does, refused: only its provider knows, and `none` would be the less \
                            careful answer",
                    ),
                    "What the internet is to a network, for every machine on it.",
                ),
                Field::of(
                    vlan,
                    "vlan",
                    Kind::Fact,
                    Absence::Nothing("none: its frames are untagged"),
                    "A network's VLAN identifier, the IEEE 802.1Q VID its frames are tagged with.",
                ),
                Field::of(
                    subdomain,
                    "subdomain",
                    Kind::Consequence,
                    Absence::Derived(
                        "the network's name, where its provider hands addresses out; none where it \
                            hands none out",
                    ),
                    "The subdomain of the project's domain a network's own names are under, as \
                        its labels below the domain: `office` for `office.example.com`.",
                )
                .naming("a name below the project's domain"),
                Field::of(
                    isolation,
                    "isolation",
                    Kind::Standard,
                    Absence::Standard(
                        "clients, the standard: its provider keeps its clients apart, and one \
                            reaches another only on what a machine of the project there opens to \
                            it; written only as `none`, which lets them reach each other \
                            unfiltered (`clients-not-isolated`); `clients` written states \
                            nothing, and is refused",
                    ),
                    "What a network keeps apart: its clients, unless written `none`, where they \
                        reach each other as hosts on one wire do.",
                ),
                Field::of(
                    rate,
                    "rate",
                    Kind::Narrowing,
                    Absence::Nothing("none, not held"),
                    "A limit on what the network's clients start through its provider, every \
                        route from it taken together, each way alike.",
                ),
                Field::of(
                    upload,
                    "upload",
                    Kind::Narrowing,
                    Absence::Nothing("none, not held"),
                    "What the network's clients may send through the routes from it, held apart.",
                ),
                Field::of(
                    download,
                    "download",
                    Kind::Narrowing,
                    Absence::Nothing("none, not held"),
                    "What may come back to the network's clients through the routes from it, held \
                        apart.",
                ),
                Field::of(
                    connections,
                    "connections",
                    Kind::Part,
                    Absence::Standard("8192 at once and 256 new a second, what every client may"),
                    "What each client of a network may have forwarded through its provider, \
                        connections at once and new ones a second, where it differs from what \
                        every client may.",
                ),
                Field::of(
                    dhcp,
                    "dhcp",
                    Kind::Opening,
                    Absence::Nothing("none, and nothing handed out"),
                    "The run of addresses the network's provider hands out, its first and its \
                        last: `192.168.10.100-192.168.10.200`.",
                )
                .naming("a run of IPv4 addresses"),
                Field::of(
                    without,
                    "without",
                    Kind::Narrowing,
                    Absence::Nothing("none left out: its provider serves DNS and NTP on it"),
                    "What a network's provider does not serve on it of all atomos would: DNS, NTP \
                        or both.",
                ),
                Field::of(
                    wifi,
                    "wifi",
                    Kind::Feature,
                    Absence::Nothing("none: no machine joins it over the air"),
                    "A wireless network the project's machines join, by its SSID and the vault \
                        entry of its passphrase.",
                ),
                Field::of(
                    wireguard,
                    "wireguard",
                    Kind::Feature,
                    Absence::Nothing("none: no device reaches it through a tunnel"),
                    "A network's WireGuard tunnel, whose end is its provider: the devices that \
                        reach the network through it, and the UDP port its provider answers on.",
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
    /// Described in [`Self::BLOCK`] as `port`.
    #[serde(default)]
    pub port: Option<Spanned<u16>>,
    /// Described in [`Self::BLOCK`] as `peers`.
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
            help: "A network devices reach through a WireGuard tunnel: the port its provider \
                answers on, and who may join.",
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
                    "The UDP port the network's provider answers on from the exposed network.",
                ),
                Field::of(
                    peers,
                    "peers",
                    Kind::List,
                    Absence::Refused("a tunnel's devices; a tunnel to nobody is no tunnel"),
                    "The devices that may join a network through its WireGuard tunnel, each with \
                        its name, its address on the network and its public key.",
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
                help: "One machine, with an identity of its own in the project.",
            },
            Word {
                word: "many",
                help: "A class: any number of devices installed from one image, told apart by the \
                    installer.",
            },
            Word {
                word: "pair",
                help: "A router pair: two machines, `<name>-a` and `<name>-b`, built from one \
                    file, that provide its networks together.",
            },
        ]))
    };
}

/// A machine of the project.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Described in [`Self::BLOCK`] as `name`.
    ///
    /// Identity alone, never read for what it says ([`crate::name`]).
    pub name: Spanned<crate::name::MachineName>,
    /// Described in [`Self::BLOCK`] as `file`.
    #[serde(default)]
    pub file: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `site`.
    #[serde(default)]
    pub site: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `room`.
    ///
    /// Decision 0201.
    #[serde(default)]
    pub room: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `power_supplies`.
    ///
    /// Assumed where not written: [`crate::schema::location::POWER_SUPPLIES`].
    /// Another fact than its place's `power_feeds` (decision 0282, one home
    /// per key), the two read together ([`crate::single_points`]; Q-613).
    #[serde(default)]
    pub power_supplies: Option<Spanned<u8>>,
    /// Described in [`Self::BLOCK`] as `instances`.
    ///
    /// No default (round 15, 1.5). A pair: Q-378, decision 0128; a member
    /// is refused where it would be built ([`super::pair::awaiting_vrrp`]).
    pub instances: Spanned<Instances>,
    /// Described in [`Self::BLOCK`] as `physical_access`.
    ///
    /// Removed: [`crate::schema::removed::PhysicalAccess`], decision 0080.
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
                    "The machine's name: a single machine's host name, or a class's name.",
                )
                .naming("a machine's name"),
                Field::of(
                    file,
                    "file",
                    Kind::Fact,
                    Absence::Derived("`<name>.atomos.yaml`, the file named after the machine"),
                    "The machine's image file.",
                )
                .naming("a path relative to the project's directory"),
                Field::of(
                    site,
                    "site",
                    Kind::Fact,
                    Absence::Derived("the project's one site; refused where it has several"),
                    "The site a machine of the project is at, by its name.",
                )
                .naming("a site's name"),
                Field::of(
                    room,
                    "room",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: the machine is in no particular room of its site, its failure \
                            domain the site's; refused where its site has no room of the name",
                    ),
                    "The room of its site a machine is in, by the room's name, where the site \
                        has rooms.",
                )
                .naming("a room's name"),
                Field::of(
                    power_supplies,
                    "power_supplies",
                    Kind::Fact,
                    Absence::Assumed(
                        "assumed one: atomos cannot know how many power supplies of its own the \
                            machine draws through, each on another of its place's feeds; read \
                            together with its place's `power_feeds`, one supply or two on one \
                            feed is one feed, and where others depend on the machine the risk \
                            analysis raises `single-power-feed` in proportion; refused at none",
                    ),
                    "How many power supplies of its own a machine draws through, each on another \
                        of its place's `power_feeds`: a server with one supply on each of a \
                        room's A and B feeds draws through two.",
                ),
                Field::of(
                    instances,
                    "instances",
                    Kind::Fact,
                    Absence::Refused(
                        "how many machines the entry is, which no guess may say: a wrong guess \
                            silently clones one identity or renames a server; a `pair`'s member \
                            names may be no other machine's or network's, the pair provides \
                            only networks with a `range`, its virtual address lies outside the \
                            `dhcp` run and is no other machine's, and a member is read and \
                            checked but refused where its image would be built",
                    ),
                    "How many machines one entry of the project is, written for every entry.",
                ),
                Field::removed(physical_access),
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
    /// Described in [`Self::BLOCK`] as `description`.
    ///
    /// `os-release` names the system, atomos (M24.56).
    #[serde(default)]
    pub description: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `variables`.
    ///
    /// Put into the file as read (decision 0282 T4, section 14b).
    #[serde(default)]
    pub variables: Vec<Spanned<Variable>>,
    /// The names of the variables this file uses: its own, every one of
    /// which it must, and its project's ([`assemble_every`](super::assemble_every)).
    #[serde(skip)]
    pub used: BTreeSet<String>,
    /// Described in [`Self::BLOCK`] as `keyboard`.
    #[serde(default)]
    pub keyboard: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `locale`.
    #[serde(default)]
    pub locale: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `sleep`.
    #[serde(default)]
    pub sleep: Option<Spanned<crate::schema::Sleep>>,
    /// Described in [`Self::BLOCK`] as `packages`.
    #[serde(default)]
    pub packages: Vec<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `files`.
    #[serde(default)]
    pub files: Vec<crate::schema::FileCopy>,
    /// Described in [`Self::BLOCK`] as `users`.
    #[serde(default)]
    pub users: Vec<crate::schema::User>,
    /// Described in [`Self::BLOCK`] as `networks`.
    #[serde(default)]
    pub networks: Vec<Attachment>,
    /// Described in [`Self::BLOCK`] as `bonds`.
    ///
    /// Q-119.
    #[serde(default)]
    pub bonds: Vec<crate::schema::bonds::Bond>,
    /// Described in [`Self::BLOCK`] as `hardware`.
    #[serde(default)]
    pub hardware: Vec<Spanned<crate::schema::hardware::Hardware>>,
    /// Described in [`Self::BLOCK`] as `dns`.
    #[serde(default)]
    pub dns: Option<Spanned<crate::schema::dns::Dns>>,
    /// Described in [`Self::BLOCK`] as `firewall`.
    #[serde(default)]
    pub firewall: crate::schema::firewall::Firewall,
    /// Described in [`Self::BLOCK`] as `tests`.
    ///
    /// Q-186.
    #[serde(default)]
    pub tests: Vec<crate::schema::operator_tests::Test>,
    /// Described in [`Self::BLOCK`] as `kiosk`.
    #[serde(default)]
    pub kiosk: Option<Spanned<crate::schema::kiosk::Kiosk>>,
    /// Described in [`Self::BLOCK`] as `desktop`.
    ///
    /// Q-465.
    #[serde(default)]
    pub desktop: Option<Spanned<crate::schema::desktop::Desktop>>,
    /// Described in [`Self::BLOCK`] as `ssh`.
    #[serde(default)]
    pub ssh: Option<crate::schema::Ssh>,
    /// Described in [`Self::BLOCK`] as `diagnostics`.
    ///
    /// Decision 0352.
    #[serde(default)]
    pub diagnostics: Option<Spanned<crate::schema::diagnostics::Diagnostics>>,
    /// Described in [`Self::BLOCK`] as `dyndns`.
    ///
    /// Q-135.
    #[serde(default)]
    pub dyndns: Option<crate::schema::dyndns::Dyndns>,
    /// Described in [`Self::BLOCK`] as `postgres`.
    ///
    /// Removed: [`crate::schema::removed::Postgres`] (Q-362).
    #[serde(default)]
    pub postgres: crate::schema::removed::Removed<crate::schema::removed::Postgres>,
    /// Described in [`Self::BLOCK`] as `services`.
    ///
    /// M3.22, Q-314.
    #[serde(default)]
    pub services: Vec<crate::schema::services::Service>,
    /// Described in [`Self::BLOCK`] as `vault`.
    ///
    /// Q-123: required once anything needs a vault.
    #[serde(default)]
    pub vault: Option<Spanned<crate::schema::vault::Vault>>,
    /// Described in [`Self::BLOCK`] as `pools`.
    #[serde(default)]
    pub pools: Vec<crate::schema::storage::Pool>,
    /// Described in [`Self::BLOCK`] as `mounts`.
    #[serde(default)]
    pub mounts: crate::schema::removed::Removed<crate::schema::removed::Mounts>,
    /// Described in [`Self::BLOCK`] as `journal`.
    ///
    /// Removed: [`crate::schema::removed::Journal`]; the project's
    /// `retention` says how long the journal keeps (decision 0160).
    #[serde(default)]
    pub journal: crate::schema::removed::Removed<crate::schema::removed::Journal>,
    /// Described in [`Self::BLOCK`] as `file_cache`.
    ///
    /// A choice on a machine with a pool (Q-518).
    #[serde(default)]
    pub file_cache: Option<Spanned<crate::schema::units::Share>>,
    /// Described in [`Self::BLOCK`] as `target`.
    #[serde(default)]
    pub target: Option<Spanned<crate::schema::Target>>,
    /// Described in [`Self::BLOCK`] as `updates`.
    ///
    /// Decision 0098, amended by 0100: a choice where it applies.
    #[serde(default)]
    pub updates: Option<Spanned<crate::schema::update::Updates>>,
    /// Described in [`Self::BLOCK`] as `acknowledge`.
    ///
    /// Q-225.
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
            help: "An image file, `<name>.atomos.yaml`: what one image is and does, which one \
                machine or many devices install. Its name, its site, how many there are, the \
                networks themselves, the domain, the clock and the country are the project file's, \
                and refused here.",
            closed: true,
            fields: &[
                Field::of(
                    description,
                    "description",
                    Kind::Fact,
                    Absence::Nothing("none: the machine is known to a person by its name alone"),
                    "The machine's name for a person, on one line: `PRETTY_HOSTNAME` in \
                        `/etc/machine-info`.",
                )
                .naming("a line of text"),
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
                    "Console and X keyboard layout, e.g. `de`.",
                )
                .commented("the console's layout, for a passphrase typed at boot")
                .naming("an XKB layout name")
                .recommending(crate::choices::recommended_keyboard),
                Field::of(
                    locale,
                    "locale",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on every machine; C.UTF-8 is recommended",
                    ),
                    "Locale, e.g. `de_DE.UTF-8`.",
                )
                .commented("messages and formats; a person's language where people use it")
                .naming("a locale name")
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
                    "Whether the machine may sleep, `allowed` or `never`, where it provides \
                        nothing.",
                )
                .commented(
                    "lid, keys and idle time may suspend it; a machine that provides anything \
                        never sleeps (derived)",
                )
                .recommending(crate::choices::recommended_sleep),
                Field::of(
                    packages,
                    "packages",
                    Kind::Fact,
                    Absence::Nothing("none: no Debian package beyond the image's own"),
                    "Debian packages to install on the machine, without the packages they \
                        recommend.",
                )
                .naming("Debian package names"),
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
                    "The operator's own accounts on the machine, and their groups.",
                ),
                Field::of(
                    networks,
                    "networks",
                    Kind::List,
                    Absence::Nothing("none, and no network at all"),
                    "The project's networks the machine is on, and what is the machine's own on \
                        each.",
                ),
                Field::of(
                    bonds,
                    "bonds",
                    Kind::List,
                    Absence::Nothing("none: no sockets bundled"),
                    "Network adapters bundled into one link by the Linux kernel's bonding driver, \
                        each bond by its name for a network's `socket` to name.",
                ),
                Field::of(
                    hardware,
                    "hardware",
                    Kind::Fact,
                    Absence::Nothing("none: the Debian standard and no more"),
                    "The coarse categories of hardware the machine has to work with, which bring \
                        their drivers and firmware.",
                )
                .removing(&[crate::schema::hardware::NVIDIA_GRAPHICS]),
                Field::of(
                    dns,
                    "dns",
                    Kind::Feature,
                    Absence::Nothing(
                        "none: the machine resolves what it does not serve itself, from the root; \
                            refused on a machine that serves a network and has a way out, which \
                            needs resolvers to forward to",
                    ),
                    "Where the machine's resolver forwards the names it does not serve, whether \
                        it checks DNSSEC, and the name those resolvers prove over TLS.",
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
                    "The operator's own tests of the machine.",
                ),
                Field::of(
                    kiosk,
                    "kiosk",
                    Kind::Feature,
                    Absence::Nothing("nothing"),
                    "One page, by its URL, or one program, shown full-screen on the machine's \
                        display as one user and nothing else.",
                ),
                Field::of(
                    desktop,
                    "desktop",
                    Kind::Feature,
                    Absence::Nothing("nothing"),
                    "A graphical desktop session on the machine, for the people it names.",
                ),
                Field::of(
                    ssh,
                    "ssh",
                    Kind::Feature,
                    Absence::Nothing("none, and SSH off"),
                    "Remote access to the machine by SSH.",
                ),
                Field::of(
                    diagnostics,
                    "diagnostics",
                    Kind::Feature,
                    Absence::Nothing(
                        "none: nothing debugs, the standard: every program says what somebody \
                         needs the morning after",
                    ),
                    "The components whose detail the image raises, and until when.",
                ),
                Field::of(
                    dyndns,
                    "dyndns",
                    Kind::Feature,
                    Absence::Nothing(
                        "none: nothing on this machine keeps the domain pointing at it",
                    ),
                    "The project's domain kept pointing at the machine's public address.",
                ),
                Field::removed(postgres),
                Field::of(
                    services,
                    "services",
                    Kind::List,
                    Absence::Nothing("none: no service of the operator's own"),
                    "Programs the operator runs on the machine as services of their own.",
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
                    "The machine's vault, the encrypted store of its secrets, and how it opens at \
                        boot.",
                ),
                Field::of(
                    pools,
                    "pools",
                    Kind::List,
                    Absence::Nothing("none, and a stateless machine"),
                    "The machine's ZFS pools, and the datasets mounted from them.",
                ),
                Field::removed(mounts),
                Field::removed(journal),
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
                        ZFS's file cache may take, on a machine with a pool.",
                )
                .commented("of the memory left once what the machine runs has its share")
                .recommending(crate::choices::recommended_file_cache),
                Field::of(
                    target,
                    "target",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on every machine; installation is recommended",
                    ),
                    "How the image reaches the machine it runs on.",
                )
                .removing(&[crate::schema::NETWORK_BOOT])
                .commented("installed on the machine's own disks; vm for a virtual machine")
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
                    "How new versions reach the machine: the networks on which its receiver takes \
                        the versions an administrator publishes.",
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
                        machine is right anyway.",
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
    /// Described in [`Self::BLOCK`] as `network`.
    pub network: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `role`.
    ///
    /// Read it through [`Attachment::provides`] and [`Attachment::role`].
    #[serde(default)]
    pub role: Option<Spanned<Role>>,
    /// Described in [`Self::BLOCK`] as `address`.
    #[serde(default)]
    pub address: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `pppoe`.
    #[serde(default)]
    pub pppoe: Option<Pppoe>,
    /// Described in [`Self::BLOCK`] as `socket`.
    #[serde(default)]
    pub socket: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `tagged`.
    #[serde(default)]
    pub tagged: Option<Spanned<bool>>,
    /// Described in [`Self::BLOCK`] as `way_out`.
    ///
    /// Q-272.
    #[serde(default)]
    pub way_out: Option<Spanned<bool>>,
    /// Described in [`Self::BLOCK`] as `gateway`.
    ///
    /// Q-275.
    #[serde(default)]
    pub gateway: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `priority`.
    ///
    /// Q-272, multi-WAN.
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
                    "The project's network the machine is on, by its name.",
                )
                .naming("a network's name"),
                Field::of(
                    role,
                    "role",
                    Kind::Fact,
                    Absence::Assumed(
                        "consumer, the lesser: it joins the network and runs nothing on it",
                    ),
                    "Whether the machine runs the network or only joins it; only joining, the \
                        lesser role, opens nothing and is assumed where nothing is written.",
                ),
                Field::of(
                    address,
                    "address",
                    Kind::Fact,
                    Absence::Derived(
                        "derived where atomos knows it -- a provider's is its range's first host; \
                            a single machine's on a network the project provides, from its name; a \
                            PPPoE session's, the session's -- and said among the decisions; \
                            elsewhere `dhcp`, asked of the network",
                    ),
                    "The machine's address on the network, written where it is fixed: the \
                        address alone on a network with a `range`, whose prefix it takes, and the \
                        address with the network's prefix length on one without; `dhcp` where \
                        the network hands one out.",
                )
                .naming(
                    "an IPv4 address, with its prefix length where the network has no range, or \
                        `dhcp`",
                ),
                Field::of(
                    pppoe,
                    "pppoe",
                    Kind::Feature,
                    Absence::Nothing(
                        "none: no session is dialled; the address is as `address` says",
                    ),
                    "A PPPoE session the machine reaches the network through, and the account it \
                        logs in with, in place of `address`.",
                ),
                Field::of(
                    socket,
                    "socket",
                    Kind::Fact,
                    Absence::Nothing("none, the installer's to bind"),
                    "Where the network reaches every machine of the entry alike: a network card's \
                        hardware address, its PCI slot as udev writes it, or a bond.",
                )
                .naming("a hardware address, a PCI slot or a bond's name"),
                Field::of(
                    tagged,
                    "tagged",
                    Kind::Fact,
                    Absence::Nothing("none; refused beside `socket`, which needs it"),
                    "Whether the network arrives with IEEE 802.1Q VLAN tags on its `socket`.",
                ),
                Field::of(
                    way_out,
                    "way_out",
                    Kind::Fact,
                    Absence::Derived(
                        "derived where the machine has one way out, and said; refused where it has \
                            several: which it goes out by, only the operator knows",
                    ),
                    "Whether the network is the one the machine's traffic to everywhere else \
                        leaves by, where it is on several a provider routes out.",
                ),
                Field::of(
                    gateway,
                    "gateway",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: the router comes with an address handed out; refused missing \
                            beside a fixed address on a network the internet is behind",
                    ),
                    "The router's address, beside a fixed address on a network the internet is \
                        behind.",
                )
                .naming("an IPv4 address"),
                Field::of(
                    priority,
                    "priority",
                    Kind::Fact,
                    Absence::Nothing("none; refused on each of several ways out, which need it"),
                    "The network's place among the machine's ways out, where it has several: `1` \
                        for the one it goes out by first.",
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
