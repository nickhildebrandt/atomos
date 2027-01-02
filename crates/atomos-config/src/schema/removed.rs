// SPDX-License-Identifier: Apache-2.0

//! The keys the language once had and has no more, refused with why (Q-331)
//! -- and one ZFS has and atomos refuses by decision, `dedup` in a dataset's
//! `zfs` block (Q-510), refused the same way, naming the decision.
//!
//! A key whose meaning went to another key is no case here: the parser
//! refuses it as a key nobody knows and offers the keys its block has, the
//! successor among them. A key whose function left the language altogether
//! has no successor to offer, so its refusal names the decision that took
//! it and what follows it -- as does a key whose successor says something
//! of another kind, which no renaming carries over: a service's `ports`,
//! numbers, where `speaks` names the protocol, and a route's, where
//! `carries` names the families of its traffic (Q-336). Either way the key
//! stays a field of its block, of a type
//! that is never read. Absent, it is nothing; written, with a value or with
//! none, it is refused at the key (D-20261225-0413-6: the place the person
//! wrote), what is under it masked as a secret's, its reason the mend. A refusal of a key nobody
//! knows offers the keys its block takes, and a removed key is none of them;
//! a key nobody knows that is near a removed key its block refuses says that
//! key's refusal too ([`meant`]). A removal is a key of the blocks that
//! refuse it alone: a block that takes the same word as a key of its own --
//! the project's `backup` its `every`, as the dynamic DNS's `every` is
//! removed -- is told apart by the keys a refusing block takes beside it
//! ([`Removal::BESIDE`]), and `docs/schema/fields.md` holds each row of a
//! removal's path to its kind, a test reading it.

use std::marker::PhantomData;

use serde::de::{Deserialize, Deserializer, Error};

/// Why a key left the language, and what follows it.
pub trait Removal {
    /// The key, as a file writes it: one of [`REMOVALS`].
    const KEY: &'static str;
    /// The refusal, said at the key: `<key> is no key any more`, then
    /// after `: ` the decision that took the key, and what to write instead
    /// or what to wait for -- the mend a diagnostic says as `help:`.
    const WHY: &'static str;
    /// Keys every block that refuses it takes beside it, which tell such a
    /// block apart from one that takes the word as a key of its own: none
    /// where no block of the language takes the word.
    const BESIDE: &'static [&'static str] = &[];
    /// The paths it is refused at, as `docs/schema/fields.md` writes them,
    /// each with its file's section: `image` or `project`
    /// (`registry::File::word`).
    const PATHS: &'static [(&'static str, &'static str)];
}

/// Every removal: its key, as a file writes it, and its refusal. A key
/// here is left out of the keys a refusal of a key nobody knows offers,
/// since no file may write one; it is a removal's wherever a block reads
/// it, and never a key of the language's in another block.
pub const REMOVALS: &[Refusal] = &[
    Refusal::of::<Postgres>(),
    Refusal::of::<Postgresql>(),
    Refusal::of::<ClientGroups>(),
    Refusal::of::<Journal>(),
    Refusal::of::<DyndnsEvery>(),
    Refusal::of::<UseOfFeeds>(),
    Refusal::of::<FeedsKey>(),
    Refusal::of::<ProjectFirewall>(),
    Refusal::of::<ServicePorts>(),
    Refusal::of::<RoutePorts>(),
    Refusal::of::<LoggedBy>(),
    Refusal::of::<Deduplication>(),
    Refusal::of::<OwnAccess>(),
    Refusal::of::<Proprietary>(),
    Refusal::of::<VaultPin>(),
    Refusal::of::<PhysicalAccess>(),
    Refusal::of::<Mounts>(),
];

/// A removal, as a value: what [`REMOVALS`] lists of each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// [`Removal::KEY`].
    pub key: &'static str,
    /// [`Removal::WHY`].
    pub why: &'static str,
    /// [`Removal::BESIDE`].
    pub beside: &'static [&'static str],
    /// [`Removal::PATHS`].
    pub paths: &'static [(&'static str, &'static str)],
}

impl Refusal {
    /// The removal `R`'s.
    #[must_use]
    pub const fn of<R: Removal>() -> Self {
        Self {
            key: R::KEY,
            why: R::WHY,
            beside: R::BESIDE,
            paths: R::PATHS,
        }
    }

    /// Whether it is refused in a block that takes `expected`: the block
    /// takes its key, and every key it is taken beside.
    fn refused_among(&self, expected: &[&str]) -> bool {
        expected.contains(&self.key) && self.beside.iter().all(|key| expected.contains(key))
    }
}

/// Whether `key`, in a block that takes `expected`, is a removal's there.
#[must_use]
pub fn is_removed(key: &str, expected: &[&str]) -> bool {
    REMOVALS
        .iter()
        .any(|removal| removal.key == key && removal.refused_among(expected))
}

/// Whether the reader's refusal `kind` is of a key its block does not take:
/// one nobody knows, or one a removal refuses with its reason.
#[must_use]
pub fn not_taken(kind: &atomos_yaml::Kind) -> bool {
    match kind {
        atomos_yaml::Kind::UnknownField { .. } => true,
        atomos_yaml::Kind::Custom(said) => REMOVALS.iter().any(|removal| removal.why == said),
        _ => false,
    }
}

/// Whether `kind` is a removed key's refusal: said of the key, not of
/// what is written under it.
#[must_use]
pub fn is_removal(kind: &atomos_yaml::Kind) -> bool {
    matches!(kind, atomos_yaml::Kind::Custom(said) if REMOVALS.iter().any(|removal| removal.why == said))
}

/// A removed key's refusal `said` as a diagnostic says it: what is
/// refused -- the key, by its name `key` where the refusal begins with the
/// path `field` or the key -- and its mend, the rest; `None` where `said`
/// is no removal's.
#[must_use]
pub fn said_and_mend(said: &str, field: &str) -> Option<(String, &'static str)> {
    let removal = REMOVALS.iter().find(|removal| removal.why == said)?;
    let (refused, mend) = removal.why.split_once(": ")?;
    let key = field.rsplit('.').next().unwrap_or(field);
    let named = refused
        .strip_prefix(field)
        .or_else(|| refused.strip_prefix(key))
        .filter(|rest| rest.starts_with(' '))
        .map_or_else(|| refused.to_owned(), |rest| format!("`{key}`{rest}"));
    Some((named, mend))
}

/// Whether the field at `path` of `file`'s section -- `image` or
/// `project` -- is a removal's.
#[must_use]
pub fn is_removed_at(file: &str, path: &str) -> bool {
    REMOVALS
        .iter()
        .any(|removal| removal.paths.contains(&(file, path)))
}

/// The refusal of the removed key `field` was probably meant as, where it
/// is none and a block refused it as a key nobody knows: a removal its
/// block still refuses (`expected`, the keys the block reads) and
/// [`atomos_yaml::near::NEAR`] edits or fewer from it -- `client_group` for
/// `client_groups`. So that a near miss hears why the key went, not only
/// that the word is unknown.
#[must_use]
pub fn meant(field: &str, expected: &[&str]) -> Option<&'static str> {
    let refused = REMOVALS
        .iter()
        .filter(|removal| removal.refused_among(expected));
    let near = atomos_yaml::near::nearest(field, refused.clone().map(|removal| removal.key));
    refused
        .filter(|removal| near.contains(&removal.key))
        .map(|removal| removal.why)
        .next()
}

/// A key the language has no more: refused, wherever it is written, with
/// `R`'s reason. No value of it is ever read, so nothing after the reader
/// can depend on one.
#[derive(Debug, Clone, Copy)]
pub struct Removed<R>(PhantomData<R>);

impl<R> Default for Removed<R> {
    /// The key not written.
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<'de, R: Removal> Deserialize<'de> for Removed<R> {
    fn deserialize<D: Deserializer<'de>>(_deserializer: D) -> Result<Self, D::Error> {
        Err(D::Error::custom(R::WHY))
    }
}

/// `postgres`, the machine's own PostgreSQL from Debian's packages, and the
/// operator's test that queried it: removed on 2026-12-16 (the owner's
/// decision, Q-362), as PostgreSQL runs only through `CloudNativePG` in k3s,
/// even on one machine -- one way for one function.
#[derive(Debug, Clone, Copy)]
pub enum Postgres {}

impl Removal for Postgres {
    const KEY: &'static str = "postgres";
    const WHY: &'static str = "postgres is no key any more: PostgreSQL runs only through \
         CloudNativePG in k3s (Q-362, the owner's decision of 2026-12-16), which is not built \
         yet (roadmap M5.9); the native PostgreSQL module is removed, and with it its block and its \
         kind of test. Take it out";
    const PATHS: &'static [(&'static str, &'static str)] = &[
        ("image", "postgres"),
        ("image", "tests.postgres"),
        ("project", "tests.postgres"),
    ];
}

/// `postgresql`, a database cluster's PostgreSQL major: never a field, as
/// atomos releases the newest stable major and a new one reaches a cluster
/// only with an atomos release that tested it (the owner, 2026-12-22 21:39),
/// so a written major could only state that or hold an older one back.
#[derive(Debug, Clone, Copy)]
pub enum Postgresql {}

impl Removal for Postgresql {
    const KEY: &'static str = "postgresql";
    const WHY: &'static str = "postgresql is no field of a database cluster: atomos releases \
         the newest stable PostgreSQL major, and a new major reaches a cluster only with an \
         atomos release that tested it (the owner's decision of 2026-12-22, 21:39); `validate` \
         prints the upgrade each cluster follows. Take it out";
    const PATHS: &'static [(&'static str, &'static str)] =
        &[("project", "database_clusters.postgresql")];
}

/// `client_groups`, the firewall's named sets of clients inside a network,
/// the routes narrowed to them, their rates and ceilings, the DHCP
/// reservations of their clients, and the DNS allowances scoped to them:
/// removed on 2026-12-16 (the owner's decision). atomos manages networks
/// alone: an address or a hardware address inside a network is no boundary
/// a firewall can hold, since any client there may take it, and a second
/// way of segmenting beside the networks. A device's network comes from its
/// 802.1X certificate or its port, at run time.
#[derive(Debug, Clone, Copy)]
pub enum ClientGroups {}

impl Removal for ClientGroups {
    const KEY: &'static str = "client_groups";
    const WHY: &'static str = "client_groups is no key any more: atomos manages networks alone, \
         and a device's network comes from its 802.1X certificate or its port (the owner's \
         decision of 2026-12-16); give a class of devices that needs other rules a network of \
         its own, and route that network. Take it out";
    const PATHS: &'static [(&'static str, &'static str)] = &[
        ("image", "firewall.client_groups"),
        ("image", "firewall.routes.client_groups"),
        ("project", "allowances.client_groups"),
    ];
}

/// `journal`, the machine's block of how long its journal keeps (`keep`)
/// and how much of its pool it takes (`size`): removed on 2026-12-23
/// (decision 0160, Q-562). The journal is security evidence, kept for that
/// class's period, which the project's `retention` writes once for every
/// machine (the owner's answer of 2026-12-22 to evening item 15.3: what is
/// global stands in the project); its share of the pool is atomos's
/// standard (Q-518). Nothing is left for the machine's file to say.
#[derive(Debug, Clone, Copy)]
pub enum Journal {}

impl Removal for Journal {
    const KEY: &'static str = "journal";
    const WHY: &'static str = "journal is no key of a machine's file any more: the journal is \
         security evidence, kept for the period the project's `retention` writes once for every \
         machine -- `retention: { security_evidence: 90d }` in atomos.project.yaml (decision \
         0160) -- and how much of its pool it takes is atomos's standard, a tenth of the pool and \
         at most 4 GiB (Q-518). Take it out";
    const PATHS: &'static [(&'static str, &'static str)] = &[("image", "journal")];
}

/// `dedup` in a dataset's `zfs` block: ZFS's deduplication, which atomos
/// does not offer at all (Q-510, the owner, 2026-12-18) -- with any value.
#[derive(Debug, Clone, Copy)]
pub enum Deduplication {}

impl Removal for Deduplication {
    const KEY: &'static str = "dedup";
    const WHY: &'static str = "atomos offers no deduplication at all (Q-510): its table costs \
         memory on every write and keeps a pool slow for good once it outgrows it; block \
         cloning, off until OpenZFS mends its issue 19739 (M19.63), shares a copied file's \
         blocks without it -- take the key out";
    const BESIDE: &'static [&'static str] = &["recordsize", "compression"];
    const PATHS: &'static [(&'static str, &'static str)] = &[("image", "pools.datasets.zfs.dedup")];
}

/// `dyndns.every`, how often the public address is asked: removed on
/// 2026-12-17 (Q-518, decision 0100). Protocol etiquette, atomos's standard
/// of five minutes: asked often, updated only on a change.
#[derive(Debug, Clone, Copy)]
pub enum DyndnsEvery {}

impl Removal for DyndnsEvery {
    const KEY: &'static str = "every";
    const WHY: &'static str = "dyndns.every is no key any more: the public address is asked \
         every five minutes and the record updated only when it changed, atomos's standard and \
         the providers' etiquette (Q-518, decision 0100). Take it out";
    const BESIDE: &'static [&'static str] = &["address_from"];
    const PATHS: &'static [(&'static str, &'static str)] = &[("image", "dyndns.every")];
}

/// `use`, what a project's machines are used for, which held the threat
/// feeds' terms: removed (Q-496, Q-518, decision 0100). The project's
/// `threats` lists the feeds it takes, each under terms it accepts by
/// naming it.
#[derive(Debug, Clone, Copy)]
pub enum UseOfFeeds {}

impl Removal for UseOfFeeds {
    const KEY: &'static str = "use";
    const WHY: &'static str = "use is no key any more: the project's `threats` names the feeds \
         its machines take, and naming a feed accepts its terms -- a feed needing an account \
         names its key there (Q-496, Q-518, decision 0100). Take it out, and write `threats`";
    const PATHS: &'static [(&'static str, &'static str)] = &[("project", "use")];
}

/// `dns.feeds_key`, abuse.ch's key on a machine: removed (Q-496, Q-518,
/// decision 0100). A keyed feed names its key where the project's
/// `threats` takes it.
#[derive(Debug, Clone, Copy)]
pub enum FeedsKey {}

impl Removal for FeedsKey {
    const KEY: &'static str = "feeds_key";
    const WHY: &'static str = "dns.feeds_key is no key any more: a feed needing an account names \
         its key where the project's `threats` takes it, `- feed: urlhaus` with `key: \
         vault:<entry>` (Q-496, Q-518, decision 0100). Take it out";
    const PATHS: &'static [(&'static str, &'static str)] = &[("image", "dns.feeds_key")];
}

/// The project's `firewall` block, which held the firewall's threat
/// protection's switch alone: removed (Q-518, decision 0100). The project's
/// `threats` is the one list, for the resolver and the firewall alike.
#[derive(Debug, Clone, Copy)]
pub enum ProjectFirewall {}

impl Removal for ProjectFirewall {
    const KEY: &'static str = "firewall";
    const WHY: &'static str = "the project's firewall block is no key any more: it held the \
         threat protection's switch alone, and the project's `threats` lists the feeds the \
         firewall drops by as the resolver refuses by -- a feed left out is a weakening \
         acknowledged as `threat-feed-left-out` (Q-518, decision 0100). Take it out";
    const BESIDE: &'static [&'static str] = &["machines"];
    const PATHS: &'static [(&'static str, &'static str)] = &[("project", "firewall")];
}

/// The project's `proprietary`, its one consent for everything proprietary
/// (Q-521): removed on 2026-12-29 (the owner, D-20261229-1147-10; decision
/// 0118 as amended). Every image carries the proprietary parts its hardware
/// needs, and building one agrees to their terms ([`crate::proprietary`]).
#[derive(Debug, Clone, Copy)]
pub enum Proprietary {}

impl Removal for Proprietary {
    const KEY: &'static str = "proprietary";
    const WHY: &'static str = "proprietary is no key any more: every image carries the \
         proprietary parts its hardware needs -- processor microcode, firmware, codecs under \
         patent pools -- and building one agrees to their terms, as \
         manual/src/concepts/what-is-not-free.md says (the owner's decision of 2026-12-29, \
         decision 0118 as amended). Take it out";
    const BESIDE: &'static [&'static str] = &["machines"];
    const PATHS: &'static [(&'static str, &'static str)] = &[("project", "proprietary")];
}

/// A service's `ports`, the port numbers it answered on: removed on
/// 2026-12-23 (Q-336, decision 0082). A service says what it speaks, never
/// which port, so that the documentation and the risk analysis understand
/// what is meant; its ports follow from its protocol's standard
/// ([`crate::protocols`]).
#[derive(Debug, Clone, Copy)]
pub enum ServicePorts {}

impl Removal for ServicePorts {
    const KEY: &'static str = "ports";
    const WHY: &'static str = "a service's ports is no key any more: a service says what it \
         speaks, never which port (Q-336, the owner's decision of 2026-12-10) -- `speaks: \
         [https]`, its ports following from the protocol's standard, a port written only where \
         the software listens elsewhere, `postgresql/15432`, and software atomos's catalogue \
         does not describe by its transport and port, `tcp/7777`; nothing is translated before \
         1.0 (decision 0082). Write `speaks`";
    const BESIDE: &'static [&'static str] = &["speaks"];
    const PATHS: &'static [(&'static str, &'static str)] = &[("image", "services.ports")];
}

/// A route's `ports`, the port numbers a forwarding permission was narrowed
/// to: removed on 2026-12-31 (Q-336, confirmed by Q-479; the coordinator's
/// answer (a) to F-A1, D-20261222-2056-16; decision 0460). A route names
/// what it carries by its use, the families of atomos's protocol catalogue
/// ([`crate::protocols::Family`]), and carries the ports their servers
/// answer on.
#[derive(Debug, Clone, Copy)]
pub enum RoutePorts {}

impl Removal for RoutePorts {
    const KEY: &'static str = "ports";
    const WHY: &'static str = "a route's ports is no key any more: a route carries what it is \
         used for, never a port number (Q-336, the owner's decision of 2026-12-10; decision \
         0460) -- `carries: [web, mail]`, the families of atomos's protocol catalogue, each \
         carrying the ports its protocols' servers answer on, and absent, every TCP and UDP \
         port; nothing is translated before 1.0 (decision 0082). Write `carries`";
    const BESIDE: &'static [&'static str] = &["carries"];
    const PATHS: &'static [(&'static str, &'static str)] = &[("image", "firewall.routes.ports")];
}

/// A workload's `own_access`, whether it keeps access rules of its own
/// inside its application: refused on 2026-12-26 (the coordinator's ruling
/// on block schemaregistry3, rules.md S-CLASS-14) until the per-service
/// restore reads it (roadmap M10.30, M10.31), as nothing acted on it -- a
/// key read and ignored says what atomos does not do.
#[derive(Debug, Clone, Copy)]
pub enum OwnAccess {}

impl Removal for OwnAccess {
    const KEY: &'static str = "own_access";
    const WHY: &'static str = "a workload's own_access is no key yet: nothing reads it before \
         the per-service restore (roadmap M10.30, M10.31), and a key read and ignored is refused \
         (rules.md, S-CLASS-14). Take it out";
    const PATHS: &'static [(&'static str, &'static str)] = &[("project", "workloads.own_access")];
}

/// `mounts`, a filesystem that exists already mounted at every start by
/// its UUID or its label -- a subvolume of a btrfs one among them: removed
/// on 2026-12-30 (D-20261229-1348, the owner's decision of 2026-12-29:
/// persistent storage is ZFS alone, encrypted as the standard; the
/// coordinator's reading R126-3 (b), every lasting `mounts:` entry). What
/// such a mount keeps lies on something nothing atomos runs encrypts, and
/// outlives every start; a dataset of a pool keeps it instead. What is left
/// to mount by its identity is a medium a person plugs in and opens for a
/// while, which is no entry of a machine's file. Q-114, which granted the
/// key, is withdrawn (Q-119).
#[derive(Debug, Clone, Copy)]
pub enum Mounts {}

impl Removal for Mounts {
    const KEY: &'static str = "mounts";
    const WHY: &'static str = "mounts is no key any more: persistent storage is ZFS alone \
         (D-20261229-1348), and a filesystem mounted at every start by its UUID or its label \
         keeps what outlives a start on something nothing encrypts; nothing is translated before \
         1.0 (decision 0082). Mount a dataset of an encrypted pool at the path instead -- under \
         `pools`, a pool with `encrypted: true` and a dataset with a `name` and this `path`, and \
         a `vault`, which gives the pool its key at boot";
    const BESIDE: &'static [&'static str] = &["pools"];
    const PATHS: &'static [(&'static str, &'static str)] = &[("image", "mounts")];
}

/// A command's `logged_by`, the unit whose line after the command a test
/// waited for: removed on 2026-12-24 with a test's steps (decision 0277
/// §2-§3, roadmap M3.152), which say the same as two steps -- the command,
/// then a `journal` check of the unit, asked once the machine has settled
/// after the command. One spelling for one meaning, and none translated
/// before 1.0 (decision 0082).
#[derive(Debug, Clone, Copy)]
pub enum LoggedBy {}

impl Removal for LoggedBy {
    const KEY: &'static str = "logged_by";
    const WHY: &'static str = "logged_by is no key any more: a command and the line a unit logs \
         after it are a test's steps (decision 0277 §2-§3) -- `steps:` with the command, then \
         `journal:` with the unit and `contains:` with what its line holds, which the test daemon \
         asks once the machine has settled after the command; nothing is translated before 1.0 \
         (decision 0082). Write the test as steps";
    const PATHS: &'static [(&'static str, &'static str)] = &[
        ("image", "tests.logged_by"),
        ("image", "tests.steps.logged_by"),
        ("project", "tests.logged_by"),
        ("project", "tests.steps.logged_by"),
    ];
}

/// `vault.pin`, a PIN a machine's start would ask for beside its TPM:
/// decided away on 2026-12-30 before it was ever built (the owner's
/// D-20261230-0009, written into decision 0080). No machine has a start
/// PIN, and no setting makes a start ask for one: a person's data stays
/// closed without it, as it opens only with that person's sign-in. Refused
/// with any value, `false` too, since a key that could only say "no PIN"
/// says what every machine is.
#[derive(Debug, Clone, Copy)]
pub enum VaultPin {}

impl Removal for VaultPin {
    const KEY: &'static str = "pin";
    const WHY: &'static str = "vault.pin is no key any more: no machine has a start PIN, and no \
         setting makes a start ask for one (the owner's decision D-20261230-0009 of 2026-12-30, \
         decision 0080); nothing is translated before 1.0 (decision 0082). Take it out";
    const BESIDE: &'static [&'static str] = &["unlock"];
    const PATHS: &'static [(&'static str, &'static str)] = &[("image", "vault.pin")];
}

/// `physical_access`, who could physically reach a machine of the project,
/// in three levels: decided away on 2026-12-30 with the start PIN, before
/// it was ever built (the coordinator's D-20261230-0026, written into
/// decision 0080). Its one use was the PIN's warning on a machine anyone can
/// reach; what atomos claims against a stolen machine holds wherever a
/// machine stands, and the risk analysis follows no physical fact.
#[derive(Debug, Clone, Copy)]
pub enum PhysicalAccess {}

impl Removal for PhysicalAccess {
    const KEY: &'static str = "physical_access";
    const WHY: &'static str = "physical_access is no key any more: it served the start PIN \
         alone, and no machine has one (D-20261230-0026 with the owner's D-20261230-0009, \
         decision 0080); what atomos claims against a stolen machine holds wherever the machine \
         stands. Take it out";
    const BESIDE: &'static [&'static str] = &["instances"];
    const PATHS: &'static [(&'static str, &'static str)] =
        &[("project", "machines.physical_access")];
}

#[cfg(test)]
mod tests {
    use super::{REMOVALS, is_removal, not_taken, said_and_mend};

    /// Every removal's refusal splits into what is refused and its mend,
    /// the key named once; a type's own words are no removal's.
    #[test]
    fn a_removal_is_said_as_its_key_refused_and_its_mend() {
        for removal in REMOVALS {
            let kind = atomos_yaml::Kind::Custom(removal.why.to_owned());
            assert!(is_removal(&kind), "{}", removal.key);
            let (refused, mend) =
                said_and_mend(removal.why, removal.key).expect("a removal's refusal");
            assert!(!refused.is_empty() && !mend.is_empty(), "{}", removal.why);
            assert!(!refused.contains(": "), "{refused}");
        }
        let (refused, mend) = said_and_mend(
            REMOVALS
                .iter()
                .find(|removal| removal.key == "feeds_key")
                .expect("feeds_key")
                .why,
            "dns.feeds_key",
        )
        .expect("a removal's");
        assert_eq!(refused, "`feeds_key` is no key any more");
        assert!(mend.starts_with("a feed needing an account"), "{mend}");
        assert!(!is_removal(&atomos_yaml::Kind::Custom(
            "own words".to_owned()
        )));
        assert_eq!(said_and_mend("own words", "a"), None);
    }

    /// Partition of the reader's refusals: a key nobody knows, a removed
    /// key's reason, a type's own words, and a value of another kind.
    #[test]
    fn a_key_not_taken_is_one_nobody_knows_or_one_removed() {
        let unknown = atomos_yaml::Kind::UnknownField {
            field: atomos_yaml::Key::new("domian"),
            expected: &["domain"],
        };
        assert!(not_taken(&unknown));
        assert!(not_taken(&atomos_yaml::Kind::Custom(
            REMOVALS[0].why.to_owned()
        )));
        assert!(!not_taken(&atomos_yaml::Kind::Custom(
            "a type's own words".to_owned()
        )));
        assert!(!not_taken(&atomos_yaml::Kind::NoValue));
    }
}
