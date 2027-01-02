// SPDX-License-Identifier: Apache-2.0

//! A departure from the project's vault (decision 0057: "atomos lists
//! exactly the secrets to change, and changes those it generated itself";
//! "leaving rotates what the leaver could read"; roadmap M18.23): an
//! administrator removed who held `full`, one appointed anew without it,
//! or the recovery key replaced -- each a key that could open every entry
//! of the vault, in the repository's history too.
//!
//! **One act, one function** ([`departed`]): what the one who left could
//! read is every entry and compartment the vault holds as they leave it,
//! and every entry a person took out, which holds still where it is used --
//! every earlier departure made anew what it could in its own act; each is
//! sorted by one table ([`treated`]) into what atomos makes anew in the
//! same act -- the keys the project derives, each by its kind's own way
//! ([`crate::derived`]), the SSH host authority at once (decision 0268, no
//! transition, which would keep the key they read trusted), and a
//! workload's secret's next generation, staged as `atomos key rotate
//! workload-secret` stages it -- and what stays open in the vault's own
//! record ([`atomos_vault::departure`]) until it is done: a secret a person
//! put in, set anew where it is used; the internal CA's root, which every
//! machine trusts until the root's rollover distrusts it (roadmap M4.63); a
//! cluster's authorities (roadmap M5.217, 47-k3srotation); a workload's
//! secret, until the generation they read is retired; a machine's own vault
//! and passphrase, which its pools' keys are derived from, until their new
//! encryption root is proven (roadmap M19.40); every machine, until it runs
//! a version built since; and every device outside atomos given an access's
//! server key made anew, until it is taken out -- that it answers under the
//! new key is not read yet. The same table says it before anything is asked
//! ([`preview`]), from the vault's names, which are in the clear, and says
//! each open thing's next step wherever the record is shown
//! ([`next_step`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, Error};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_output::{Output, Summary};
use atomos_vault::compartment::{Compartment, Kept};
use atomos_vault::departure::{Leaver, Open, Subject};
use atomos_vault::generation::{Generation, Generations};
use atomos_vault::project::{Sealed, Vault};
use atomos_yaml_edit::Replacement;

use crate::derived::{self, Key};
use crate::reading::Resolution;

/// What the project says of a departure, read once: the keys its machines
/// derive by their entries -- or why they do not read -- its machines, each
/// with whether versions are pushed to it, and the devices outside atomos
/// of each `WireGuard` access, by its network.
pub(crate) struct Derives {
    /// The keys, by entry, or why the machines do not read.
    keys: Result<BTreeMap<String, Key>, String>,
    /// Each machine, and whether `atomos publish` pushes its versions --
    /// unknown where the machines do not read, and the project's file
    /// alone names them.
    machines: BTreeMap<String, Option<bool>>,
    /// Each access's devices, by its network.
    peers: BTreeMap<String, BTreeSet<String>>,
    /// The project as it was read, which a key is made for.
    read: Option<Arc<Resolution>>,
}

impl Derives {
    /// What the project whose file is `project` says.
    pub(crate) fn of(project: &Path) -> Self {
        let read = crate::reading::resolution(project);
        let resolved = read.as_ref().ok().and_then(|read| read.machines().ok());
        let machines = resolved.unwrap_or_default();
        let mut peers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (network, names) in machines.iter().flat_map(|machine| served(&machine.config)) {
            peers.entry(network).or_default().extend(names);
        }
        let keys = read
            .as_ref()
            .map_err(|error| atomos_error::said(error.as_ref()))
            .and_then(|read| {
                derived::by_entry(read).map_err(|error| atomos_error::said(error.as_ref()))
            });
        let machines = if resolved.is_some() {
            machines
                .iter()
                .map(|machine| {
                    (
                        machine.name.clone(),
                        Some(machine.config.pushed().is_some()),
                    )
                })
                .collect()
        } else {
            // Every machine stays open where they do not read: the project's
            // file names them.
            super::read(project)
                .ok()
                .into_iter()
                .flat_map(|read| read.machines)
                .map(|entry| (entry.name.value.to_string(), None))
                .collect()
        };
        Self {
            keys,
            machines,
            peers,
            read: read.ok(),
        }
    }
}

/// An entry of the vault as the one who left leaves it, read in the clear:
/// its name, whether atomos made it -- for a workload, whose generations
/// overlap, or not, and with a rotation under way or not -- and the latest
/// generation it keeps. One a person took out is among them: it holds
/// still where it is used ([`Vault::remove`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    /// Its name.
    pub(crate) name: String,
    /// Whether atomos made it.
    pub(crate) generated: bool,
    /// Whether atomos made it for a workload: its generations keep their
    /// instants.
    pub(crate) workload: bool,
    /// Whether a rotation of it is under way: a generation staged or
    /// superseded beside the active one.
    pub(crate) under_way: bool,
    /// The latest of its generations.
    pub(crate) through: Generation,
}

impl Held {
    /// The entry `name`, made by atomos where `generated` says, of
    /// `generations`.
    fn of(name: &str, generated: bool, generations: Generations) -> Self {
        Self {
            name: name.to_owned(),
            generated,
            workload: generations.active().since.is_some(),
            under_way: generations.staged().is_some() || generations.superseded().is_some(),
            through: generations.last(),
        }
    }

    /// Every entry of `sealed`, a vault read without opening it, and every
    /// one a person took out.
    fn of_sealed(sealed: &Sealed) -> Vec<Self> {
        let held = sealed.names().filter_map(|name| {
            Some(Self::of(
                name,
                sealed.is_generated(name),
                sealed.generations(name)?,
            ))
        });
        let removed = sealed
            .removed()
            .map(|(name, generations)| Self::of(name, false, generations));
        held.chain(removed).collect()
    }

    /// Every entry of `vault`, open, and every one a person took out.
    fn of_vault(vault: &Vault) -> Vec<Self> {
        let held = vault.names().filter_map(|name| {
            Some(Self::of(
                name,
                vault.is_generated(name),
                vault.generations(name)?,
            ))
        });
        let removed = vault
            .removed()
            .map(|(name, generations)| Self::of(name, false, generations));
        held.chain(removed).collect()
    }
}

/// How a departure treats an entry the one who left could read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Treatment<'a> {
    /// Made anew by atomos in the same act, as its kind is.
    MadeAnew(&'a Key),
    /// A workload's secret: its next generation staged in the same act, by
    /// what `atomos key rotate workload-secret` does, and kept open until
    /// the generation read is retired.
    Staged,
    /// Kept open in the vault's record until it is done.
    Open,
    /// No secret: what the project ledger's replica is held to.
    NoSecret,
}

/// The one table of what a departure does with the entry `held`, by the
/// keys the project derives, `keys` (decision 0057:105-108): atomos makes
/// anew what it made and can make again alone -- every key its machines
/// derive but the internal CA's root, which every machine trusts until
/// its rollover distrusts it, a cluster's authorities, which only the
/// cluster's own rotation changes, and a machine's receiver's, which
/// `atomos publish` takes the machine by alone, so a new one cuts it off
/// until a version holding it reaches the machine by another way;
/// a workload's secret, a service's password or a database's credential
/// atomos made, has its next generation staged, the one read open until
/// it is retired -- open alone where a rotation is under way, whose next
/// step follows first; everything else is open: what a person put in, by
/// hand or drawn by `vault set --generate`, or took out, which atomos
/// never changes to a value nobody uses; the register's and the ledger's
/// seeds, which cannot be rotated yet; what no machine derives now; and
/// anything atomos made where the machines that say what it is do not
/// read.
pub(crate) fn treated<'a>(
    held: &Held,
    keys: &'a Result<BTreeMap<String, Key>, String>,
) -> Treatment<'a> {
    let name = held.name.as_str();
    if held.generated && held.workload && !held.under_way {
        return Treatment::Staged;
    }
    if crate::register::ENTRIES.contains(&name) && !is_seed(name) {
        return Treatment::NoSecret;
    }
    if is_seed(name) || atomos_dns::name::is_name(name, atomos_brake::kept::NAME) {
        return Treatment::Open;
    }
    match keys {
        Ok(keys) => match keys.get(name) {
            Some(key)
                if !key.is_root()
                    && ![KeyKind::ClusterAuthority, KeyKind::Receiver].contains(&key.kind())
                    && key.rotated().is_some() =>
            {
                Treatment::MadeAnew(key)
            }
            _ => Treatment::Open,
        },
        Err(_) => Treatment::Open,
    }
}

/// Whether the entry `name` is the seed of the checkpoint key of the
/// project's admission register or of its ledger.
fn is_seed(name: &str) -> bool {
    [
        crate::register::SEED,
        crate::register::BEGUN,
        crate::ledger::SEED,
    ]
    .contains(&name)
}

/// The names of the entries of `entries` atomos made for a workload.
fn workloads(entries: &[Held]) -> BTreeSet<String> {
    entries
        .iter()
        .filter(|held| held.generated && held.workload)
        .map(|held| held.name.clone())
        .collect()
}

/// What a departure does: the keys made anew, and what stays open.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Plan {
    /// The keys made anew, by their entries' order.
    pub(crate) made: Vec<Key>,
    /// The workloads' entries whose next generation is staged, in order.
    pub(crate) staged: Vec<String>,
    /// What stays open, in the record's order.
    pub(crate) open: BTreeSet<Subject>,
    /// The entries atomos made for a workload, which change by their
    /// generations.
    workloads: BTreeSet<String>,
}

/// The [`Plan`] of a departure from a vault holding `entries` and
/// `compartments`, as `derives` reads the project: what [`treated`] says
/// of each entry, each compartment open, each machine open, and each device
/// of an access whose server key is made anew open.
fn planned<'c>(
    entries: &[Held],
    compartments: impl Iterator<Item = &'c Compartment>,
    derives: &Derives,
) -> Plan {
    let mut plan = Plan {
        workloads: workloads(entries),
        ..Plan::default()
    };
    for held in entries {
        match treated(held, &derives.keys) {
            Treatment::MadeAnew(key) => plan.made.push(key.clone()),
            Treatment::NoSecret => {}
            treatment @ (Treatment::Staged | Treatment::Open) => {
                if treatment == Treatment::Staged {
                    plan.staged.push(held.name.clone());
                }
                plan.open.insert(Subject::Entry {
                    name: held.name.clone(),
                    through: held.through,
                });
            }
        }
    }
    plan.open
        .extend(compartments.cloned().map(Subject::Compartment));
    plan.open
        .extend(derives.machines.keys().cloned().map(Subject::Machine));
    for key in &plan.made {
        if key.kind() == KeyKind::WireGuardAccess {
            let devices = derives.peers.get(&key.by).into_iter().flatten();
            plan.open.extend(devices.map(|name| Subject::Peer {
                network: key.by.clone(),
                name: name.clone(),
            }));
        }
    }
    plan
}

/// What the departure of `leavers` from the vault at `path` will do, said
/// in `output` before anything is asked -- the passphrase typed after it
/// confirms it -- from the vault's names alone, which are in the clear, as
/// `derives` reads the project.
///
/// # Errors
///
/// A vault that cannot be read.
pub(crate) fn preview(
    path: &Path,
    leavers: &[Leaver],
    derives: &Derives,
    output: &Output,
) -> Result<(), Error> {
    let sealed = sealed_at(path)?;
    let plan = planned(&Held::of_sealed(&sealed), sealed.compartments(), derives);
    let mut summary = Summary::new("Departure");
    summary.row(["Who", &who(leavers)]);
    summary.row([
        "Why",
        &format!(
            "they could read every entry of {}, and a copy they kept opens with their key still",
            path.display()
        ),
    ]);
    said(&mut summary, &plan, derives, leavers);
    summary.line("Your passphrase, asked next, confirms it.");
    output.summary(&summary);
    Ok(())
}

/// What a departure did, for its caller to write and say.
pub(crate) struct Departed {
    /// What it made anew and keeps open.
    pub(crate) plan: Plan,
    /// The public files of the keys made anew, each in place of the one
    /// before, and the SSH host authority's transition ended: written with
    /// the vault, together.
    pub(crate) files: Vec<Replacement>,
}

/// The departure of `leavers` from `vault` -- open, and encrypted anew
/// without them already -- as `derives` reads the project whose file is
/// `project`: every key [`treated`] makes anew made anew in it, and every
/// thing left open kept in its record, as of now. Nothing is written: the
/// files are the caller's to put in place with the vault.
///
/// # Errors
///
/// A key that cannot be made, or a public file that cannot be read.
pub(crate) fn departed(
    project: &Path,
    vault: &mut Vault,
    leavers: &[Leaver],
    derives: &Derives,
) -> Result<Departed, Error> {
    let entries = Held::of_vault(vault);
    let compartments: Vec<Compartment> = vault.compartments().cloned().collect();
    let plan = planned(&entries, compartments.iter(), derives);
    anyhow::ensure!(
        derives.read.is_some() || plan.made.is_empty(),
        "the project's machines do not read, and the keys they derive cannot be made anew"
    );
    let directory = crate::material::beside(project);
    let mut files = Vec::with_capacity(plan.made.len() + 1);
    if let Some(read) = &derives.read {
        for key in &plan.made {
            let public = key
                .made(read, vault)
                .and_then(|(secret, public)| {
                    vault.put_generated(&key.entry, &secret)?;
                    Ok(public)
                })
                .with_context(|| format!("making {} anew", key.entry))?;
            files.push(Replacement::of(
                &directory.join(&key.file),
                Some(public),
                0o644,
            )?);
            // At once: the authority they could read is trusted beside the
            // new one by no machine and no client (decision 0268).
            if key.kind() == KeyKind::SshHostAuthority {
                files.push(Replacement::of(
                    &directory.join(derived::SSH_HOST_AUTHORITY_PREVIOUS_FILE),
                    None,
                    0o644,
                )?);
            }
        }
    }
    let since = now();
    for entry in &plan.staged {
        crate::generations::staged(vault, entry, since)?;
    }
    for subject in &plan.open {
        for leaver in leavers {
            vault.left_open(Open {
                subject: subject.clone(),
                since,
                leaver: leaver.clone(),
            });
        }
    }
    Ok(Departed { plan, files })
}

/// Now, in seconds since the Unix epoch.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Who `leavers` are, as a person reads them.
fn who(leavers: &[Leaver]) -> String {
    leavers
        .iter()
        .map(|leaver| format!("{} ({})", leaver.name, leaver.fingerprint))
        .collect::<Vec<_>>()
        .join(", ")
}

/// What `plan` makes anew and keeps open, said in `summary`, each open
/// thing with its next step: the devices outside atomos named first, which
/// a person has to give their new profile.
pub(crate) fn said(summary: &mut Summary, plan: &Plan, derives: &Derives, leavers: &[Leaver]) {
    summary.section("Made anew by atomos, in this act");
    if plan.made.is_empty() && plan.staged.is_empty() {
        summary.row([
            "",
            "nothing: the vault holds nothing atomos makes anew alone",
        ]);
    }
    for key in &plan.made {
        summary.row([key.entry.as_str(), key.what.as_str()]);
    }
    for entry in &plan.staged {
        summary.row([
            entry.as_str(),
            "made by atomos for a workload: its next generation, staged -- the builds that follow \
             make it active and retire the one read, each once every machine that holds it runs \
             an image built since",
        ]);
    }
    if plan
        .made
        .iter()
        .any(|key| key.kind() == KeyKind::SshHostAuthority)
    {
        summary.row([
            "Then",
            "`atomos ssh trust` on every administrator's computer who stays: the SSH host \
             authority is made anew at once, and the one before is trusted no longer",
        ]);
    }
    summary.section("Open until done");
    let devices: Vec<String> = plan
        .open
        .iter()
        .filter(|subject| matches!(subject, Subject::Peer { .. }))
        .map(ToString::to_string)
        .collect();
    if !devices.is_empty() {
        summary.row([
            "Foreign devices".to_owned(),
            format!(
                "{} will need a new code: {}",
                devices.len(),
                devices.join(", ")
            ),
        ]);
    }
    if plan.open.is_empty() {
        summary.row(["", "nothing"]);
    }
    let left = leavers
        .iter()
        .map(|leaver| leaver.name.as_str())
        .collect::<Vec<_>>()
        .join(" and ");
    for subject in &plan.open {
        summary.row([
            subject.to_string(),
            next_step(subject, (derives, &plan.workloads), &left),
        ]);
    }
}

/// How the record is read where `atomos vault list` shows it: in the
/// clear, its seal unchecked.
const READ_IN_THE_CLEAR: &str = "from the file, without opening it: its seal is checked where the \
                                 vault is opened -- `atomos vault verify`";

/// Each key the vault of the project whose file is `project` is encrypted
/// to, by its fingerprint, with the name the project knows its holder by
/// ([`crate::admin::recipients`]): whom a closing is said to be by, as it
/// is written and as it is read -- never the name a line says of itself.
///
/// # Errors
///
/// A project that does not read, or a recovery key that does not.
pub(crate) fn holders(project: &Path) -> Result<BTreeMap<String, String>, Error> {
    let read = crate::admin::read(project)?;
    Ok(crate::admin::recipients(project, &read)?
        .into_iter()
        .map(|recipient| (recipient.key.fingerprint(), recipient.name))
        .collect())
}

/// Who `closing` is by, said by `holders` ([`holders`]), the project's
/// register of the keys the vault is encrypted to, or `None` where the
/// project does not read: the holder of the key that signed it, by the name
/// the project knows them by, or the recovery key, which is no person's
/// (interdiff8's finding 2) -- or, where no administrator holds that key
/// now, the key alone, as anyone may sign a line with a key of their own
/// and write any name into it (interdiff7's finding 1).
fn closer(
    closing: &atomos_vault::departure::Closing,
    holders: Option<&BTreeMap<String, String>>,
) -> String {
    let fingerprint = &closing.by.fingerprint;
    match holders.map(|holders| holders.get(fingerprint)) {
        Some(Some(name)) if name == crate::admin::RECOVERY => {
            format!("by {name}, signed with it")
        }
        Some(Some(name)) => format!("by {name}, signed with their key"),
        Some(None) => format!(
            "by a key no administrator of the project holds now, {fingerprint} -- not by \
             anyone the project names"
        ),
        None => format!(
            "by the key {fingerprint}, whose holder the project, which does not read, cannot \
             name"
        ),
    }
}

/// What an administrator closed by their act of the lines departures left
/// open in `record` ([`atomos_vault::departure::Closing`]), said in
/// `summary` -- each with who left and when, and who closed it, by the key
/// that signed it ([`closer`]), and when -- where there is any; with how the
/// record was read where `read` says it is not said already.
fn closings_said(
    summary: &mut Summary,
    record: &atomos_vault::departure::Record,
    (holders, read): (Option<&BTreeMap<String, String>>, bool),
) {
    let mut closings = record.closings().peekable();
    if closings.peek().is_none() {
        return;
    }
    let day = |at: u64| atomos_vault::administrator::Day::at(i64::try_from(at).unwrap_or(i64::MAX));
    summary.section("Closed by an administrator");
    if read {
        summary.row(["Read", READ_IN_THE_CLEAR]);
    }
    for closing in closings {
        summary.row([
            closing.open.subject.to_string(),
            format!(
                "since {} left on {}: closed on {}, as used nowhere any more, {}",
                closing.open.leaver.name,
                day(closing.open.since),
                day(closing.at),
                closer(closing, holders)
            ),
        ]);
    }
}

/// The record of what departures left open in the vault `sealed`, said in
/// `summary` -- each open thing with who left, since when, and its next
/// step -- where there is any, and then what an administrator closed of it
/// ([`closings_said`]), each closer named by `holders` ([`holders`]), or
/// `None` where the project does not read: what `atomos vault list` shows,
/// how it was read said once, above the first section.
pub(crate) fn record_said(
    summary: &mut Summary,
    sealed: &Sealed,
    (derives, holders): (&Derives, Option<&BTreeMap<String, String>>),
) {
    let record = sealed.left_open();
    let open = !record.is_empty();
    if open {
        open_said(summary, sealed, derives);
    }
    closings_said(summary, record, (holders, !open));
}

/// Each thing departures left open in the vault `sealed`, with who left,
/// since when, and its next step, said in `summary` under its heading.
fn open_said(summary: &mut Summary, sealed: &Sealed, derives: &Derives) {
    let record = sealed.left_open();
    summary.section("Open since a departure");
    summary.row(["Read", READ_IN_THE_CLEAR]);
    let workloads = workloads(&Held::of_sealed(sealed));
    for open in record.iter() {
        let day =
            atomos_vault::administrator::Day::at(i64::try_from(open.since).unwrap_or(i64::MAX));
        summary.row([
            open.subject.to_string(),
            format!(
                "since {} left on {day}: {}",
                open.leaver.name,
                next_step(&open.subject, (derives, &workloads), &open.leaver.name)
            ),
        ]);
    }
}

/// What is to be done for `subject` to be done, as `derives` reads the
/// project and among `workloads`, the entries atomos made for a workload,
/// where `left` could read it: who takes it and how atomos knows.
pub(crate) fn next_step(
    subject: &Subject,
    (derives, workloads): (&Derives, &BTreeSet<String>),
    left: &str,
) -> String {
    match subject {
        Subject::Entry { name, .. } if workloads.contains(name) => format!(
            "made by atomos for a workload, whose generations overlap: its next generation is \
             staged by the departure -- where a rotation was under way, `atomos key rotate \
             workload-secret --of {name}` stages it once that one ends -- and the builds that \
             follow make it active and retire the one {left} could read, each once every machine \
             that holds it runs an image built since: done then"
        ),
        Subject::Entry { name, .. } => entry_step(name, derives),
        Subject::Compartment(compartment) => {
            let machine = match compartment.kept() {
                Kept::Machine(machine) => machine,
                Kept::Signing(key) => {
                    return format!(
                        "the project's {}: every machine trusts it until the root's rollover \
                         distrusts it (roadmap M4.63) -- `atomos key rotate {}` alone leaves \
                         each trusting the old root, whose key {left} could read, until it is \
                         built again",
                        crate::vault::signing_said(key),
                        crate::key::word(crate::vault::signing_rotated(key))
                    );
                }
            };
            format!(
                "{machine}'s own vault and the passphrase it opens with, from which its device \
                 vault's and its pools' keys are derived. The step is M19.40's: each pool given a \
                 new encryption root by `atomos pool rotate` (roadmap M19.40, 40-poolrotate, on \
                 40-lossrekey's re-rooting) -- the hub's new generation held until a person \
                 decides it (01-madeonce), the room the re-encryption needs found or the rekey \
                 refused for lack of it -- and the residual of the escrowed key K made anew by \
                 04-escrowrotation. Until a new root is proven, which nothing in atomos does yet, \
                 it stays open, and one who kept the old passphrase reads every later raw backup \
                 of {machine}'s pools: taking it away (`atomos vault delete <project> \
                 {compartment}`) and installing {machine} anew from the next build changes the \
                 passphrase, never the pools' root (roadmap M19.65)"
            )
        }
        Subject::Machine(machine) => {
            let delivered = match derives.machines.get(machine).copied().flatten() {
                Some(true) => format!(
                    "`atomos publish {machine}` builds a version and pushes it: done once it \
                     runs it, marked good"
                ),
                None => format!(
                    "the project's machines do not read now; once they do, `atomos publish \
                     {machine}` builds a version and pushes it where versions are pushed to it: \
                     done once it runs it, marked good"
                ),
                Some(false) =>
                    "a version built since is given to it as it takes them -- a new medium where it \
                 takes them by stick -- and nothing that atomos reads says yet that it runs one: \
                 open until a machine's report of what it runs is read (roadmap M17.17)"
                    .to_owned(),
            };
            format!(
                "runs a version from before: it takes what {left} signs, trusts a recovery key \
                 replaced, and holds what was made anew in its old form. {delivered}"
            )
        }
        Subject::Peer { network, name } => format!(
            "a device outside atomos given the server key of the access to {network}, made \
             anew: until it is given its new profile -- by its person, or the administrator \
             who set it up -- its tunnel stays down, and it trusts the old key, which {left} \
             could read, so one who reaches its traffic can stand in for the router to it. \
             Done once {name} is taken out of the project and its router runs a version \
             without it, pushed by `atomos publish`. Given its new profile, it stays open all \
             the same: that it answers under the new key is not read yet (01-wireguardpeers), \
             and until it is, only taking it out closes its line"
        ),
    }
}

/// What is to be done for the entry `name` to be changed, as `derives`
/// reads the project.
fn entry_step(name: &str, derives: &Derives) -> String {
    if is_seed(name) {
        return "the seed of the checkpoint key of the project's admission register or of its \
                ledger, kept by atomos: it cannot be rotated yet -- whoever holds a copy signs \
                checkpoints every replica takes, until its rotation is built (decision 0349, \
                amended 2026-12-29)"
            .to_owned();
    }
    if atomos_dns::name::is_name(name, atomos_brake::kept::NAME) {
        return format!(
            "put in by a person: change it where it is used, then `atomos vault set {name}` \
             with the new one -- atomos never changes it to a value nobody uses; used nowhere \
             any more, `atomos vault delete {name}` takes it out, and `atomos vault close \
             {name}`, confirmed by its name, closes it for good"
        );
    }
    match &derives.keys {
        // The backup key no machine says, or where they do not read: kept all
        // the same.
        Err(_) if name == atomos_vault::deposit::ENTRY => leaving(BACKUP_KEY),
        Err(why) => format!(
            "kept by atomos, and made anew by `atomos key rotate` of its kind, which reads the \
             project's machines -- they do not read now: {why}"
        ),
        Ok(keys) => match keys.get(name) {
            Some(key) if key.is_root() => format!(
                "{}: every machine trusts it until the root's rollover distrusts it (roadmap \
                 M4.63) -- `atomos key rotate ca-root` alone leaves each trusting the old root, \
                 whose key the one who left holds, until it is built again",
                key.what
            ),
            Some(key) if key.kind() == KeyKind::Receiver => format!(
                "{}: `atomos key rotate receiver --of {}` makes it anew, and `atomos publish` \
                 takes the machine by the new key alone -- so the version that holds it reaches \
                 the machine on a new medium, never pushed; not made anew in the act, which \
                 would cut the machine off from every push",
                key.what, key.by
            ),
            Some(key) => match key.rotation() {
                derived::Rotation::By(rotation) => {
                    format!("{}: `{rotation}` makes it anew", key.what)
                }
                derived::Rotation::Cluster => format!(
                    "{}: made anew only by the cluster's own rotation of its authorities, \
                     applied live (roadmap M5.217, 47-k3srotation)",
                    key.what
                ),
                derived::Rotation::Leaving => leaving(&key.what),
            },
            // The backup key no machine is backed up with now still opens
            // what the machines deposited to it, a lost one's among them.
            None if name == atomos_vault::deposit::ENTRY => leaving(BACKUP_KEY),
            None => format!(
                "kept by atomos for what no machine of the project derives now: `atomos vault \
                 delete {name}` takes it out, before a machine that derives it again takes it up"
            ),
        },
    }
}

/// What the project's backup key is, where no machine of the project says
/// it.
const BACKUP_KEY: &str = "the project's backup key";

/// How the project's backup key pair, `what`, is treated as one who could
/// read it leaves -- kept open, not made anew -- and why it is kept whatever
/// the machines say now: it alone opens what was deposited to it (Q-397).
fn leaving(what: &str) -> String {
    format!(
        "{what}: not made anew yet as a holder of `full` leaves -- its rotation, which keeps \
         every pair it had, is no departure's yet (decision 0057) -- so every key a machine \
         deposited to it stays readable to them, and a new pair keeps only what is deposited \
         after it from them, never a pool they could open before (roadmap M10.16); kept, never \
         deleted, while a backup of the project's is: it alone opens the keys deposited to it, \
         a machine's that is lost or no longer the project's among them"
    )
}

/// Of what departures left open in the vault of the project whose file is
/// `project`, what a version of its machine `machine`, serving the accesses
/// `served` ([`served`]), built now proves done once the machine runs it, marked good
/// (`atomos publish`, decision 0098): the machine, since what the build
/// reads -- the vault as the departure left it, and the project's file
/// without the one who left -- holds the departure; and each device of an
/// access the machine serves that it no longer names, which its
/// version then admits no more. Read in the clear, before the build; no
/// clock is evidence of what an image holds (decision 0060 as amended
/// 2026-12-30), so a version built before, handed to `atomos publish`
/// finished, proves nothing.
///
/// # Errors
///
/// A vault that does not read.
pub(crate) fn awaiting(
    project: &Path,
    (machine, served): (&str, &BTreeMap<String, BTreeSet<String>>),
) -> Result<Vec<Open>, Error> {
    let path = crate::vault::beside(project);
    if !path.exists() {
        return Ok(Vec::new());
    }
    Ok(proven(sealed_at(&path)?.left_open(), (machine, served)))
}

/// The vault at `path`, read without opening it.
///
/// # Errors
///
/// A file that cannot be read, or no vault.
fn sealed_at(path: &Path) -> Result<Sealed, Error> {
    let written = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read the vault at {}", path.display()))?;
    atomos_vault::project::read(&written).with_context(|| format!("reading {}", path.display()))
}

/// `done`, the lines [`awaiting`] said a version built before `machine`
/// runs it proves done, closed in the vault of the project whose file is
/// `project` with the administrator's key `key`, which opens it, and each
/// said on `output` -- those lines alone, never another departure's of the
/// same thing since, and nothing opened where nothing is done.
///
/// # Errors
///
/// A vault that does not open or cannot be written.
pub(crate) fn closed(
    project: &Path,
    (machine, done): (&str, &[Open]),
    (key, output): (&atomos_vault::administrator::PrivateKey, &Output),
) -> Result<(), Error> {
    if done.is_empty() {
        return Ok(());
    }
    let mut guard = crate::vault::Guard::taken(project)?;
    let mut vault = guard.opened_with(key)?;
    let closed: Vec<&Open> = done.iter().filter(|open| vault.close(open)).collect();
    let unwritten = format!(
        "{machine} runs a version built since a departure, and what it proves done could not be \
         written into {}: `atomos publish {machine}` again writes it",
        guard.path().display()
    );
    guard.write(&vault).context(unwritten)?;
    for open in closed {
        output.note(&format!(
            "{}: done, of what {} leaving left open -- {machine} runs a version built since",
            open.subject, open.leaver.name
        ));
    }
    Ok(())
}

/// The devices each access of `config` names, by the access's network.
pub(crate) fn served(config: &atomos_config::schema::Config) -> BTreeMap<String, BTreeSet<String>> {
    config
        .wireguard
        .iter()
        .map(|access| {
            let names = access
                .peers
                .value
                .iter()
                .map(|peer| peer.name.value.clone());
            (access.network.value.clone(), names.collect())
        })
        .collect()
}

/// Of `record`, what a version of `machine` built now, serving the
/// accesses `served` -- each by its network, with the devices it names --
/// proves done once the machine runs it: [`awaiting`]'s rule.
fn proven(
    record: &atomos_vault::departure::Record,
    (machine, served): (&str, &BTreeMap<String, BTreeSet<String>>),
) -> Vec<Open> {
    record
        .iter()
        .filter(|open| match &open.subject {
            Subject::Machine(of) => of == machine,
            Subject::Peer { network, name } => served
                .get(network)
                .is_some_and(|names| !names.contains(name)),
            Subject::Entry { .. } | Subject::Compartment(_) => false,
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests;
