// SPDX-License-Identifier: Apache-2.0

//! The choices a project writes, each where it applies (the owner,
//! 2026-12-17; Q-518, [decision 0100](../../../docs/decisions/0100-no-implicit-choices.md)).
//!
//! **Absence means nothing, never something.** A choice -- what two
//! competent operators who know the same facts would rightly answer
//! differently, because their purposes differ -- is written in the files,
//! exactly where it applies, and nothing fills one in. Where it applies is
//! itself a consequence of the files, and each choice's is a predicate here:
//! `file_cache` on a machine with a pool, `sleep` on one that provides
//! nothing, `state` in a pool's `holds` on one with several pools, the project's
//! `time.servers` where a machine of it takes time from the internet.
//!
//! What was a default is now the **recommendation**: what `atomos init` and
//! the assistant write, and what the refusal of a file that writes none
//! proposes -- every choice missing at once, never only the first, each with
//! the line to copy, the recommended value and why, and the command that
//! writes it ([`Unwritten`], the error `choice-not-written`, which no
//! acknowledgement answers). A recommended value raises no warning (D6).
//!
//! [`settle`] is the one place the choices are read: it hands each machine
//! its [`Chosen`], or refuses. With the feature `recommended`, which the
//! tests alone enable, `crate::recommended` writes the recommendation of
//! every missing choice into the read files, so that a test of something
//! else states only what it is about -- the one helper of its kind.

use std::fmt;
use std::fmt::Write as _;

use atomos_yaml::Spanned;

use crate::error::{Error, Location};
use crate::project::{Attachment, Entry, ImageFile, Instances, Project};
use crate::schema::networks::{Internet, Isolation};
use crate::schema::retention::{Class, Periods, Retention};
use crate::schema::storage::Holds;
use crate::schema::units::{Duration, Share};
use crate::schema::wireguard::Tunnel;
use crate::schema::{Sleep, Target, at};

/// The keyboard layout atomos recommends, and `atomos init` writes: the
/// layout of a US keyboard. Decision 0100 recommends the layout of the
/// computer `init` runs on, which `init` does not read yet.
pub const KEYBOARD: &str = "us";

/// The locale atomos recommends: C with UTF-8, the same on every machine and
/// in every log; where a desktop session is configured, its person's
/// language is the one to write instead.
pub const LOCALE: &str = "C.UTF-8";

/// The share of the memory left once what the machine runs has its share
/// that atomos recommends its file cache may take: half (decision 0054;
/// M19.21's memory budget computes it once built).
pub const FILE_CACHE: u8 = 50;

/// The timezone atomos recommends for a site, and `atomos init` writes: UTC,
/// which a cloud project's site keeps too. Decision 0100 recommends the
/// zone of the computer `init` runs on, which `init` does not read yet.
pub const TIMEZONE: &str = "UTC";

/// The shell atomos recommends for a person's account.
pub const SHELL: &str = "/bin/bash";

/// The servers atomos recommends a project keeps time from (Q-150,
/// decision 0207's five operators, amended 2026-12-25 and 2026-12-31):
/// PTB's in Braunschweig and in Berlin, Netnod's in Stockholm and in
/// Gothenburg, BEV's two in Vienna -- the national time services of
/// Germany, Sweden and Austria -- the two SIDN runs for the Netherlands,
/// which take UTC(VSL), its legal time, and Cloudflare's, one name for its
/// servers worldwide. Each speaks NTS on its own name. SIDN's are preset
/// by the owner's leave (D-20261229-1147-17); the others offer
/// their time to anybody without registration, which is taken as the
/// permission RFC 8633 section 6.2 asks of a vendor (D-20261225-0926-2).
/// Agreement is counted per operator -- at least two, and more than half
/// of those that answer: an operator whose servers lie together is
/// outvoted by the others, and with one operator unreachable four still
/// set the clock, which one alone never does.
pub const TIME_SERVERS: [&str; 9] = [
    "ptbtime1.ptb.de",
    "ptbtime4.ptb.de",
    "sth1.nts.netnod.se",
    "gbg1.nts.netnod.se",
    "bevtime1.metrologie.at",
    "bevtime2.metrologie.at",
    "ntppool3.time.nl",
    "ntppool4.time.nl",
    "time.cloudflare.com",
];

/// What atomos recommends for `keyboard`, as a file writes it: the
/// schema registry's recommendation (`Field::recommend`).
pub(crate) fn recommended_keyboard() -> String {
    KEYBOARD.to_owned()
}

/// What atomos recommends for `locale`.
pub(crate) fn recommended_locale() -> String {
    LOCALE.to_owned()
}

/// What atomos recommends for `target`.
pub(crate) fn recommended_target() -> String {
    Target::Installation.word().to_owned()
}

/// What atomos recommends for `sleep`.
pub(crate) fn recommended_sleep() -> String {
    Sleep::Allowed.word().to_owned()
}

/// What atomos recommends for `file_cache`.
pub(crate) fn recommended_file_cache() -> String {
    format!("{FILE_CACHE}%")
}

/// What atomos recommends for `retention.personal_detail`.
pub(crate) fn recommended_personal_detail() -> String {
    format!("{}d", Class::PersonalDetail.recommended())
}

/// What atomos recommends for `retention.security_evidence`.
pub(crate) fn recommended_security_evidence() -> String {
    format!("{}d", Class::SecurityEvidence.recommended())
}

/// What atomos recommends for `retention.anonymous_aggregates`.
pub(crate) fn recommended_anonymous_aggregates() -> String {
    format!("{}d", Class::AnonymousAggregates.recommended())
}

/// What atomos recommends for `time.servers`.
pub(crate) fn recommended_time_servers() -> String {
    format!("[{}]", TIME_SERVERS.join(", "))
}

/// What atomos recommends for a project's `language` ([`LANGUAGE`]).
pub(crate) fn recommended_language() -> String {
    LANGUAGE.to_owned()
}

/// What atomos recommends for `location.lookup`.
pub(crate) fn recommended_lookup() -> String {
    crate::schema::location::Lookup::RECOMMENDED
        .word()
        .to_owned()
}

/// What atomos recommends for `backup.every`.
pub(crate) fn recommended_backup_every() -> String {
    format!("{}d", crate::schema::backup::EVERY_DAYS)
}

/// What atomos recommends for `backup.keep`.
pub(crate) fn recommended_backup_keep() -> String {
    format!("{}d", crate::schema::backup::KEEP_DAYS)
}

/// What atomos recommends for a person's `shell`.
pub(crate) fn recommended_shell() -> String {
    SHELL.to_owned()
}

/// What atomos recommends for a peer's `tunnel`, as `tunnels` proposes
/// it and `atomos vpn add` writes it where it is not told: the project's
/// networks alone.
pub const TUNNEL: Tunnel = Tunnel::Split;

/// What atomos recommends for a peer's `tunnel`, as a file writes it.
pub(crate) fn recommended_tunnel() -> String {
    TUNNEL.word().to_owned()
}

/// One choice a file does not write where it applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    /// The file it is to be written in.
    pub path: String,
    /// The field, as the file writes its path: `retention.security_evidence`.
    pub field: String,
    /// The line it goes after: the file's last, for a field of the file's
    /// top; its entry's name, for a field of an entry. Zero for a file
    /// with nothing in it. Where it [`Missing::replaces`], the first line it
    /// takes the place of.
    pub after: u64,
    /// Where the text takes the place of lines rather than following one:
    /// the last of them, `after` the first -- a field the file writes
    /// already, in any shape, that the choice extends, such as a pool's
    /// `holds`, rewritten as the canonical form writes it (decision 0282
    /// C1).
    pub replaces: Option<u64>,
    /// The text to copy, indented as it is written there, with its reason
    /// as a comment: one line, or a block's lines.
    pub text: String,
    /// The value recommended, as the file writes it; none where nothing is
    /// recommended (D2, rung 5), and the text names the answers.
    pub recommended: Option<String>,
    /// Why it is recommended, or what each answer costs.
    pub why: String,
    /// The command that writes it (the assistant's, M3.61).
    pub command: String,
    /// What the tests' helper writes into the read files
    /// (`crate::recommended`).
    pub fill: Fill,
}

/// Where a missing choice is filled, and with what: the tests' helper's
/// (`crate::recommended`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fill {
    /// The machine's `target`, of the machine at its index in the project.
    Target(usize, Target),
    /// Its `keyboard`.
    Keyboard(usize, String),
    /// Its `locale`.
    Locale(usize, String),
    /// Its `sleep`.
    Sleep(usize, Sleep),
    /// Its `file_cache`, in hundredths.
    FileCache(usize, u8),
    /// Words its pool of that index holds besides those it writes: `state`,
    /// `builds`, `tests`.
    Holds(usize, usize, Vec<Holds>),
    /// Its `updates.reachable_from`.
    Updates(usize, Vec<String>),
    /// The `shell` of its account of that index.
    Shell(usize, usize, String),
    /// The project's one site, its name and timezone, of one person.
    Site(String, String),
    /// The `people` of the project's site of that index: one.
    People(usize),
    /// The project's `time.servers`.
    TimeServers(Vec<String>),
    /// The project's `threats`, each feed by its word.
    Threats(Vec<String>),
    /// The project's `organisation`: a fact the helper writes as one of its
    /// own (`atomos_config::recommended`, the tests' feature).
    Organisation,
    /// The project's `title`, a fact the helper writes as one of its own.
    Title,
    /// The project's `language`.
    Language(String),
    /// The project's `location.lookup`.
    Location(crate::schema::location::Lookup),
    /// The project's `backup` block: `every` and `keep`, in days.
    Backup(u64, u64),
    /// The project's `backup.every`, in days.
    BackupEvery(u64),
    /// The project's `backup.keep`, in days.
    BackupKeep(u64),
    /// The project's `retention` block: each class's period, in days.
    Retention(Vec<(Class, u64)>),
    /// The `tunnel` of a peer: the network's index in the project's, and
    /// the peer's in its tunnel's.
    Tunnel(usize, usize, Tunnel),
    /// The project's `plane`: the machine's name.
    Plane(String),
    /// The `advertised_on` of the cluster of the project's site of that
    /// index: a network its members share, which nothing recommends --
    /// asked once every machine is assembled (`project::cluster`).
    ClusterNetwork(usize, String),
    /// A choice of an entry or a workload ([`crate::workload::choices`]).
    Platform(crate::workload::choices::Fill),
}

impl Fill {
    /// Whether the field is a fact only the project knows -- its
    /// organisation, its title, a site's people -- and no choice: its
    /// refusal says so (rules.md, S-CLASS-9, D4).
    #[must_use]
    pub const fn is_fact(&self) -> bool {
        matches!(self, Self::Organisation | Self::Title | Self::People(_))
    }
}

/// The files refused: every choice they do not write where it applies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct Unwritten {
    /// Each choice not written, in the order of the files and their lines.
    pub missing: Vec<Missing>,
}

impl fmt::Display for Unwritten {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, missing) in self.missing.iter().enumerate() {
            if index > 0 {
                formatter.write_str("\n\n")?;
            }
            write!(formatter, "{missing}")?;
        }
        Ok(())
    }
}

impl Missing {
    /// The diagnostic it is: where the choice goes, the lines to write
    /// there as they would stand, why, and the command that writes it, a
    /// block to copy.
    #[must_use]
    pub fn diagnostic(&self) -> crate::diagnostic::Diagnostic {
        let after = if let Some(last) = self.replaces.filter(|last| *last > self.after) {
            format!("in place of lines {} to {last}", self.after)
        } else if self.replaces.is_some() {
            format!("in place of line {}", self.after)
        } else if self.after == 0 {
            "at its start".to_owned()
        } else {
            format!("after line {}", self.after)
        };
        let mut said = crate::diagnostic::Diagnostic::new(
            &crate::warnings::CHOICE_NOT_WRITTEN,
            format!("{}: `{}` is not written", self.path, self.field),
        );
        said.at = Some(format!("{}, {after}", self.path));
        said.inserted = Some(atomos_output::Verbatim::new(&self.text));
        said.notes = vec![
            match &self.recommended {
                // A fact only the project knows is no choice (rules.md,
                // S-CLASS-9): refused where nothing derives it, never assumed.
                None if self.fill.is_fact() => format!(
                    "a fact atomos cannot know is written, never assumed (rules.md, D4); nothing \
                     is recommended here: {}",
                    self.why
                ),
                Some(value) => format!(
                    "every choice is written where it applies (rules.md, D7); {value} is \
                     recommended: {}",
                    self.why
                ),
                None => format!(
                    "every choice is written where it applies (rules.md, D7); nothing is \
                     recommended here: {}",
                    self.why
                ),
            },
            "or run, once the assistant is built (M3.61):".to_owned(),
        ];
        said.block = Some(atomos_output::Verbatim::new(&self.command));
        said
    }
}

impl fmt::Display for Missing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.diagnostic().rendered(&|_: &str| None))
    }
}

/// What the machine `name`, whose file is `machine`, of `project`
/// provides that others depend on its being up for: the project's plane
/// where it is `plane`, a network, a service of its own, a link's end, its
/// site's backups, an SSH listener it serves to others ([`ssh_served`]) --
/// as its file and its project say it before it is assembled. None where
/// it provides nothing, and `sleep` is its choice.
pub(crate) fn provided(
    project: &Project,
    (name, machine): (&str, &ImageFile),
    plane: Option<&str>,
) -> Option<String> {
    if plane == Some(name) {
        return Some("it runs the project's Management Plane".to_owned());
    }
    if let Some(network) = machine
        .networks
        .iter()
        .find(|attachment| attachment.provides())
    {
        return Some(format!("it provides {}", network.network.value));
    }
    if let Some(service) = machine.services.first() {
        return Some(format!("it runs the service {}", service.name.value));
    }
    if machine.pools.iter().any(|pool| pool.holds(Holds::Backups)) {
        return Some("a pool of it holds its site's backups".to_owned());
    }
    if let Some(served) = ssh_served(machine) {
        return Some(format!("its SSH lets {served} in, a person it serves"));
    }
    project
        .links
        .iter()
        .find(|link| link.between.value.iter().any(|end| end.value == name))
        .map(|link| format!("it ends the link {}", link.name.value))
}

/// The first account the SSH of `machine` lets in that is neither root nor
/// a person of its own desktop session: the one it serves SSH to.
///
/// SSH is served to others where it lets in an account that is neither
/// root nor a person of the machine's own desktop session: files over
/// SFTP, a shell somebody works in (the coordinator, 2026-12-23, on
/// roleout's review: a known fact, the listener others reach, never a
/// role). The person's own SSH into their machine, and root's, which
/// administers it, serve nobody else, so a machine reached by them alone
/// still sleeps as its person chooses.
fn ssh_served(machine: &ImageFile) -> Option<&str> {
    let ssh = machine.ssh.as_ref()?;
    let own = machine
        .desktop
        .as_ref()
        .map_or(&[][..], |desktop| desktop.value.users.as_slice());
    ssh.users
        .value
        .iter()
        .map(|user| user.user.value.as_str())
        .find(|user| *user != "root" && !own.iter().any(|person| person.value == *user))
}

impl Unwritten {
    /// Wrap into the error variant assembling a project returns.
    #[must_use]
    pub fn at(self) -> Error {
        Error::Unwritten(Box::new(self))
    }
}

/// What a machine of a project is, of what is chosen or follows for it: its
/// file's choices, and its site's and its project's it takes.
#[derive(Debug)]
pub struct Chosen {
    /// Its site's timezone.
    pub timezone: Spanned<String>,
    /// Its site's country, where the site writes one.
    pub country: Option<Spanned<String>>,
    /// `target`.
    pub target: Spanned<Target>,
    /// `keyboard`.
    pub keyboard: Spanned<String>,
    /// `locale`.
    pub locale: Spanned<String>,
    /// `sleep`, where it provides nothing.
    pub sleep: Option<Spanned<Sleep>>,
    /// Its project's `retention`: the periods of the classes it keeps,
    /// the journal's among them.
    pub retention: Periods,
    /// `file_cache`, where it has a pool.
    pub file_cache: Option<Spanned<Share>>,
}

/// A backup's `every` and `keep`, as the project writes them.
pub type BackupDays = (Spanned<Duration>, Spanned<Duration>);

/// What the project's choices settle for every machine of it: its backup's
/// days, where a pool of it holds backups.
#[derive(Debug)]
pub struct Settled {
    /// Each machine's, in the order they are read.
    pub machines: Vec<Chosen>,
    /// `backup.every` and `backup.keep`, where a pool holds backups.
    pub backup: Option<BackupDays>,
}

/// The choices of `project`, read from `project_path`, and of each machine
/// `read` of it -- its entry, its file's path and the file read -- each
/// where it applies: written, or every one missing refused at once -- a
/// site's cluster's `advertised_on` among them, of the networks its
/// members, every one read, are to share at static addresses.
///
/// # Errors
///
/// [`Error::Invalid`] at a cluster member's address that its assembly
/// refuses, or where a choice is written where it does not apply --
/// `sleep` on a machine that provides something, `file_cache` without a
/// pool, `state` in `holds` on a machine of one pool or on two, `threats`
/// where no machine resolves upstream or forwards -- or where a site's
/// country is not written that its timezone does not settle and a radio is
/// at; [`Unwritten`] naming every choice not written where it applies.
pub fn settle(
    project: &Project,
    project_path: &str,
    read: &[(&Entry, String, ImageFile)],
) -> Result<Settled, Error> {
    let files: Vec<(&Entry, &str, &ImageFile)> = read
        .iter()
        .map(|(entry, path, machine)| (*entry, path.as_str(), machine))
        .collect();
    let (backup, machines, mut missing) = gathered(project, project_path, &files)?;
    // A site's cluster's network, asked of every member's addresses as they
    // are to be put: with the others, all at once (S-CLASS-7).
    crate::project::cluster_network_unwritten(project, project_path, read, &mut missing)?;
    let all: Option<Vec<Chosen>> = machines.into_iter().collect();
    match all {
        Some(machines) if missing.is_empty() => Ok(Settled { machines, backup }),
        _ => Err(Unwritten { missing }.at()),
    }
}

/// What [`settle`] gathers: the backup's days, each machine's choices where
/// it writes every one, and every choice missing.
pub(crate) type Gathered = (Option<BackupDays>, Vec<Option<Chosen>>, Vec<Missing>);

/// The project's choices and each machine's of `files`, with every one
/// missing.
pub(crate) fn gathered(
    project: &Project,
    project_path: &str,
    files: &[(&Entry, &str, &ImageFile)],
) -> Result<Gathered, Error> {
    let mut missing = Vec::new();
    let backup = project_choices(project, project_path, files, &mut missing)?;
    let plane = plane(project, project_path, files, &mut missing)?;
    let mut machines = Vec::with_capacity(files.len());
    for (entry, path, machine) in files {
        let index = project
            .machines
            .iter()
            .position(|known| std::ptr::eq(known, *entry))
            .unwrap_or_default();
        let at_site = site_of(project, entry);
        countries_settled(project_path, at_site, machine)?;
        let asked = Asked {
            project,
            files,
            entry,
            index,
            path,
            machine,
            plane: plane.as_deref(),
            plane_written: project.plane.is_some(),
        };
        machines.push(asked.chosen(at_site, &mut missing)?);
    }
    crate::project::placement::jobs(project, files, plane.as_deref(), &mut missing)?;
    Ok((backup, machines, missing))
}

/// The site a machine is at, of a project that has one at least: its
/// entry's, or the project's one. None where it names none and there are
/// several, or no site at all -- which its project's check, and the choice
/// of a site, refuse.
fn site_of<'p>(project: &'p Project, entry: &Entry) -> Option<&'p crate::project::Site> {
    match &entry.site {
        Some(named) => project
            .sites
            .iter()
            .find(|site| site.name.value == named.value),
        None => match &project.sites[..] {
            [one] => Some(one),
            _ => None,
        },
    }
}

/// One machine's file, asked for its choices.
struct Asked<'a> {
    project: &'a Project,
    /// Every machine's file of the project read with it.
    files: &'a [(&'a Entry, &'a str, &'a ImageFile)],
    entry: &'a Entry,
    index: usize,
    path: &'a str,
    machine: &'a ImageFile,
    /// The machine the project's plane runs on: written, or recommended
    /// where it is missing -- so that the choices a refusal proposes at
    /// once hold together. None in an image project.
    plane: Option<&'a str>,
    /// Whether the project writes its plane, rather than its being
    /// recommended.
    plane_written: bool,
}

impl Asked<'_> {
    /// A missing choice of this machine's file's top: after its last line.
    fn top(&self, field: &str, (text, value): (String, String), why: &str, fill: Fill) -> Missing {
        Missing {
            path: self.path.to_owned(),
            field: field.to_owned(),
            after: self.machine.ends,
            replaces: None,
            command: format!(
                "atomos machine set {} {field}={value}",
                self.entry.name.value
            ),
            text,
            recommended: Some(value),
            why: why.to_owned(),
            fill,
        }
    }

    /// The machine's choices of its file's top, and the per-entry ones of
    /// its accounts and pools: each missing one said in `missing`.
    fn chosen(
        &self,
        site: Option<&crate::project::Site>,
        missing: &mut Vec<Missing>,
    ) -> Result<Option<Chosen>, Error> {
        let machine = self.machine;
        let index = self.index;
        let target = written(machine.target.as_ref(), missing, || {
            self.top(
                "target",
                (
                    "target: installation  # installed on the machine's own disks; vm for a \
                     virtual machine"
                        .to_owned(),
                    "installation".to_owned(),
                ),
                "an image an installer lays onto the machine's own disks; `vm` for a virtual \
                 machine's disk",
                Fill::Target(index, Target::Installation),
            )
        });
        let keyboard = written(machine.keyboard.as_ref(), missing, || {
            self.top(
                "keyboard",
                (
                    format!("keyboard: {KEYBOARD}  # the console's layout, for a passphrase typed at boot"),
                    KEYBOARD.to_owned(),
                ),
                "the layout of the keyboard at the machine's console, where a recovery \
                 passphrase is typed",
                Fill::Keyboard(index, KEYBOARD.to_owned()),
            )
        });
        let locale = written(machine.locale.as_ref(), missing, || {
            self.top(
                "locale",
                (
                    format!(
                        "locale: {LOCALE}  # messages and formats; a person's language where \
                         people use it"
                    ),
                    LOCALE.to_owned(),
                ),
                "the same messages and formats on every machine and in every log; a \
                 person's language where a desktop session is configured",
                Fill::Locale(index, LOCALE.to_owned()),
            )
        });
        let sleep = self.sleep(missing)?;
        let file_cache = self.file_cache(missing)?;
        self.state(missing)?;
        self.updates(missing)?;
        self.shells(missing);
        let retention = periods(self.project);
        Ok(match (site, target, keyboard, locale, retention) {
            (Some(site), Some(target), Some(keyboard), Some(locale), Some(retention)) => {
                Some(Chosen {
                    timezone: site.timezone.clone(),
                    country: site.country.clone(),
                    target,
                    keyboard,
                    locale,
                    sleep,
                    retention,
                    file_cache,
                })
            }
            _ => None,
        })
    }

    /// Whether the machine provides anything others depend on its being up
    /// for ([`provided`]) -- the project's plane where `plane` counts it,
    /// which it does not where it is only recommended and a line of the
    /// machine's stands against it.
    fn provides(&self, plane: bool) -> Option<String> {
        provided(
            self.project,
            (self.entry.name.value.as_reference(), self.machine),
            self.plane.filter(|_| plane),
        )
    }

    /// `sleep`: a choice where the machine provides nothing; where it
    /// provides anything, it never sleeps, which follows, and written it is
    /// refused.
    fn sleep(&self, missing: &mut Vec<Missing>) -> Result<Option<Spanned<Sleep>>, Error> {
        let written = &self.machine.sleep;
        // A plane only recommended asks no `sleep` of its machine, so that
        // the choices a refusal proposes hold together; one written stands
        // until the plane is written, as the plane's refusal comes first.
        match (
            self.provides(self.plane_written || written.is_none()),
            written,
        ) {
            (Some(provides), Some(sleep)) => Err(follows(
                self.path,
                at(sleep),
                "sleep",
                &format!("sleep: {}", sleep.value.word()),
                &format!("{provides}, so it never sleeps"),
            )),
            (Some(_), None) => Ok(None),
            (None, Some(sleep)) => Ok(Some(sleep.clone())),
            (None, None) => {
                missing.push(self.top(
                    "sleep",
                    (
                        "sleep: allowed  # lid, keys and idle time may suspend it; a machine \
                         that provides anything never sleeps (derived)"
                            .to_owned(),
                        "allowed".to_owned(),
                    ),
                    "nothing depends on the machine being up: a lid closed, a sleep key or idle \
                     time may suspend it; one that provides anything never sleeps (derived)",
                    Fill::Sleep(self.index, Sleep::Allowed),
                ));
                Ok(None)
            }
        }
    }

    /// `file_cache`: a choice on a machine with a pool, and nothing on one
    /// without, where it is refused; refused at 100 % too, a limit OpenZFS
    /// ignores, as it takes `zfs_arc_max` only below all the memory. None
    /// where it does not apply, or is missing, which `missing` then says.
    fn file_cache(&self, missing: &mut Vec<Missing>) -> Result<Option<Spanned<Share>>, Error> {
        let written = &self.machine.file_cache;
        match (self.machine.pools.is_empty(), written) {
            (true, Some(share)) => Err(refused(
                self.path,
                at(share),
                "file_cache",
                (
                    "a file cache on a machine without a pool",
                    "file_cache on a machine with a pool, or none",
                ),
                format!("file_cache: {}", share.value),
                "take it out: the file cache is ZFS's, of a machine's pools, and one without \
                 any caches nothing of them",
            )),
            (true, None) => Ok(None),
            (false, Some(share)) if share.value.percent() == 100 => Err(refused(
                self.path,
                at(share),
                "file_cache",
                ("a file cache of all the memory", "file_cache below 100%"),
                format!("file_cache: {}", share.value),
                "write less than 100%: OpenZFS ignores a limit of all the memory and keeps its \
                 own, so the cache would not be held to what is written",
            )),
            (false, Some(share)) => Ok(Some(share.clone())),
            (false, None) => {
                missing.push(self.top(
                    "file_cache",
                    (
                        format!(
                            "file_cache: {FILE_CACHE}%  # of the memory left once what the \
                             machine runs has its share"
                        ),
                        format!("{FILE_CACHE}%"),
                    ),
                    "half of what is left caches the pools, and half is headroom for what the \
                     machine runs to grow into; a machine that serves files from its pools \
                     takes more, one whose services grow unpredictably less",
                    Fill::FileCache(self.index, FILE_CACHE),
                ));
                Ok(None)
            }
        }
    }

    /// `state` in a pool's `holds`: on one of a machine's several pools, written once;
    /// with one pool its state is there, which follows.
    fn state(&self, missing: &mut Vec<Missing>) -> Result<(), Error> {
        let pools = &self.machine.pools;
        let holding: Vec<(usize, &Spanned<Holds>)> = pools
            .iter()
            .enumerate()
            .filter_map(|(index, pool)| pool.holding(Holds::State).map(|holds| (index, holds)))
            .collect();
        match (pools.len(), &holding[..]) {
            (1, [(_, holds)]) => Err(follows(
                self.path,
                at(holds),
                "pools.holds",
                "state",
                "the machine has one pool, which holds its state",
            )),
            (_, [_, (_, second), ..]) => Err(refused(
                self.path,
                at(second),
                "pools.holds",
                (
                    "the machine's state held on two pools",
                    "state in the `holds` of one pool",
                ),
                "state, on two pools".to_owned(),
                "take it from all but one: the journal, the device vault and what the \
                 services keep are on one pool",
            )),
            (0 | 1, []) | (_, [_]) => Ok(()),
            (_, []) => {
                // The first pool that holds nothing else; or else the first,
                // its words kept.
                let index = pools
                    .iter()
                    .position(|pool| pool.holds.is_none())
                    .unwrap_or_default();
                let pool = &pools[index];
                let (after, replaces, text, list) = crate::project::placement::holds_line(
                    pool,
                    &[Holds::State],
                    "the journal, the device vault, what its services keep",
                );
                missing.push(Missing {
                    path: self.path.to_owned(),
                    field: "pools.holds".to_owned(),
                    after,
                    replaces,
                    text,
                    recommended: Some(format!("state, on {}", pool.name.value)),
                    why: if replaces.is_none() {
                        "the machine has several pools, and its state is kept on one of them: \
                         the first that holds nothing else"
                    } else {
                        "the machine has several pools, and its state is kept on one of them: \
                         each holds something else, and the first takes it beside the rest"
                    }
                    .to_owned(),
                    command: format!(
                        "atomos machine set {} pools.{}.holds=[{list}]",
                        self.entry.name.value, pool.name.value
                    ),
                    fill: Fill::Holds(self.index, index, vec![Holds::State]),
                });
                Ok(())
            }
        }
    }

    /// `updates.reachable_from`: a choice on a single machine on a network,
    /// of a project that admits an administrator who pushes versions --
    /// recommended, decision 0098's rule, the networks the project runs
    /// that the machine is on but one the internet reaches into, one whose
    /// DHCP pool hands an address to any device, and one whose clients are
    /// kept apart where it has no address of its own; nothing recommended
    /// where that is none.
    ///
    /// Written where it does not apply, it is refused: on a class, which
    /// runs no receiver while its devices would answer with one key between
    /// them (`unbuilt-receiver`); on a machine on no network, which nothing
    /// reaches; and in a project nobody pushes a version in.
    fn updates(&self, missing: &mut Vec<Missing>) -> Result<(), Error> {
        let not_applying = if self.entry.instances.value == Instances::Many {
            Some(
                "a class runs no receiver: its machines would answer with one key between them, \
                 which a stolen one would give away for all, and take their versions by their \
                 installation medium, or from a Management Server once there is one",
            )
        } else if self.machine.networks.is_empty() {
            Some("the machine is on no network, so nothing reaches it to push a version")
        } else if !pushes(self.project) {
            Some(
                "its project admits no administrator who signs and pushes a version: admit one \
                 with `atomos admin`, or take it out",
            )
        } else {
            None
        };
        match (not_applying, &self.machine.updates) {
            (Some(why), Some(updates)) => {
                return Err(refused(
                    self.path,
                    at(updates),
                    "updates",
                    (
                        "how versions reach a machine no version is pushed to",
                        "updates on a single machine on a network, in a project that admits \
                         an administrator who pushes",
                    ),
                    "updates".to_owned(),
                    &format!("take it out: {why}"),
                ));
            }
            (Some(_), None) | (None, Some(_)) => return Ok(()),
            (None, None) => {}
        }
        let (ended, rest) = self.runs_inside();
        let through = match (ended.as_slice(), rest.is_empty()) {
            ([], _) => String::new(),
            (accesses, alone) => format!(
                "; {}{}, the WireGuard {} it ends, through which its administrators reach it \
                 from anywhere, the receiver opened on no network the internet reaches into \
                 (D-20261231-0202)",
                accesses.join(", "),
                if alone { "" } else { " first" },
                if accesses.len() == 1 {
                    "access"
                } else {
                    "accesses"
                },
            ),
        };
        let networks: Vec<String> = ended.into_iter().chain(rest).collect();
        let listed = networks.join(", ");
        let (recommended, why) = if networks.is_empty() {
            (
                None,
                "no network the project runs reaches it but one the internet reaches into, one \
                 whose DHCP pool hands an address to any device -- a network for guests -- or \
                 one whose clients are kept apart where it has no address of its own: name such \
                 a network, a weakening acknowledged as reached-from-the-internet where the \
                 internet reaches into it, or write [] for versions by stick alone, acknowledged \
                 as updates-by-stick-alone"
                    .to_owned(),
            )
        } else {
            (
                Some(format!("[{listed}]")),
                format!(
                    "the networks the project runs that the machine is on, but one the internet \
                     reaches into, one whose DHCP pool hands an address to any device -- a \
                     network for guests -- and one whose clients are kept apart where it has no \
                     address of its own (decision 0098, Q-492){through}"
                ),
            )
        };
        missing.push(Missing {
            path: self.path.to_owned(),
            field: "updates.reachable_from".to_owned(),
            after: self.machine.ends,
            replaces: None,
            text: format!(
                "updates: {{ reachable_from: [{listed}] }}  # the networks a pushed version may \
                 arrive on; [] for versions by stick alone"
            ),
            command: format!(
                "atomos machine set {} updates.reachable_from=[{listed}]",
                self.entry.name.value
            ),
            recommended,
            why,
            fill: Fill::Updates(self.index, networks),
        });
        Ok(())
    }

    /// The networks of the machine's that its project runs -- it provides
    /// them, or another machine of the project read with it does -- that
    /// the internet does not reach into: never somebody else's, a cafe's or
    /// a provider's, behind which the internet is (decision 0098, the review
    /// of 2026-12-16) -- and never a network for guests. Whether a network
    /// keeps its clients apart tells one from another no more, as every
    /// network does (Q-492): until `for: guests` names one (roadmap
    /// M5.125), a network whose DHCP pool hands an address to any device is
    /// taken for one, and left out (the coordinator's decision of
    /// 2026-12-22). And a network kept apart the machine has no address of
    /// its own on, taking one by DHCP or from a session, is left out too:
    /// its provider could let no client through to it, and the build
    /// refuses an opening there. Each in its file's order, apart: first the
    /// `WireGuard` accesses the machine ends, then the rest
    /// (D-20261231-0202) -- through an access its administrators reach it
    /// from anywhere, the receiver opened on no network the internet
    /// reaches into. An access on a network whose DHCP pool hands an
    /// address to any device is left out as every such network is: the
    /// receiver would be opened to that network's guests.
    fn runs_inside(&self) -> (Vec<String>, Vec<String>) {
        let (ended, rest): (Vec<_>, Vec<_>) = self
            .machine
            .networks
            .iter()
            .filter(|attachment| {
                let Some(network) = self.project.network(&attachment.network.value) else {
                    return false;
                };
                let run = attachment.provides()
                    || self.files.iter().any(|(other, _, file)| {
                        !std::ptr::eq(*other, self.entry)
                            && file.networks.iter().any(|there| {
                                there.network.value == attachment.network.value && there.provides()
                            })
                    });
                let exposed = network
                    .internet
                    .as_ref()
                    .is_some_and(|internet| internet.value == Internet::Exposed);
                let pooled = network.dhcp.is_some();
                let apart = network
                    .isolation
                    .as_ref()
                    .is_none_or(|isolation| isolation.value == Isolation::Clients);
                let unnamed = attachment.pppoe.is_some()
                    || attachment
                        .address
                        .as_ref()
                        .is_some_and(|address| address.value == "dhcp");
                // Its provider could let no client through to it there.
                let unreached = apart && unnamed && !attachment.provides();
                run && !exposed && !pooled && !unreached
            })
            .partition(|attachment| {
                attachment.provides()
                    && self
                        .project
                        .network(&attachment.network.value)
                        .is_some_and(|network| network.wireguard.is_some())
            });
        let named = |attachments: Vec<&Attachment>| {
            attachments
                .into_iter()
                .map(|attachment| attachment.network.value.clone())
                .collect()
        };
        (named(ended), named(rest))
    }

    /// Each person's account's `shell`: a choice of the person's.
    fn shells(&self, missing: &mut Vec<Missing>) {
        for (index, user) in self.machine.users.iter().enumerate() {
            if user.service.value || user.shell.is_some() {
                continue;
            }
            missing.push(Missing {
                path: self.path.to_owned(),
                field: "users.shell".to_owned(),
                after: user.name.defined.line(),
                replaces: None,
                text: format!(
                    "{}shell: {SHELL}  # the login shell of the person",
                    indent_of(&user.name)
                ),
                recommended: Some(SHELL.to_owned()),
                why: format!(
                    "{} is a person's account, who logs in: the shell Debian gives its people",
                    user.name.value
                ),
                command: format!(
                    "atomos machine set {} users.{}.shell={SHELL}",
                    self.entry.name.value, user.name.value
                ),
                fill: Fill::Shell(self.index, index, SHELL.to_owned()),
            });
        }
    }
}

/// A choice written, or the missing one `said` describes pushed to
/// `missing`.
fn written<T: Clone>(
    value: Option<&Spanned<T>>,
    missing: &mut Vec<Missing>,
    said: impl FnOnce() -> Missing,
) -> Option<Spanned<T>> {
    if value.is_none() {
        missing.push(said());
    }
    value.cloned()
}

/// Whether `project` admits an administrator who signs and pushes a
/// version: one admitted, who holds `full`.
fn pushes(project: &Project) -> bool {
    project
        .administrators
        .iter()
        .any(crate::schema::administrators::is_owner)
}

/// The spaces before an entry's keys: those before its `name`, whose value
/// a file's location is of.
pub(crate) fn indent_of(name: &Spanned<String>) -> String {
    indent_of_key(name, "name")
}

/// The spaces before an entry's keys: those before its `key`, whose value
/// `value` is.
pub(crate) fn indent_of_key<T>(value: &Spanned<T>, key: &str) -> String {
    indent_at(value.defined.column(), key)
}

/// The project's choices -- its sites, its time servers, its threat feeds,
/// each peer's tunnel and its backup's days -- each where it applies: the
/// backup's days returned where a pool holds backups and both are written.
fn project_choices(
    project: &Project,
    path: &str,
    read: &[(&Entry, &str, &ImageFile)],
    missing: &mut Vec<Missing>,
) -> Result<Option<BackupDays>, Error> {
    metadata(project, path, missing);
    sites(project, path, missing);
    retention(project, path, missing)?;
    time(project, path, read, missing);
    threats(project, path, read, missing)?;
    location(project, path, read, missing)?;
    tunnels(project, path, missing);
    crate::workload::choices::gathered(project, path, read, missing)?;
    Ok(backup(project, path, read, missing))
}

/// The project's `plane`, where the project is managed by anything
/// but the plane itself (Q-511, Q-621): its triggers named, and the machine
/// the placement model recommends ([`crate::project::placement::best`]) --
/// refused where no single machine nor a pair's member is there to run it.
/// The machine the plane runs on, written or recommended; none in an image
/// project.
///
/// # Errors
///
/// [`Error::Invalid`] at the project's name where it is managed and has
/// neither a single machine nor a router pair, whose member a plane may
/// run on: a class's devices are any number.
fn plane(
    project: &Project,
    path: &str,
    read: &[(&Entry, &str, &ImageFile)],
    missing: &mut Vec<Missing>,
) -> Result<Option<String>, Error> {
    use crate::project::placement::{self, Placement};
    use crate::project::plane::{self, Kind};
    if let Some(written) = &project.plane {
        return Ok(Some(written.value.clone()));
    }
    let Kind::Managed(triggers) = plane::kind(project, read) else {
        return Ok(None);
    };
    let why: Vec<String> = triggers.iter().map(ToString::to_string).collect();
    let Some(machine) = placement::best(project, read, Placement::Plane, None) else {
        return Err(refused(
            path,
            at(&project.name),
            "plane",
            (
                "a managed project with no single machine to run its plane",
                "a single machine, `instances: one`, or a router pair's member, that runs the \
                 plane",
            ),
            why.join("; "),
            "a managed project has one atomos Management Plane, which runs on one machine (Q-511, \
             Q-621), and a class's devices are any number: add a single machine for it, and \
             write it as `plane`",
        ));
    };
    let because = placement::recommended_because(project, read, Placement::Plane, &machine);
    missing.push(Missing {
        path: path.to_owned(),
        field: "plane".to_owned(),
        after: project.ends,
        replaces: None,
        text: format!("plane: {machine}  # where the atomos Management Plane runs, whole"),
        recommended: Some(machine.clone()),
        why: format!(
            "the project is managed -- {} -- and a managed project has one atomos Management \
             Plane, indivisible, on the one machine it writes (Q-511, Q-621); {machine} suits \
             it best: {because}",
            why.join("; ")
        ),
        command: format!("atomos project set plane={machine}"),
        fill: Fill::Plane(machine.clone()),
    });
    Ok(Some(machine))
}

/// What a project's missing `organisation` is proposed with: no name,
/// which the reader would take as the organisation's, but a placeholder the
/// project's check refuses where it is left in, as [`COUNT`] is read as
/// none.
pub const ORGANISATION: &str = "<organisation>";

/// What a project's missing `title` is proposed with, refused where it is
/// left in, as [`ORGANISATION`] is.
pub const TITLE: &str = "<title>";

/// The language atomos recommends for a project's release document, and
/// `atomos init` writes: English, `en` as BCP 47 tags it (RFC 5646), the
/// language a reader anywhere is likeliest to read -- an organisation that
/// writes in another writes its own.
pub const LANGUAGE: &str = "en";

/// The project's metadata (Q-504, decision 0314): its `organisation` and
/// its `title`, facts only the project knows, with nothing recommended, and
/// its `language`, `en` recommended -- each written in every project a
/// person wrote, and proposed after the file's last line, as its other
/// choices are. Nothing is asked of the project a machine's file is read in
/// alone ([`crate::project::lone`]), which is no organisation's.
fn metadata(project: &Project, path: &str, missing: &mut Vec<Missing>) {
    if project.lone {
        return;
    }
    let after = project.ends;
    let at_the_end =
        |field: &str, (text, value): (String, &str), recommended: bool, why: &str, fill: Fill| {
            Missing {
                path: path.to_owned(),
                field: field.to_owned(),
                after,
                replaces: None,
                text,
                recommended: recommended.then(|| value.to_owned()),
                why: why.to_owned(),
                command: format!("atomos project set {field}={value}"),
                fill,
            }
        };
    if project.organisation.is_none() {
        missing.push(at_the_end(
            "organisation",
            (
                format!(
                    "organisation: {ORGANISATION}  # the organisation the project is of, as it \
                     names itself"
                ),
                ORGANISATION,
            ),
            false,
            "the organisation a project is of is a fact only the project knows: the first line \
             of the release document every version comes with (Q-504, decision 0314), which \
             nothing derives",
            Fill::Organisation,
        ));
    }
    if project.title.is_none() {
        missing.push(at_the_end(
            "title",
            (
                format!(
                    "title: {TITLE}  # the project's title for a reader: the release document's"
                ),
                TITLE,
            ),
            false,
            "a project's title is a fact only the project knows: the title of the release \
             document every version comes with (Q-504, decision 0314), which nothing derives",
            Fill::Title,
        ));
    }
    if project.language.is_none() {
        missing.push(at_the_end(
            "language",
            (
                format!(
                    "language: {LANGUAGE}  # the organisation's language, a BCP 47 tag: its \
                     documents'"
                ),
                LANGUAGE,
            ),
            true,
            "the language the release document's first page is written in, a tag of BCP 47 \
             (RFC 5646): English, which a reader anywhere is likeliest to read; an organisation \
             that writes in another writes its own, `de` (Q-504, decision 0314)",
            Fill::Language(LANGUAGE.to_owned()),
        ));
    }
}

/// The project's `sites`: one at least, where every machine of it stands,
/// each with how many people work from it -- a fact only the project knows,
/// required (the owner's decision of 2026-12-20, amending decision 0084),
/// with nothing recommended.
fn sites(project: &Project, path: &str, missing: &mut Vec<Missing>) {
    if project.sites.is_empty() {
        let name = &project.name.value;
        missing.push(Missing {
            path: path.to_owned(),
            field: "sites".to_owned(),
            after: project.ends,
            replaces: None,
            text: format!(
                "sites:\n  - name: {name}\n    timezone: {TIMEZONE}  # the machines' clocks: the \
                 zone they stand in\n    {PEOPLE_LINE}"
            ),
            recommended: Some(format!("a site, {name}, on {TIMEZONE}")),
            why: format!(
                "every machine is at a site, whose zone its clock keeps: the zone of the place \
                 the machines stand in, and UTC for a cloud project's -- and {PEOPLE_WHY}"
            ),
            command: format!(
                "atomos site create {name} --set timezone={TIMEZONE} --set people=<count>"
            ),
            fill: Fill::Site(name.clone(), TIMEZONE.to_owned()),
        });
    }
    for (index, site) in project.sites.iter().enumerate() {
        if site.people.is_some() {
            continue;
        }
        let last = [
            Some(site.name.defined.line()),
            Some(site.timezone.defined.line()),
            site.country.as_ref().map(|country| country.defined.line()),
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or_default();
        missing.push(Missing {
            path: path.to_owned(),
            field: "sites.people".to_owned(),
            after: last,
            replaces: None,
            text: format!("{}{PEOPLE_LINE}", indent_of(&site.name)),
            recommended: None,
            why: PEOPLE_WHY.to_owned(),
            command: format!("atomos site set {} people=<count>", site.name.value),
            fill: Fill::People(index),
        });
    }
}

/// What a site's missing `people` is proposed with: no number, which the
/// reader would take as the count, but a placeholder that reads as none
/// until the file writes its own.
pub const COUNT: &str = "<count>";

/// What a missing size only the project knows is proposed with -- a
/// workload's memory -- read as none until the file writes its own, as
/// [`COUNT`] is.
pub const AMOUNT: &str = "<size>";

/// The line a site's missing `people` is proposed as: [`COUNT`], which the
/// file replaces with its own, as the comment says.
const PEOPLE_LINE: &str = "people: <count>  # how many people work from the site";

/// Why a site writes its `people`.
const PEOPLE_WHY: &str = "how many people work from a site is a fact only the project knows: the \
                          headcount the continuity model weighs an outage and a measure by \
                          (decision 0084), which nothing estimates";

/// The classes the project keeps a kind of data of ([`Class::kept`]),
/// whose periods it writes.
fn kept_classes() -> Vec<Class> {
    Class::ALL
        .into_iter()
        .filter(|class| class.kept())
        .collect()
}

/// The project's `retention` (decision 0160): each class's period, a choice
/// written where the project keeps a kind of data of the class
/// ([`Class::kept`]) -- the security evidence's in every project, its
/// machines keeping their journals -- and refused where it keeps none, a
/// period nothing keeps by doing nothing (§11b). Every kept class the
/// block leaves out is said in `missing`, the whole block where it is
/// missing whole ([`Retention::unwritten`]).
fn retention(project: &Project, path: &str, missing: &mut Vec<Missing>) -> Result<(), Error> {
    let kept = kept_classes();
    if let Some(block) = project.retention.as_ref() {
        for class in Class::ALL.into_iter().filter(|class| !kept.contains(class)) {
            if let Some(period) = block.value.written(class) {
                return Err(refused(
                    path,
                    at(period),
                    &format!("retention.{}", class.key()),
                    (
                        &format!(
                            "a period for {}, which nothing the project keeps",
                            class.word()
                        ),
                        "a period for each class the project keeps a kind of data of",
                    ),
                    class.kept_by().to_owned(),
                    "take it out: a period nothing keeps by does nothing, and the line comes \
                     back with what keeps the class",
                ));
            }
        }
    }
    let Some(unwritten) = Retention::unwritten(project.retention.as_ref(), &kept, project.ends)
    else {
        return Ok(());
    };
    let classes = unwritten.classes;
    missing.push(Missing {
        path: path.to_owned(),
        field: unwritten.field,
        after: unwritten.after,
        replaces: None,
        text: unwritten.text,
        recommended: Some(
            classes
                .iter()
                .map(|class| format!("{} {}d", class.word(), class.recommended()))
                .collect::<Vec<_>>()
                .join(", "),
        ),
        why: classes
            .iter()
            .map(|class| class.source())
            .collect::<Vec<_>>()
            .join("; "),
        command: format!(
            "atomos project set {}",
            classes
                .iter()
                .map(|class| format!("retention.{}={}d", class.key(), class.recommended()))
                .collect::<Vec<_>>()
                .join(" ")
        ),
        fill: Fill::Retention(
            classes
                .iter()
                .map(|class| (*class, class.recommended()))
                .collect(),
        ),
    });
    Ok(())
}

/// The project's periods, settled: where its `retention` writes the
/// period of every class it keeps; none while one is missing, which
/// [`retention`] says.
fn periods(project: &Project) -> Option<Periods> {
    Periods::settled(
        project.retention.as_ref().map(|block| &block.value),
        &kept_classes(),
    )
}

/// The project's `time.servers`, where a machine of it takes time from the
/// internet: a network of the project the internet is on, or a machine's
/// own way out.
fn time(
    project: &Project,
    path: &str,
    read: &[(&Entry, &str, &ImageFile)],
    missing: &mut Vec<Missing>,
) {
    let files = || read.iter().map(|(_, _, machine)| *machine);
    let online = project.networks.iter().any(|network| {
        network
            .internet
            .as_ref()
            .is_some_and(|internet| internet.value != Internet::None)
    }) || files().any(|machine| {
        machine.networks.iter().any(|attachment| {
            attachment.pppoe.is_some()
                || attachment
                    .way_out
                    .as_ref()
                    .is_some_and(|way_out| way_out.value)
        })
    });
    if online && project.time.is_none() {
        let servers = TIME_SERVERS.join(", ");
        missing.push(Missing {
            path: path.to_owned(),
            field: "time.servers".to_owned(),
            after: project.ends,
            replaces: None,
            text: format!(
                "time:\n  servers: [{servers}]  # five operators, four of them keepers or \
                 carriers of legal time, so an operator that lies is outvoted"
            ),
            recommended: Some(format!("[{servers}]")),
            why: "a machine of the project takes time from the internet, and whose clocks it \
                  trusts is the project's: PTB's, Netnod's and BEV's, the national time services \
                  of Germany, Sweden and Austria, TimeNL's, which carries the Netherlands' legal \
                  time, two each, and Cloudflare's, all over NTS, so that an operator that lies \
                  is outvoted by the others and one unreachable leaves four"
                .to_owned(),
            command: format!("atomos project set time.servers=[{servers}]"),
            fill: Fill::TimeServers(
                TIME_SERVERS
                    .iter()
                    .map(|server| (*server).to_owned())
                    .collect(),
            ),
        });
    }
}

/// The project's `threats`, where a machine of it resolves upstream or
/// forwards for others, and refused where none of the whole project does.
fn threats(
    project: &Project,
    path: &str,
    read: &[(&Entry, &str, &ImageFile)],
    missing: &mut Vec<Missing>,
) -> Result<(), Error> {
    let protected = read
        .iter()
        .any(|(_, _, machine)| machine.dns.is_some() || !machine.firewall.routes.is_empty());
    match (&project.threats, protected) {
        (Some(threats), false) if read.len() == project.machines.len() => {
            return Err(refused(
                path,
                at(threats),
                "threats",
                (
                    "threat feeds no machine of the project takes",
                    "threats where a machine resolves upstream or forwards for others",
                ),
                "no machine writes `dns` or `firewall.routes`".to_owned(),
                "take it out: a feed is fetched by a machine that resolves upstream, or that \
                 forwards for others, and the project has none",
            ));
        }
        (None, true) => {
            let recommended = crate::schema::threats::recommended();
            let mut text = "threats:".to_owned();
            for (feed, comment) in &recommended {
                let _ = write!(text, "\n  - feed: {}  # {comment}", feed.word());
            }
            let words: Vec<String> = recommended
                .iter()
                .map(|(feed, _)| feed.word().to_owned())
                .collect();
            missing.push(Missing {
                path: path.to_owned(),
                field: "threats".to_owned(),
                after: project.ends,
                replaces: None,
                text,
                recommended: Some(format!("[{}]", words.join(", "))),
                why: "a machine of the project resolves upstream or forwards for others: every \
                      free feed of the catalogue, its terms accepted by naming it; a feed \
                      needing an account is added with its key"
                    .to_owned(),
                command: format!("atomos project set threats=[{}]", words.join(", ")),
                fill: Fill::Threats(words),
            });
        }
        _ => {}
    }
    Ok(())
}

/// The project's `location`, where a machine of it has a desktop session,
/// and refused where none of the whole project has (decision 0201).
fn location(
    project: &Project,
    path: &str,
    read: &[(&Entry, &str, &ImageFile)],
    missing: &mut Vec<Missing>,
) -> Result<(), Error> {
    use crate::schema::location::Lookup;
    let desktops = read.iter().any(|(_, _, machine)| machine.desktop.is_some());
    match (&project.location, desktops) {
        (Some(location), false) if read.len() == project.machines.len() => Err(refused(
            path,
            at(location),
            "location",
            (
                "a location lookup no machine of the project makes",
                "location where a machine has a desktop session",
            ),
            "no machine writes `desktop`".to_owned(),
            "take it out: a desktop session asks where it is, for the applications a person \
             allows, and the project has none",
        )),
        (None, true) => {
            missing.push(lookup_missing(
                path,
                project.ends,
                "location:\n  lookup: ",
                Lookup::RECOMMENDED,
            ));
            Ok(())
        }
        // A block is never written empty (D1): its key is there, and only
        // Google takes one.
        (
            Some(Spanned {
                value:
                    crate::schema::location::Location {
                        lookup: None,
                        key: Some(key),
                    },
                ..
            }),
            true,
        ) => {
            missing.push(lookup_missing(
                path,
                key.defined.line(),
                &format!("{}lookup: ", indent_at(key.defined.column(), "key")),
                Lookup::Google,
            ));
            Ok(())
        }
        _ => Ok(()),
    }
}

/// `location.lookup` not written, `before` the value on the line written
/// after line `after`: `recommended` proposed.
fn lookup_missing(
    path: &str,
    after: u64,
    before: &str,
    recommended: crate::schema::location::Lookup,
) -> Missing {
    let word = recommended.word();
    Missing {
        path: path.to_owned(),
        field: "location.lookup".to_owned(),
        after,
        replaces: None,
        text: format!("{before}{word}  # beacondb free, no key; google with the project's key"),
        recommended: Some(word.to_owned()),
        why: "a machine of the project has a desktop session, and whom it asks where it is is \
              the project's: beaconDB, free and keyless, the service Debian's own location \
              service asks; google with a key of the project's, whose answers its terms allow \
              on Google's maps alone. Which application has the position is the person's \
              alone, never the project's (D-20261222-2231). Access points leave a machine only \
              for an application granted its precise position, while it asks"
            .to_owned(),
        command: format!("atomos project set location.lookup={word}"),
        fill: Fill::Location(recommended),
    }
}

/// The project's `backup.every` and `backup.keep`, where a pool of it holds
/// backups and both are written; each missing one said in `missing`.
fn backup(
    project: &Project,
    path: &str,
    read: &[(&Entry, &str, &ImageFile)],
    missing: &mut Vec<Missing>,
) -> Option<BackupDays> {
    let held = read.iter().any(|(_, _, machine)| {
        machine
            .pools
            .iter()
            .any(|pool| pool.holds(crate::schema::storage::Holds::Backups))
    });
    if !held {
        return None;
    }
    let settings = project.backup.as_ref();
    let every = settings.and_then(|backup| backup.value.every.clone());
    let keep = settings.and_then(|backup| backup.value.keep.clone());
    let (every_days, keep_days) = (
        crate::schema::backup::EVERY_DAYS,
        crate::schema::backup::KEEP_DAYS,
    );
    let every_line = format!("every: {every_days}d  # the most data a loss may cost");
    let keep_line = format!("keep: {keep_days}d  # how far back a restore reaches");
    let why_every = "a pool of the project holds its site's backups: a day's data is the most a \
                     loss costs";
    let why_keep = "a pool of the project holds its site's backups: longer than an intrusion \
                    commonly goes unseen before the data it encrypted is missed";
    match (settings, &every, &keep) {
        (None, _, _) => missing.push(Missing {
            path: path.to_owned(),
            field: "backup".to_owned(),
            after: project.ends,
            replaces: None,
            text: format!("backup:\n  {every_line}\n  {keep_line}"),
            recommended: Some(format!("every {every_days}d, kept {keep_days}d")),
            why: format!("{why_every}; {why_keep}"),
            command: format!(
                "atomos project set backup.every={every_days}d backup.keep={keep_days}d"
            ),
            fill: Fill::Backup(every_days, keep_days),
        }),
        (Some(_), None, Some(written)) => missing.push(Missing {
            path: path.to_owned(),
            field: "backup.every".to_owned(),
            after: written.defined.line(),
            replaces: None,
            text: format!(
                "{}{every_line}",
                indent_at(written.defined.column(), "keep")
            ),
            recommended: Some(format!("{every_days}d")),
            why: why_every.to_owned(),
            command: format!("atomos project set backup.every={every_days}d"),
            fill: Fill::BackupEvery(every_days),
        }),
        (Some(_), Some(written), None) => missing.push(Missing {
            path: path.to_owned(),
            field: "backup.keep".to_owned(),
            after: written.defined.line(),
            replaces: None,
            text: format!(
                "{}{keep_line}",
                indent_at(written.defined.column(), "every")
            ),
            recommended: Some(format!("{keep_days}d")),
            why: why_keep.to_owned(),
            command: format!("atomos project set backup.keep={keep_days}d"),
            fill: Fill::BackupKeep(keep_days),
        }),
        _ => {}
    }
    every.zip(keep)
}

/// The spaces before the key `key` whose value is written at `column`, one
/// space after its colon.
fn indent_at(column: u64, key: &str) -> String {
    let before = u64::try_from(key.len() + 2).unwrap_or(u64::MAX);
    " ".repeat(usize::try_from(column.saturating_sub(1 + before)).unwrap_or_default())
}

/// Each peer's `tunnel`: what it sends through the tunnel, a choice of the
/// peer's.
fn tunnels(project: &Project, path: &str, missing: &mut Vec<Missing>) {
    for (network_index, network) in project.networks.iter().enumerate() {
        let Some(tunnelled) = &network.wireguard else {
            continue;
        };
        for (index, peer) in tunnelled.value.peers.value.iter().enumerate() {
            if peer.tunnel.is_some() {
                continue;
            }
            missing.push(Missing {
                path: path.to_owned(),
                field: "networks.vpn.peers.tunnel".to_owned(),
                after: peer.name.defined.line(),
                replaces: None,
                text: format!(
                    "{}tunnel: {}  # only the project's networks through the tunnel; full \
                     sends everything",
                    indent_of(&peer.name),
                    TUNNEL.word()
                ),
                recommended: Some(recommended_tunnel()),
                why: format!(
                    "what {} sends through the tunnel: the project's networks alone, and the \
                     rest of its traffic its own way; `full` sends everything home",
                    peer.name.value
                ),
                command: format!(
                    "atomos network set {} wireguard.peers.{}.tunnel={}",
                    network.name.value,
                    peer.name.value,
                    TUNNEL.word()
                ),
                fill: Fill::Tunnel(network_index, index, TUNNEL),
            });
        }
    }
}

/// A site's country, where its timezone is several countries' and a machine
/// at it has a radio: a fact, required (D4), as a radio told the wrong
/// country sends where it may not (Q-067, Q-518). Refused at the site's
/// timezone.
fn countries_settled(
    path: &str,
    site: Option<&crate::project::Site>,
    machine: &ImageFile,
) -> Result<(), Error> {
    let radio = machine
        .hardware
        .iter()
        .any(|hardware| hardware.value == crate::schema::hardware::Hardware::Wifi);
    let Some(site) = site.filter(|site| radio && site.country.is_none()) else {
        return Ok(());
    };
    let countries = crate::country::of_zone(&site.timezone.value);
    if countries.len() == 1 {
        return Ok(());
    }
    Err(refused(
        path,
        at(&site.timezone),
        "sites.country",
        (
            "a site with a radio whose timezone does not settle its country",
            "country: the ISO 3166 code of the country the site is in",
        ),
        if countries.is_empty() {
            format!("{} names no country", site.timezone.value)
        } else {
            format!(
                "{} is the zone of {}",
                site.timezone.value,
                countries.join(", ")
            )
        },
        "a wireless card obeys the rules of the country it is in, which a zone several \
         countries keep does not say: write the site's `country`",
    ))
}

/// A refusal of one field.
fn refused(
    path: &str,
    location: Location,
    field: &str,
    (problem, expected): (&str, &str),
    found: String,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// A consequence written: refused at its line, naming what it follows from.
fn follows(path: &str, location: Location, field: &str, found: &str, because: &str) -> Error {
    refused(
        path,
        location,
        field,
        ("a consequence written", "no such line: it follows"),
        found.to_owned(),
        &format!(
            "take it out: {because}, and a line that follows from the files is not written \
             (Q-518, decision 0100)"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::{Fill, LANGUAGE, ORGANISATION, TITLE, gathered};

    /// Every choice `project`, with no machine's file read, leaves out:
    /// each its field, the line it goes after, the value recommended and
    /// why.
    fn asked(project: &crate::project::Project) -> Vec<super::Missing> {
        gathered(project, crate::project::FILE, &[])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .2
    }

    /// Verifies: REQ-DOCUMENT-6. Technique: partition. Oracle: specification.
    /// A project that writes none of its metadata, and one that writes all
    /// of it, judged by decision 0314 and decision 0100's form of a missing
    /// choice.
    #[test]
    fn a_project_without_its_organisation_title_and_language_is_asked_for_them() {
        let source = "description: the office\nname: office\nmachines:\n  - name: office\n    \
                      instances: one\n";
        let project = crate::project::read(crate::project::FILE, source).expect("it reads");
        let missing = asked(&project);
        let metadata: Vec<&super::Missing> = missing
            .iter()
            .filter(|missing| {
                ["organisation", "title", "language"].contains(&missing.field.as_str())
            })
            .collect();
        let fields: Vec<&str> = metadata
            .iter()
            .map(|missing| missing.field.as_str())
            .collect();
        assert_eq!(fields, ["organisation", "title", "language"]);
        // The first a refusal says, after the file's last line.
        assert_eq!(missing[0].field, "organisation");
        for missing in &metadata {
            assert_eq!(missing.after, 5, "{missing:?}");
            assert!(missing.why.contains("Q-504"), "{}", missing.why);
            assert!(missing.why.contains("decision 0314"), "{}", missing.why);
        }
        // The facts only the project knows: a placeholder, nothing
        // recommended.
        assert!(
            metadata[0]
                .text
                .starts_with(&format!("organisation: {ORGANISATION}  # "))
        );
        assert_eq!(metadata[0].recommended, None);
        assert_eq!(metadata[0].fill, Fill::Organisation);
        assert!(metadata[1].text.starts_with(&format!("title: {TITLE}  # ")));
        assert_eq!(metadata[1].recommended, None);
        assert_eq!(metadata[1].fill, Fill::Title);
        // The language recommended.
        assert!(metadata[2].text.starts_with("language: en  # "));
        assert_eq!(metadata[2].recommended.as_deref(), Some(LANGUAGE));
        assert_eq!(metadata[2].command, "atomos project set language=en");
        assert_eq!(metadata[2].fill, Fill::Language("en".to_owned()));
        // Written, none is asked.
        let written = crate::project::read(
            crate::project::FILE,
            &format!(
                "{source}organisation: Example Studio\ntitle: The studio's network\nlanguage: \
                 de-DE\n"
            ),
        )
        .expect("it reads");
        assert!(!asked(&written).iter().any(|missing| {
            ["organisation", "title", "language"].contains(&missing.field.as_str())
        }));
    }

    /// Verifies: REQ-DOCUMENT-6. Technique: partition. Oracle: specification.
    /// The project a machine's file is read in alone: a machine of nobody's
    /// project is no organisation's.
    #[test]
    fn a_machine_read_alone_is_asked_none_of_the_project_s_metadata() {
        let lone = crate::project::lone("solo").expect("the lone project");
        assert!(
            !asked(&lone)
                .iter()
                .any(|missing| ["organisation", "title", "language"]
                    .contains(&missing.field.as_str())),
            "a lone project's"
        );
    }

    /// Verifies: the time servers atomos recommends are the ones its
    /// category of time servers is measured by and the CI's check asks
    /// again (`atomos_cryptography::approved::PUBLIC_TIME`), so that the
    /// two never drift apart. Technique: comparison of the two constants.
    /// Oracle: either list.
    #[test]
    fn the_recommended_time_servers_are_those_their_category_is_measured_by() {
        assert_eq!(
            atomos_cryptography::approved::PUBLIC_TIME.servers,
            super::TIME_SERVERS
        );
    }
}
