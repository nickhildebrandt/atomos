// SPDX-License-Identifier: Apache-2.0

//! What a program may do, said for a person (decision 0411 item 5, "In the
//! manual", and its rules 3 and 12): its listing, generated from its
//! manifest alone -- each grant with its reason, by the seven bounds and
//! the powers, the resources it may ask the person for, and what it may
//! never do.
//!
//! One generator, [`Rights::of`], and one rendering of it as text,
//! [`Rights::text`]. Its walls are read from the same compiler its unit's
//! are ([`crate::Walls::said`]): what it may never do is each line of the
//! baseline its unit says, and a directive its unit leaves out is said with
//! the unit's own reason -- so the listing and the unit cannot disagree. A
//! case that lifts every wall, the container host's, has none of them said
//! in either ([`crate::Walls::lifted_whole`]): its listing says that it may
//! do what root may.
//!
//! A grant of the closed vocabularies -- a capability, a device, a network,
//! a group of system calls, a case of root's, an exception -- is reasoned
//! by its vocabulary, decided where the value is written, as
//! [`crate::Root::because`] and [`crate::Exception::because`] are. A grant
//! no vocabulary has a word for -- a path it may write, a path of `/run` it
//! is shown, a group it is in -- is reasoned by its program, in
//! [`ProgramManifest::reasons`]; the generator refuses one without
//! ([`Unreasoned`]), and the unit writer lays no unit whose listing it
//! cannot make.
//!
//! The build lays the listing beside the unit, at the path the table of programs names
//! (`atomos_programs::rights_listing`), so
//! that a refusal a person meets on the machine names it there (rule 12).

use std::fmt::Write as _;

use atomos_unit_file::written::Line;

use crate::{
    AddressFamily, BUS_DIRECTORY, Capability, ClockAccess, Device, Exception, Helpers, Input,
    JOURNAL_CONTROL, Kind, Limits, Mounting, NOTIFY_SOCKET, Network, PCR_EXTENSION, Pids,
    ProgramManifest, Screen, Shown, Slice, SystemCalls, User,
};

/// A part of what a program may do: 0411's bounds B1 to B7, the powers,
/// what it may ask the person for, and what it may never do -- in the
/// order a listing says them ([`Bound::ALL`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    /// B1: whom the kernel sees.
    Identity,
    /// B2: the files it sees, reads and writes.
    Files,
    /// B3: the system calls it may make.
    SystemCalls,
    /// B4: the devices it reaches.
    Devices,
    /// B5: the network it reaches.
    Network,
    /// B6: the buses it speaks on. The names it owns there are its bus
    /// policy's, which no field of the manifest says yet.
    Names,
    /// B7: how much of the machine it may use.
    Resources,
    /// The capabilities and what stands for them.
    Powers,
    /// A person's resources it may ask for, which the person grants
    /// (decisions 0274 and 0297).
    Asked,
    /// What its walls keep it from, whatever it is talked into.
    Never,
}

impl Bound {
    /// Every part, in the order a listing says them.
    pub const ALL: [Self; 10] = [
        Self::Identity,
        Self::Files,
        Self::SystemCalls,
        Self::Devices,
        Self::Network,
        Self::Names,
        Self::Resources,
        Self::Powers,
        Self::Asked,
        Self::Never,
    ];

    /// Its heading in a listing.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Identity => "Who it runs as",
            Self::Files => "What it reads and writes",
            Self::SystemCalls => "The system calls it makes",
            Self::Devices => "The devices it reaches",
            Self::Network => "The network it reaches",
            Self::Names => "The buses it speaks on",
            Self::Resources => "How much of the machine it may use",
            Self::Powers => "Its powers",
            Self::Asked => "What it may ask the person for",
            Self::Never => "What it may never do",
        }
    }
}

/// One grant, or one thing it may never do, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// What it is granted, or may never do.
    pub grant: String,
    /// Why.
    pub because: String,
}

impl Entry {
    /// `grant`, because of `because`.
    #[must_use]
    pub fn of(grant: impl Into<String>, because: impl Into<String>) -> Self {
        Self {
            grant: grant.into(),
            because: because.into(),
        }
    }
}

/// One part of a listing: its bound and its entries, none where the
/// program is granted nothing of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// Which part.
    pub bound: Bound,
    /// What it holds, in the order said.
    pub entries: Vec<Entry>,
}

/// What a program may do: its name, its line, and each part
/// ([`Bound::ALL`]), generated from its manifest alone ([`Rights::of`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rights {
    /// Its name: its unit's, without `.service`.
    pub name: String,
    /// Its one line.
    pub description: String,
    /// Each part, in [`Bound::ALL`]'s order.
    pub sections: Vec<Section>,
}

/// A grant and its reason that do not meet (decision 0411, rule 3): a
/// grant no vocabulary has a word for -- a path it may write, a path of
/// `/run` it is shown, or a group it is in -- that its manifest's
/// [`ProgramManifest::reasons`] does not reason, or a reason there that
/// names no such grant, which no listing would say and nothing would read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unreasoned {
    /// A grant with no reason.
    #[error(
        "{program} is granted {grant} with no reason: say why in its manifest's reasons, by \
         {key:?} (decision 0411, rule 3)"
    )]
    Grant {
        /// The program, by its name.
        program: String,
        /// The grant, as a listing says it.
        grant: String,
        /// The key its reason is looked for by: the path, or the group's
        /// name.
        key: String,
    },
    /// A reason that names no grant of the program's.
    #[error(
        "{program} gives a reason by {key:?}, which names no path it writes or is shown of /run \
         and no group it is in: take the reason away with the grant (decision 0411, rule 3)"
    )]
    Reason {
        /// The program, by its name.
        program: String,
        /// The key the reason is given by.
        key: String,
    },
}

impl Rights {
    /// What `program` may do, from its manifest alone.
    ///
    /// # Errors
    ///
    /// [`Unreasoned`] for the first grant no vocabulary has a word for
    /// that its manifest gives no reason for, and else for the first
    /// reason it gives that names no such grant.
    pub fn of(program: &ProgramManifest) -> Result<Self, Unreasoned> {
        let said = program.walls().said();
        let reasoned = Reasoned {
            program,
            asked: std::cell::RefCell::default(),
        };
        let lifted = program.walls().lifted_whole();
        let sections = Bound::ALL
            .into_iter()
            .map(|bound| {
                let mut entries = match bound {
                    Bound::Identity => identity(&reasoned)?,
                    Bound::Files => files(&reasoned)?,
                    Bound::SystemCalls => system_calls(program, &said),
                    Bound::Devices => devices(program),
                    Bound::Network => network(program, &said),
                    Bound::Names => names(program),
                    Bound::Resources => resources(program),
                    Bound::Powers => powers(program, &said),
                    Bound::Asked => Vec::new(),
                    Bound::Never => never(program, &said),
                };
                // No part of a case that lifts every wall is held by the
                // baseline: where it is granted nothing of its own, it has
                // what root has.
                if lifted && entries.is_empty() && !matches!(bound, Bound::Asked | Bound::Never) {
                    entries.push(Entry::of(
                        "all of it that root has",
                        "its case lifts every wall of the baseline, and none holds it here",
                    ));
                }
                Ok(Section { bound, entries })
            })
            .collect::<Result<Vec<_>, Unreasoned>>()?;
        let asked = reasoned.asked.into_inner();
        if let Some(key) = program.reasons.keys().find(|key| !asked.contains(*key)) {
            return Err(Unreasoned::Reason {
                program: program.name.clone(),
                key: key.clone(),
            });
        }
        Ok(Self {
            name: program.name.clone(),
            description: program.description.clone(),
            sections,
        })
    }

    /// The listing as text, `CommonMark`: its title, its line, and each
    /// part under its heading -- each entry a line, its grant and why; a
    /// part with none says so. Each `<`, `>` and `&` of its line, its
    /// grants and their reasons is backslash-escaped, so that a renderer
    /// shows them as they are.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = format!(
            "# What {} may do\n\n{}\n\nWritten by atomos from the program's manifest, as its \
             unit is (decision 0411): each grant with its reason, and what its walls keep it \
             from.\n",
            self.name,
            escaped(&self.description)
        );
        for section in &self.sections {
            let _ = write!(text, "\n## {}\n\n", section.bound.title());
            if section.entries.is_empty() {
                text.push_str(section.bound.nothing());
                text.push('\n');
            }
            for entry in &section.entries {
                let _ = writeln!(
                    text,
                    "- {}: {}",
                    escaped(&entry.grant),
                    escaped(&entry.because)
                );
            }
            if let Some(unsaid) = section.bound.unsaid() {
                let _ = write!(text, "\n{unsaid}\n");
            }
        }
        text
    }

    /// The listing with `entries` added to the part `bound`, after what its
    /// manifest gives: what the module that lays the unit knows of the
    /// program beyond its manifest -- where the firewall opens it, and what
    /// holds what it keeps -- said in the same listing as the rest.
    #[must_use]
    pub fn listed(mut self, bound: Bound, entries: impl IntoIterator<Item = Entry>) -> Self {
        if let Some(section) = self
            .sections
            .iter_mut()
            .find(|section| section.bound == bound)
        {
            section.entries.extend(entries);
        }
        self
    }
}

impl Bound {
    /// What a part says beside its entries of what no manifest says yet,
    /// where there is such a thing: the names a program owns on a bus and
    /// the Varlink interfaces it serves, which no field of its description
    /// holds until roadmap M4.155 gives a program's description what it
    /// offers.
    #[must_use]
    pub const fn unsaid(self) -> Option<&'static str> {
        match self {
            Bound::Names => Some(
                "Not said here yet: the names it owns on a bus and the Varlink interfaces it \
                 serves, which its description does not hold until roadmap M4.155.",
            ),
            Bound::Identity
            | Bound::Files
            | Bound::SystemCalls
            | Bound::Devices
            | Bound::Network
            | Bound::Resources
            | Bound::Powers
            | Bound::Asked
            | Bound::Never => None,
        }
    }

    /// What a part says where the program is granted nothing of it.
    #[must_use]
    pub const fn nothing(self) -> &'static str {
        match self {
            Bound::Asked => {
                "Nothing. A person's camera, microphone, screen, location, notifications, files \
             and devices are asked for in the one protected dialog (decision 0297), by a \
             program whose description names them, and the person decides; this one's names \
             none."
            }
            Bound::Never => "Its case lifts every wall of the baseline; see its powers.",
            Bound::Identity
            | Bound::Names
            | Bound::Files
            | Bound::SystemCalls
            | Bound::Devices
            | Bound::Network
            | Bound::Resources
            | Bound::Powers => "Nothing beyond the baseline.",
        }
    }
}

/// A program, with the one way to the reason it gives for a grant no
/// vocabulary has a word for.
struct Reasoned<'a> {
    /// The program.
    program: &'a ProgramManifest,
    /// Every key a reason was looked for by: a reason by any other names
    /// no grant.
    asked: std::cell::RefCell<std::collections::BTreeSet<String>>,
}

impl Reasoned<'_> {
    /// `grant`, as a listing says it, with the reason its manifest gives
    /// by `key`.
    fn entry(&self, grant: String, key: &str) -> Result<Entry, Unreasoned> {
        self.asked.borrow_mut().insert(key.to_owned());
        match self.program.reasons.get(key) {
            Some(because) => Ok(Entry::of(grant, because.clone())),
            None => Err(Unreasoned::Grant {
                program: self.program.name.clone(),
                grant,
                key: key.to_owned(),
            }),
        }
    }
}

/// B1: whom the kernel sees, and the groups it is in.
fn identity(reasoned: &Reasoned<'_>) -> Result<Vec<Entry>, Unreasoned> {
    let program = reasoned.program;
    let mut entries = vec![match &program.user {
        User::Dynamic => Entry::of(
            "a user of the moment",
            "systemd makes it up as it starts and takes it away after, so that nothing it \
             leaves is another's",
        ),
        User::Fixed(account) if program.persons_own.is_some() || program.session.is_some() => {
            Entry::of(
                format!("the person's account, {account}"),
                "it is a program of the person's session, which acts for the person and may \
                 do no more than the person may",
            )
        }
        User::Fixed(account) => Entry::of(
            format!("the account {account}"),
            "an account the image names, which owns what it keeps between its runs",
        ),
        User::Root(case) if program.walls().lifted_whole() => Entry::of(
            "root, with every power root has",
            format!(
                "it {}; its case lifts every wall of the baseline",
                case.because()
            ),
        ),
        User::Root(case) => Entry::of(
            "root",
            format!(
                "it {}; with only the powers below, under the whole baseline",
                case.because()
            ),
        ),
    }];
    match program.pids {
        Pids::Machine => {}
        Pids::Own => entries.push(Entry::of(
            "a process namespace of its own",
            "it sees no process but its own, and can signal none",
        )),
        Pids::Callers(why) => {
            entries.push(Entry::of("the machine's processes, to read by number", why));
        }
    }
    for group in &program.groups {
        entries.push(reasoned.entry(format!("a member of the group {group}"), group)?);
    }
    Ok(entries)
}

/// B2: its own directories, the paths it may write and read, the `/run` it
/// sees, what of a person's it sees, and the credentials it is handed.
fn files(reasoned: &Reasoned<'_>) -> Result<Vec<Entry>, Unreasoned> {
    let program = reasoned.program;
    let directories = &program.directories;
    let mut entries: Vec<Entry> = directories
        .state
        .iter()
        .map(|state| {
            Entry::of(
                format!("/var/lib/{state}"),
                "its state directory, which systemd makes and hands to it: what it keeps \
                 between its runs",
            )
        })
        .chain(directories.runtime.iter().map(|runtime| {
            Entry::of(
                format!("/run/{runtime}"),
                "its runtime directory, which systemd makes and hands to it: gone at the \
                 latest when the machine stops",
            )
        }))
        .chain(directories.configuration.iter().map(|configuration| {
            Entry::of(
                format!("/etc/{configuration}, to read"),
                "its configuration",
            )
        }))
        .collect();
    if program.walls().lifted_whole() {
        entries.insert(
            0,
            Entry::of(
                "every file of the machine, to read and write",
                "its case lifts every wall of the baseline: nothing of the system is read-only \
                 to it, and nothing is hidden from it",
            ),
        );
    }
    for path in &program.writable {
        // systemd's `-` before a path another service makes, which is left
        // out where it is not there.
        let (bare, grant) = match path.strip_prefix('-') {
            Some(bare) => (bare, format!("{bare}, to write, where it is there")),
            None => (path.as_str(), format!("{path}, to write")),
        };
        entries.push(reasoned.entry(grant, bare)?);
    }
    entries.extend(program.readable.iter().map(|path| {
        Entry::of(
            format!("{path}, to read"),
            "what it reads, without which it does not start",
        )
    }));
    if let Some(shown) = program.run_shown() {
        entries.push(Entry::of(
            "a /run of its own",
            "no socket of another daemon's is there for it, nor one a later systemd adds",
        ));
        for path in &shown {
            entries.push(match shown_because(program, &path.path) {
                Some(because) => Entry::of(shown_as(path), because),
                None => reasoned.entry(shown_as(path), &path.path)?,
            });
        }
    }
    if let Some(own) = &program.persons_own {
        let mut seen: Vec<String> = own
            .places
            .iter()
            .map(|place| place.path(&own.home))
            .collect();
        if own.runtime {
            seen.push(format!("/run/user/{}", own.uid));
        }
        if !seen.is_empty() {
            entries.push(Entry::of(
                format!("of the person's own, {}", seen.join(", ")),
                "it is a program of the person's session, and works on what the person keeps \
                 there; nothing else of the home is there for it",
            ));
        }
    }
    entries.extend(program.credentials.iter().map(|(name, _)| {
        let optional = program.optional_credentials.contains(name);
        Entry::of(
            format!("the credential {name}"),
            if optional {
                "handed by its manager as it starts, in memory, its alone; it starts without \
                 it where it is not there"
            } else {
                "handed by its manager as it starts, in memory, its alone"
            },
        )
    }));
    entries.extend(program.imported_credentials.iter().map(|name| {
        Entry::of(
            format!("the credential {name}"),
            "imported by its manager from what the machine was handed at boot, in memory, its \
             alone",
        )
    }));
    Ok(entries)
}

/// Why `program` is shown `path` of the machine's `/run`, where its kind
/// or its case of root's says it ([`ProgramManifest::run_shown`]): the
/// manager's notify socket, which a program ready by `sd_notify` tells
/// systemd over, the bus's directory, where its case acts on the manager
/// over the bus, systemd's measuring service, where its case asks for a
/// measurement, and journald's Varlink service, where its case asks
/// journald; `None` for any other, which its manifest reasons.
fn shown_because(program: &ProgramManifest, path: &str) -> Option<&'static str> {
    match (path, &program.user) {
        (NOTIFY_SOCKET, _) if program.kind.tells_its_manager() => {
            Some("it tells systemd it is ready, or its act done, over its manager's socket")
        }
        (BUS_DIRECTORY, User::Root(case)) => case.acts_on_the_manager(),
        (PCR_EXTENSION, User::Root(case)) if case.asks_for_a_measurement() => Some(
            "it asks systemd's measuring service to measure a phase word into a PCR there, \
             which extends the PCR by what it is sent and starts nothing",
        ),
        (JOURNAL_CONTROL, User::Root(case)) if case.asks_journald() => Some(
            "it asks journald over its Varlink service there to move where the journal is \
             written, which starts nothing and reads no entry out",
        ),
        _ => None,
    }
}

/// How a listing says a path of `/run` a program is shown.
fn shown_as(shown: &Shown) -> String {
    let what = if shown.writable {
        "to write"
    } else {
        "to read"
    };
    if shown.needed {
        format!("{}, {what}", shown.path)
    } else {
        format!("{}, {what}, where it is there", shown.path)
    }
}

/// B3: the calls it may make, as its unit's filter says them: the
/// baseline's set first, then each it makes beyond it. Those it is refused
/// by name are what it may never do ([`never`]).
fn system_calls(program: &ProgramManifest, said: &[Line]) -> Vec<Entry> {
    let filter = directive_values(said, "SystemCallFilter");
    if filter.is_empty() {
        // Its case lifts the filter whole: what it makes is its case's.
        return vec![Entry::of(
            "every system call",
            beyond_the_set(program, "SystemCallFilter="),
        )];
    }
    let mut entries = Vec::new();
    for value in filter {
        if value.starts_with('~') {
            continue;
        }
        let because = if entries.is_empty() {
            "the set a well-behaved service makes, and the memory atomos keeps a secret in, \
             which the kernel itself does not map"
                .to_owned()
        } else {
            beyond_the_set(program, value)
        };
        entries.push(Entry::of(value, because));
    }
    entries
}

/// Why it makes `calls`, a line of its filter past the baseline's set.
fn beyond_the_set(program: &ProgramManifest, calls: &str) -> String {
    match calls {
        "@clock" if program.capabilities.contains(&Capability::SetClock) => {
            "it sets the clock".to_owned()
        }
        "@clock" => "it reads the kernel's discipline of the clock".to_owned(),
        "@mount" => "it mounts what it reads, in a mount namespace of its own".to_owned(),
        Helpers::SANDBOX => {
            "its helpers lay their own Landlock domain and seccomp filter before their work \
             (decision 0139)"
                .to_owned()
        }
        _ => program.exception.map_or_else(
            || "its case's".to_owned(),
            |exception| format!("it {}", exception.because()),
        ),
    }
}

/// B4: each device it is granted, the console it answers on, what its
/// session's screen holds, and how it sees `/dev`.
fn devices(program: &ProgramManifest) -> Vec<Entry> {
    let mut granted = program.devices.clone();
    granted.sort_unstable();
    granted.dedup();
    let mut entries: Vec<Entry> = granted
        .into_iter()
        .map(|device| Entry::of(device.directives().join(", "), device_reason(device)))
        .collect();
    if program.walls().lifted_whole() {
        entries.insert(
            0,
            Entry::of(
                "every device of the machine",
                "its case lifts the baseline's closed policy of devices with every other wall",
            ),
        );
    }
    if program.standard_input == Input::Console {
        entries.push(Entry::of(
            "/dev/console",
            "a person answers there what it asks",
        ));
    }
    if let Some(console) = program.console {
        entries.push(Entry::of(
            format!("the console tty{console}, held"),
            "it holds the console a compositor's session runs on as its controlling terminal, \
             so that no other program takes it (decision 0293)",
        ));
    }
    if let Some(session) = &program.session {
        entries.push(match session.screen {
            Screen::Text => Entry::of(
                format!("the console tty{}", session.console),
                "it draws in text on the console",
            ),
            Screen::NodesFromLogind => Entry::of(
                format!(
                    "the card and the keyboards of the console tty{}, as logind hands them over",
                    session.console
                ),
                "it is a compositor, which draws on the card logind hands it and takes the \
                 input logind hands it, and opens no device itself (decision 0293)",
            ),
        });
    }
    if program.private_devices {
        entries.push(Entry::of(
            "a /dev of its own, with the pseudo devices alone",
            "it is granted no device, and cannot see what the machine has plugged in",
        ));
    }
    if program.dev == crate::DevSeen::ReadOnly {
        entries.push(Entry::of(
            "/dev, read-only",
            "no link udev made is replaced, and a device opens only as its grants allow",
        ));
    }
    entries
}

/// Why a program is granted `device`: the vocabulary's.
fn device_reason(device: Device) -> &'static str {
    match device {
        Device::Tunnel => "what a VPN sends its packets through",
        Device::Virtualisation => "what a virtual machine runs on",
        Device::Tpm => "the TPM, through the resource manager in front of it",
        Device::GraphicsCompute => "a graphics card, to compute on rather than draw with",
        Device::Zfs => "what ZFS's programs ask its kernel module through (decision 0054)",
        Device::Disks => "the machine's disks, which a pool is looked for on and written to",
        Device::PtpClocks => "the hypervisor's clock, to read, on a virtual machine of KVM's",
        Device::Slot(_) => {
            "one update slot of the disk the machine started from, and nothing else of the \
             disk (decision 0098)"
        }
        Device::SerialLine => "the first serial line, which a passphrase is asked on",
        Device::Framebuffer => {
            "the first framebuffer, which the consoles are put back on (decision 0269)"
        }
        Device::VerifiedSystem => {
            "the device-mapper's devices, to read: the system the machine started, which atomos \
             Setup installs from"
        }
        Device::Word(_) => {
            "a device of the configuration's one vocabulary of devices, which the configuration \
             grants it (Q-193)"
        }
    }
}

/// B5: what it reaches, the address families it may open a socket in as
/// its unit's `RestrictAddressFamilies=` in `said` names them, and each
/// family its manifest grants beside its reach's.
fn network(program: &ProgramManifest, said: &[Line]) -> Vec<Entry> {
    let mut entries = vec![reach(program.network)];
    entries.push(match directive_values(said, "RestrictAddressFamilies").first() {
        None => Entry::of(
            "sockets of every address family",
            "its unit names none: its case lifts every wall of the baseline, this one with them",
        ),
        Some(&"none") => Entry::of(
            "no socket at all",
            "it opens no socket of any address family",
        ),
        Some(families) => Entry::of(
            format!(
                "sockets of {}",
                families.split_whitespace().collect::<Vec<_>>().join(", ")
            ),
            "the address families it may open a socket in, and no other",
        ),
    });
    for family in &program.families {
        entries.push(Entry::of(
            format!("sockets of {} beside its network's", family.word()),
            match family {
                AddressFamily::Netlink => {
                    "it hears the kernel's announcements of addresses and routes"
                }
                _ => "an address family its manifest grants it beside those its reach opens",
            },
        ));
    }
    entries
}

/// What a program reaching `network` reaches, and why it is a program's
/// to reach.
fn reach(network: Network) -> Entry {
    match network {
        Network::None => Entry::of(
            "no network",
            "a network namespace of its own, with nothing in it",
        ),
        Network::Unix => Entry::of(
            "local sockets alone",
            "the sockets bound to paths, reached across a network namespace of its own",
        ),
        Network::Internet => Entry::of(
            "the network, over IPv4 and IPv6",
            "it answers or asks on the network; who reaches it is the firewall's to say",
        ),
        Network::Interfaces => Entry::of(
            "the machine's interfaces, and no socket",
            "what loading a packet filter is (decision 0086)",
        ),
        Network::Kernel => Entry::of(
            "the kernel's own view of the network, and no socket a packet leaves by",
            "what changing the firewall's sets is",
        ),
        Network::KernelAndUnix => Entry::of(
            "the kernel's own view of the network and local sockets, and no socket a packet \
             leaves by",
            "what watching the kernel's tables and telling systemd and the journal is",
        ),
        Network::Link => Entry::of(
            "the interfaces down to their frames, over IPv4",
            "what a DHCP server is, which answers a client that has no address yet",
        ),
        Network::Ipv4 => Entry::of(
            "the network over IPv4 alone",
            "what a service of the networks atomos serves and a resolver are, which are IPv4 \
             alone (Q-570)",
        ),
        Network::Loopback => Entry::of(
            "this machine's loopback alone, over IPv4",
            "what a client of a service the machine serves itself on 127.0.0.1 is",
        ),
        Network::Local { networks, groups } => {
            let held: Vec<String> = networks
                .iter()
                .map(ToString::to_string)
                .chain(groups.iter().map(ToString::to_string))
                .collect();
            Entry::of(
                format!("the local networks alone, {}", held.join(", ")),
                "what a client of the devices on the machine's own networks is, which a browse \
                 by multicast finds (decision 0224); never the internet",
            )
        }
    }
}

/// B6: the person's bus it is shown, and the system bus where its case of
/// root's acts on the manager over it.
fn names(program: &ProgramManifest) -> Vec<Entry> {
    let mut entries = Vec::new();
    if let Some(bus) = &program.person_bus {
        entries.push(Entry::of(
            format!("the person's bus, at {}", bus.at),
            "it is a program of the person's session, which serves or asks on it",
        ));
    }
    if let User::Root(case) = program.user
        && let Some(why) = case.acts_on_the_manager()
    {
        entries.push(Entry::of("the system bus, to ask systemd's manager", why));
    }
    if program.walls().lifted_whole() {
        entries.push(Entry::of(
            "the system bus, as root",
            "its case lifts every wall of the baseline, the address families and the profile \
             with them: the bus's policy grants root every name and every call, systemd's \
             manager's among them",
        ));
    }
    entries
}

/// B7: its bounds, where its control group is counted, and how the
/// out-of-memory killer weighs it.
fn resources(program: &ProgramManifest) -> Vec<Entry> {
    let Limits {
        memory,
        tasks,
        cpu,
        time,
        files,
        unswapped,
        io_counted: _,
    } = &program.limits;
    let mut entries = Vec::new();
    if let Some(memory) = memory {
        entries.push(Entry::of(
            format!("memory up to {memory}"),
            "a ceiling: past it the kernel ends it",
        ));
    }
    if let Some(tasks) = tasks {
        entries.push(Entry::of(
            format!("{tasks} processes and threads at most"),
            "a ceiling on what it may start",
        ));
    }
    if let Some(cpu) = cpu {
        entries.push(Entry::of(
            format!("{cpu} of one core"),
            "a ceiling on the processor it may take",
        ));
    }
    if let Some(time) = time {
        entries.push(Entry::of(
            format!("{time} of running"),
            "past it the unit fails, said as a timeout",
        ));
    }
    if let Some(files) = files {
        entries.push(Entry::of(
            format!("{files} open files"),
            "a ceiling on the files it holds open",
        ));
    }
    if *unswapped {
        entries.push(Entry::of(
            "memory that never leaves it",
            "no swap and no core dump: it holds a secret, which a page swapped out or a dump \
             would leave on a device",
        ));
    }
    match program.slice {
        Slice::Layer => {}
        Slice::Account(uid) | Slice::Session(uid) => entries.push(Entry::of(
            format!("counted with the work of the account {uid}"),
            "it runs as that account's work, bounded with the rest of it",
        )),
    }
    if let Some(adjust) = program.oom_score_adjust {
        entries.push(Entry::of(
            format!("weighed {adjust} by the out-of-memory killer"),
            "where it stands among what is ended first when the memory runs out",
        ));
    }
    entries
}

/// The powers: its capabilities, the clock's discipline, a mount
/// namespace, helpers that confine themselves, its case's exception, and
/// each directive of the baseline its unit leaves out, with the unit's
/// reason.
fn powers(program: &ProgramManifest, said: &[Line]) -> Vec<Entry> {
    let mut capabilities = program.capabilities.clone();
    capabilities.sort_unstable();
    capabilities.dedup();
    let mut entries: Vec<Entry> = capabilities
        .into_iter()
        .map(|capability| Entry::of(capability.directive(), capability_reason(capability)))
        .collect();
    if program.walls().lifted_whole() {
        entries.push(Entry::of(
            "every capability",
            "it is root, and its case lifts the bounding set with every other wall of the \
             baseline",
        ));
    }
    if program.clock == ClockAccess::Read {
        entries.push(Entry::of(
            "the kernel's discipline of the clock, to read",
            "whether the clock is synchronised and how far it may be off; it can change none of \
             it",
        ));
    }
    if let Mounting::OwnNamespace { beneath } = program.mounting {
        entries.push(Entry::of(
            format!("mounting directly beneath {beneath}, in a mount namespace of its own"),
            "it reads a snapshot whole, and nothing it mounts is the machine's",
        ));
    }
    if program.helpers == Helpers::Confined {
        entries.push(Entry::of(
            "helpers that confine themselves",
            "each lays its own Landlock domain and seccomp filter before its work (decision \
             0139)",
        ));
    }
    if let Some(exception) = program.exception {
        entries.push(Entry::of(
            exception_name(exception),
            format!("it {}", exception.because()),
        ));
    }
    entries.extend(said.iter().filter_map(|line| {
        match line {
            Line::Comment(comment) => comment
                .split_once("= left out: ")
                .map(|(directive, why)| Entry::of(format!("without {directive}="), why)),
            Line::Directive { .. } | Line::Blank => None,
        }
    }));
    entries
}

/// Why a program is granted `capability`: the vocabulary's.
fn capability_reason(capability: Capability) -> &'static str {
    match capability {
        Capability::BindPrivilegedPort => "it binds a port below 1024, without being root",
        Capability::ManageNetwork => "it configures interfaces, addresses or routes",
        Capability::RawSocket => "it opens a raw socket, as a DHCP client or server does",
        Capability::ChangeOwner => "it changes the owner of a file",
        Capability::SwitchUser => "it starts as root and becomes its own account",
        Capability::SetClock => "it keeps the clock, which is setting it",
        Capability::OverridePermissions => {
            "it reads and writes files whatever their permissions say"
        }
        Capability::SignalOthers => "it stops the helpers it starts as somebody else",
        Capability::WriteAudit => "it logs a session in, to the audit log",
        Capability::Administer => {
            "it grants ZFS's powers, makes a pool's datasets or asks a disk for its health \
             (Q-218)"
        }
        Capability::ReachHardware => "it asks a disk for its health in the disk's own commands",
        Capability::ReadEverything => "it backs up, which reads every file and writes none",
        Capability::SetImmutable => {
            "it keeps a backup's moment marker immutable, beyond the reach of the account whose \
             dataset holds it"
        }
        Capability::LoadPrograms => {
            "it loads the packet filter before the network stack (decision 0086)"
        }
        Capability::RaisePriority => {
            "it grants realtime scheduling to a thread that asks for it (decision 0253)"
        }
        Capability::WakeAlarm => {
            "it sets a timer that wakes the machine from suspend for a person's alarm (decision \
             0138)"
        }
        Capability::LoadConfinement => {
            "it loads a system service's AppArmor profile before the service starts"
        }
    }
}

/// How a listing names `exception`'s case.
const fn exception_name(exception: Exception) -> &'static str {
    match exception {
        Exception::Browser => "the case of a web browser",
        Exception::PacketFilter => "the case of the packet filter's loader",
        Exception::PacketFilterTable => "the case of the packet filter's table",
        Exception::RealtimeGrant => "the case of the grant of realtime scheduling",
        Exception::ContainerHost => "the case of the container host",
        Exception::ChangeFeed => "the case of a home's changes",
        Exception::OwnHome => "the case of its own home",
    }
}

/// What it may never do: each line of the baseline its unit says, said for
/// a person, and each group of calls it is refused and each path hidden
/// from it.
fn never(program: &ProgramManifest, said: &[Line]) -> Vec<Entry> {
    let mut entries: Vec<Entry> = said
        .iter()
        .filter_map(|line| match line {
            Line::Directive { name, value } => kept_from(name, value),
            Line::Comment(_) | Line::Blank => None,
        })
        .collect();
    entries.extend(program.hidden.iter().map(|path| {
        Entry::of(
            format!("reach {path}"),
            "another program's, which it has no business with, though the baseline would let \
             it read it",
        )
    }));
    entries
}

/// What the line `name=value` of a unit keeps its program from, if it is
/// one that keeps it from something.
fn kept_from(name: &str, value: &str) -> Option<Entry> {
    let entry = match (name, value) {
        ("NoNewPrivileges", "yes") => Entry::of(
            "gain a privilege its parent did not have",
            "no program it runs can climb above it",
        ),
        ("ProtectSystem", "strict") => Entry::of(
            "write anywhere but where it is granted above",
            "the system is read-only to it",
        ),
        ("ProtectHome", "yes") => Entry::of(
            "see the persons' homes",
            "they are no program's but their person's",
        ),
        ("ProtectHome", "read-only") => Entry::of(
            "write in the persons' homes",
            "it reads them, and they are no program's to change",
        ),
        ("ProtectHome", "tmpfs") => Entry::of(
            "see another home than its own",
            "every other home is hidden from it",
        ),
        ("PrivateTmp", _) => Entry::of(
            "share its temporary files with another program",
            "its /tmp is its own, in memory, and gone when it stops",
        ),
        ("ProtectProc", _) => Entry::of(
            "see the processes of another account",
            "they are none of its business",
        ),
        ("ProtectKernelTunables", "yes") => Entry::of(
            "change the kernel's settings",
            "the kernel is not a program's business",
        ),
        ("ProtectKernelModules", "yes") => Entry::of(
            "load a kernel module",
            "the kernel is not a program's business",
        ),
        ("ProtectKernelLogs", "yes") => Entry::of(
            "read the kernel's log",
            "the kernel is not a program's business",
        ),
        ("ProtectControlGroups", "yes") => Entry::of(
            "change how the machine's work is bounded",
            "the control groups are systemd's",
        ),
        ("ProtectClock", "yes") => Entry::of(
            "set the clock, or read its discipline",
            "the clock is the time service's",
        ),
        ("ProtectHostname", "yes") => Entry::of(
            "change the machine's name",
            "the name is the configuration's",
        ),
        ("RestrictSUIDSGID", "yes") => Entry::of(
            "make a file that runs with its owner's rights",
            "no file it drops can be used to climb back out",
        ),
        ("RestrictRealtime", "yes") => Entry::of(
            "take realtime scheduling",
            "it would starve the rest of the machine",
        ),
        ("RestrictNamespaces", "yes") => Entry::of(
            "make a namespace",
            "a namespace of its own would hide what it does from its walls",
        ),
        ("RestrictNamespaces", kept) => Entry::of(
            format!("make a namespace but of {kept}"),
            "what its case confines its own work in, and no other",
        ),
        ("LockPersonality", "yes") => Entry::of(
            "change how the kernel runs its programs",
            "its execution domain is the machine's",
        ),
        ("SystemCallArchitectures", "native") => Entry::of(
            "make the system calls of another architecture",
            "a second set of calls would pass its filter by",
        ),
        ("MemoryDenyWriteExecute", "yes") => Entry::of(
            "map memory both writable and executable",
            "nothing it is talked into downloading becomes something it runs",
        ),
        ("DevicePolicy", "closed") => Entry::of(
            "reach a device it is not granted",
            "every device is a grant",
        ),
        ("SystemCallFilter", refused) if refused.starts_with('~') => {
            let group = refused.trim_start_matches('~');
            Entry::of(format!("make the calls of {group}"), refused_reason(group))
        }
        ("CapabilityBoundingSet", "") => Entry::of("hold a capability", "it is granted none"),
        ("RestrictAddressFamilies", "none") => {
            Entry::of("open a socket", "it is granted no address family")
        }
        ("IPAddressDeny", "any") => Entry::of(
            "send to or receive from an address it is not granted above",
            "the kernel holds every socket of IP's it opens to them",
        ),
        _ => return None,
    };
    Some(entry)
}

/// Why a program is refused the calls of `group`, by name.
fn refused_reason(group: &str) -> &'static str {
    [
        (
            SystemCalls::Mount,
            "it reaches the network and reads what a remote sends, and can never mount \
             anything (Q-454)",
        ),
        (
            SystemCalls::Privileged,
            "it is granted no capability those calls ask, and does not even make them",
        ),
        (
            SystemCalls::Resources,
            "it changes nothing of what the kernel grants a process",
        ),
    ]
    .into_iter()
    .find(|(refused, _)| refused.group() == group)
    .map_or("its unit refuses them by name", |(_, why)| why)
}

/// `text` as `CommonMark` reads it as text: each `<`, `>` and `&`
/// backslash-escaped, so that a renderer takes `/proc/<pid>/limits` for
/// the path it is, not for a tag it drops, nor `&amp;` for a character.
/// No grant or reason holds one in a code span, where the backslash would
/// be shown.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if matches!(character, '<' | '>' | '&') {
            out.push('\\');
        }
        out.push(character);
    }
    out
}

/// The values of every line of `said` that sets `directive`, in order.
fn directive_values<'a>(said: &'a [Line], directive: &str) -> Vec<&'a str> {
    said.iter()
        .filter_map(|line| match line {
            Line::Directive { name, value } if name == directive => Some(value.as_str()),
            Line::Directive { .. } | Line::Comment(_) | Line::Blank => None,
        })
        .collect()
}
