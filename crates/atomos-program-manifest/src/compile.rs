// SPDX-License-Identifier: Apache-2.0

//! The compiler of a program's walls: from what a program is granted to the
//! lines its unit says, written once here, which the unit writer puts in
//! the unit.

use atomos_unit_file::written::Line;

use crate::{
    AddressFamily, BASELINE, Capability, ClockAccess, Device, Exception, GroupAccess, Helpers,
    Kind, Mounting, Network, OPENS_BENEATH, PERSON_UMASK, Pids, ProgramManifest,
    REALTIME_LIMITED_BECAUSE, Realtime, Root, SystemCalls, User, WRITE_XOR_EXECUTE,
};

/// The loopback's network, as `IPAddressAllow=` reads it: every address the
/// kernel holds to the loopback's interface ([`Network::Loopback`]).
const LOOPBACK: &str = "127.0.0.0/8";

/// A program's walls, as its unit says them: compiled from its manifest
/// alone ([`ProgramManifest::walls`]), the one way to them.
#[derive(Debug, Clone, Copy)]
pub struct Walls<'a> {
    /// The program they hold.
    program: &'a ProgramManifest,
}

// A line of a program's unit is typed as the one writer of unit files
// types it ([`Line`]), so that the unit writer puts each in the unit's
// typed form as it is, and no text of one is read back.

/// `lines`, each as text ([`Line::text`]).
fn texts(lines: &[Line]) -> Vec<String> {
    lines.iter().map(Line::text).collect()
}

/// The directories systemd makes for a unit and lets it write, each by its
/// directive, and the specifier its manager's root of them is said by: the
/// same line right in a unit of the system's manager and of a person's.
const MADE_DIRECTORIES: [(&str, &str); 4] = [
    ("StateDirectory", "%S"),
    ("RuntimeDirectory", "%t"),
    ("CacheDirectory", "%C"),
    ("LogsDirectory", "%L"),
];

/// The words of a list's value as it is written -- each as its text says
/// it, quotes and escapes kept -- split at each blank outside quotes, as
/// systemd splits a list of paths or of directories before it unquotes a
/// word (`listed` writes them so).
fn written_words(value: &str) -> Vec<&str> {
    let mut words = Vec::new();
    let mut start: Option<usize> = None;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (at, character) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if quote == Some(character) {
            quote = None;
        } else if quote.is_none() && matches!(character, '"' | '\'') {
            quote = Some(character);
        } else if quote.is_none() && character.is_ascii_whitespace() {
            if let Some(begun) = start.take() {
                words.push(&value[begun..at]);
            }
            continue;
        }
        start.get_or_insert(at);
    }
    words.extend(start.map(|begun| &value[begun..]));
    words
}

/// `word` up to its first colon no backslash escapes -- what separates a
/// directory from its link, and a bind's source from its destination and
/// its options -- and what follows that colon, if one does. systemd splits
/// the word at it once its quotes are gone, so a colon inside a quote
/// splits it too: the quote is closed before it and opened again after
/// it, each part one word as written.
fn before_a_colon(word: &str) -> (String, Option<String>) {
    let mut escaped = false;
    let mut quote: Option<char> = None;
    for (at, character) in word.char_indices() {
        match (escaped, character) {
            (true, _) => escaped = false,
            (false, '\\') => escaped = true,
            (false, ':') => {
                let (before, after) = (&word[..at], &word[at + 1..]);
                return match quote {
                    Some(quote) => (format!("{before}{quote}"), Some(format!("{quote}{after}"))),
                    None => (before.to_owned(), Some(after.to_owned())),
                };
            }
            (false, '"' | '\'') if quote == Some(character) => quote = None,
            (false, '"' | '\'') if quote.is_none() => quote = Some(character),
            (false, _) => {}
        }
    }
    (word.to_owned(), None)
}

/// `name` below `root`, a specifier, as a list's word says it: inside the
/// quote that opens a quoted name, so that systemd reads one word.
fn below(root: &str, name: &str) -> String {
    match name.chars().next() {
        Some(quote @ ('"' | '\'')) => format!("{quote}{root}/{}", &name[1..]),
        _ => format!("{root}/{name}"),
    }
}

/// Every place the section `lines` of a unit grants it to write, as one line
/// of `NoExecPaths=`, for a unit that holds `MemoryDenyWriteExecute=yes`:
/// what it writes there is mapped executable nowhere ([`WRITE_XOR_EXECUTE`],
/// whose `NoExecPaths=/` reaches none of these, each a mount systemd makes
/// for the unit). The directories systemd makes for it, its writable paths
/// and the destination of each bind it writes through, each where the grant
/// says it and as its word is written -- quoted and escaped alike, as
/// `NoExecPaths=` reads a path as `ReadWritePaths=` does -- and left out
/// where it is not there as the grant is (`-`). Where the unit's `/run` is
/// a temporary one of its own mounted `noexec` (`TemporaryFileSystem=`
/// `/run:noexec`), its runtime directories are left out: nothing below it
/// is executable, and `NoExecPaths=` cannot name a runtime directory
/// systemd keeps across restarts as a link there. Nothing for a unit without
/// the directive, whose case lifts it, or one granted no place. An empty
/// assignment takes back what its directive granted before it, as systemd
/// reads a list. A unit writer adds it last, so that it reads every grant
/// the section holds -- a drop-in's, read after the lines of the unit it
/// lies over.
///
/// [`WRITE_XOR_EXECUTE`]: crate::WRITE_XOR_EXECUTE
#[must_use]
pub fn written_places_unexecuted(lines: &[Line]) -> Option<Line> {
    let directives = || {
        lines.iter().filter_map(|line| match line {
            Line::Directive { name, value } => Some((name.as_str(), value.as_str())),
            Line::Comment(_) | Line::Blank => None,
        })
    };
    if !directives().any(|directive| directive == ("MemoryDenyWriteExecute", "yes")) {
        return None;
    }
    // Whether the unit's `/run` is a temporary one of its own mounted
    // `noexec`: what systemd makes below it -- its runtime directories,
    // `%t` -- is not executable there, and systemd makes a runtime
    // directory it keeps across restarts of a dynamic user a link into
    // `/run/private`, which `NoExecPaths=` cannot name where the unit's
    // namespace is set up (226/NAMESPACE, measured on systemd 257, 2027-01-02).
    let own_run_unexecuted = directives()
        .filter(|(name, _)| *name == "TemporaryFileSystem")
        .fold(false, |own, (_, value)| {
            if value.is_empty() {
                return false;
            }
            own || written_words(value).into_iter().any(|word| {
                let (place, options) = before_a_colon(word);
                place == "/run"
                    && options.is_some_and(|options| options.split(',').any(|one| one == "noexec"))
            })
        });
    // Each place with the directive that granted it.
    let mut places: Vec<(&str, String)> = Vec::new();
    for (name, value) in directives() {
        if value.is_empty() {
            places.retain(|(granter, _)| *granter != name);
            continue;
        }
        let words = written_words(value).into_iter();
        let granted: Vec<String> =
            if let Some((_, root)) = MADE_DIRECTORIES.iter().find(|(made, _)| *made == name) {
                if *root == "%t" && own_run_unexecuted {
                    // Below the unit's own `/run`, mounted `noexec`.
                    continue;
                }
                // `name` or `name:link`: the link is the directory's too.
                words
                    .map(|word| below(root, &before_a_colon(word).0))
                    .collect()
            } else if name == "ReadWritePaths" {
                words.map(str::to_owned).collect()
            } else if name == "BindPaths" {
                // `[-]source[:destination[:options]]`: where it is seen.
                words
                    .map(|word| {
                        let (optional, bound) = word
                            .strip_prefix('-')
                            .map_or(("", word), |bound| ("-", bound));
                        let seen = match before_a_colon(bound) {
                            (_, Some(rest)) => before_a_colon(&rest).0,
                            (source, None) => source,
                        };
                        format!("{optional}{seen}")
                    })
                    .collect()
            } else {
                Vec::new()
            };
        places.extend(granted.into_iter().map(|place| (name, place)));
    }
    let mut named: Vec<&str> = Vec::new();
    for (_, place) in &places {
        if !named.contains(&place.as_str()) {
            named.push(place);
        }
    }
    (!named.is_empty()).then(|| Line::directive("NoExecPaths", named.join(" ")))
}

impl<'a> Walls<'a> {
    /// The walls of `program`.
    pub(crate) fn of(program: &'a ProgramManifest) -> Self {
        Self { program }
    }
}

/// The directives a program's walls say beyond the baseline's
/// ([`BASELINE`]): what it reaches -- its network, its addresses, its
/// devices --, what it may do as root, and what its session and console
/// hold of the machine ([`Walls::lines`]).
const REACHED: [&str; 17] = [
    "AmbientCapabilities",
    "BindPaths",
    "BindReadOnlyPaths",
    "CapabilityBoundingSet",
    "DeviceAllow",
    "Environment",
    "IPAddressAllow",
    "IPAddressDeny",
    "PrivateDevices",
    "PrivateMounts",
    "PrivateNetwork",
    "RestrictAddressFamilies",
    "StandardError",
    "StandardInput",
    "StandardOutput",
    "SystemCallFilter",
    "TTYPath",
];

impl Walls<'_> {
    /// Every directive the walls of any program can say ([`Self::lines`]):
    /// the baseline's, what holds its write-xor-execute
    /// ([`WRITE_XOR_EXECUTE`]), then those it reaches by. What a unit
    /// compiled from a manifest decides, whether its program's walls say
    /// each or leave it to systemd's default -- the set a unit claims as its
    /// own (roadmap M3.142).
    pub fn directives() -> impl Iterator<Item = &'static str> {
        BASELINE
            .iter()
            .chain(WRITE_XOR_EXECUTE)
            .map(|(directive, _)| *directive)
            .chain(REACHED)
    }

    /// Every line of them, typed, in the order its unit says them: what it
    /// reaches ([`Self::reach`]), what its session holds of the machine and
    /// the person's bus it is shown, and the baseline as it holds this
    /// program ([`Self::decided`]); none for a case that lifts every wall
    /// ([`Self::lifted_whole`]).
    #[must_use]
    pub fn said(self) -> Vec<Line> {
        // A case that lifts every wall has none of them said: its unit says
        // its own lines in their place.
        if self.lifted_whole() {
            return Vec::new();
        }
        let mut lines = self.reached();
        if let Some(session) = &self.program.session {
            lines.extend(session.confined());
        }
        if let Some(bus) = &self.program.person_bus {
            lines.push(bus.binding());
        }
        if let Some(console) = self.program.console {
            lines.extend(crate::session::console_reached(console));
        }
        lines.extend(self.baseline());
        lines
    }

    /// Whether its case lifts every wall ([`Exception::lifts_every_wall`]):
    /// then none of them is said ([`Self::said`]), and what it may do is
    /// what root may.
    #[must_use]
    pub fn lifted_whole(self) -> bool {
        self.program
            .exception
            .is_some_and(Exception::lifts_every_wall)
    }

    /// Every line of them as text ([`Self::said`], [`Line::text`]).
    #[must_use]
    pub fn lines(self) -> Vec<String> {
        texts(&self.said())
    }

    /// The families it opens beside its network's: for a session on the
    /// screen what a compositor needs whatever it reaches -- a local socket
    /// its clients connect to, and netlink, over which udev says that a
    /// screen or a keyboard came or went; netlink for one that asks the
    /// kernel over it; and a local socket for one that holds until nothing
    /// needs it ([`Kind::Holding`]), which tells systemd itself that it is
    /// ready (`sd_notify`) from the machine's own network namespace -- the
    /// drawing unit, whose wait for a card hears udev there:
    /// [`Network::Unix`] would give it a namespace of its own, cut off from
    /// udev's uevents, and no netlink; a local socket for a program of a
    /// person's session ([`crate::PersonsOwn`]), which the person's bus is
    /// -- the sound stack's session manager, which hears udev in the
    /// machine's namespace by [`Network::Kernel`], talks on it; and a local
    /// socket for one that says its act done ([`Kind::Act`]), which reaches
    /// no network and tells systemd over the one socket its `/run` shows it.
    /// Any other program that tells systemd says what it reaches by its
    /// network, the socket among it. And the families it is granted beside
    /// them ([`ProgramManifest::families`]).
    fn also(self) -> Vec<AddressFamily> {
        let mut also = if self.program.session.is_some() {
            vec![AddressFamily::Unix, AddressFamily::Netlink]
        } else {
            Vec::new()
        };
        also.extend(self.program.families.iter().copied());
        // One that holds, or says its act done, tells systemd so over a
        // local socket, and a program of a person's session talks on the
        // person's bus, one.
        if (matches!(self.program.kind, Kind::Holding | Kind::Act)
            || self.program.persons_own.is_some())
            && !also.contains(&AddressFamily::Unix)
        {
            also.push(AddressFamily::Unix);
        }
        also
    }

    /// The families it may open a socket in: its network's, then each it
    /// opens beside them not among them; none at all is an empty list.
    #[must_use]
    pub fn families(self) -> Vec<AddressFamily> {
        let mut families = self.program.network.families().to_vec();
        for family in self.also() {
            if !families.contains(&family) {
                families.push(family);
            }
        }
        families
    }

    /// What it reaches, as its unit says it, as text ([`Line::text`]):
    /// the network, the families, the capabilities and the devices -- each
    /// sorted and deduplicated, since the same grant written two ways would
    /// read as two.
    #[must_use]
    pub fn reach(self) -> Vec<String> {
        texts(&self.reached())
    }

    /// What it reaches, typed ([`Self::reach`]).
    fn reached(self) -> Vec<Line> {
        let mut lines = Vec::new();
        // A network namespace of its own for one that reaches no network,
        // and for one that reaches local sockets alone: a socket bound to a
        // path is reached across it, as a database's is.
        if self.program.network.namespaced() {
            lines.push(Line::directive("PrivateNetwork", "yes"));
        }
        // And no address at all, for one that opens no socket of IP's: said
        // where systemd scores it, and held by the kernel for every socket
        // the service opens itself. Not for one socket activation hands it,
        // which the socket unit's own list governs
        // (systemd.resource-control(5)). For one held to the local
        // networks, every address but theirs and its groups': the kernel
        // compares a packet it sends with its destination, one it is sent
        // with its source, so an answer to a browse by multicast comes back
        // from a device's own address on those networks.
        if let Network::Local { networks, groups } = self.program.network {
            lines.push(Line::directive("IPAddressDeny", "any"));
            let allowed: Vec<String> = networks
                .iter()
                .map(ToString::to_string)
                .chain(groups.iter().map(ToString::to_string))
                .collect();
            lines.push(Line::directive("IPAddressAllow", allowed.join(" ")));
        } else if self.program.network == Network::Loopback {
            // The loopback's whole network, as the kernel holds every
            // address of it to the loopback's interface.
            lines.push(Line::directive("IPAddressDeny", "any"));
            lines.push(Line::directive("IPAddressAllow", LOOPBACK));
        } else if !self.program.network.reaches_ip() {
            lines.push(Line::directive("IPAddressDeny", "any"));
        }
        // Nothing at all is said as `none` rather than left out: an absent
        // directive allows every family, and so would an empty one.
        let families: Vec<&str> = self
            .families()
            .into_iter()
            .map(AddressFamily::word)
            .collect();
        lines.push(Line::directive(
            "RestrictAddressFamilies",
            if families.is_empty() {
                "none".to_owned()
            } else {
                families.join(" ")
            },
        ));

        let mut capabilities = self.program.capabilities.clone();
        capabilities.sort_unstable();
        capabilities.dedup();
        let granted: Vec<&str> = capabilities.iter().map(|c| c.directive()).collect();
        lines.push(Line::directive("CapabilityBoundingSet", granted.join(" ")));
        if !granted.is_empty() {
            lines.push(Line::directive("AmbientCapabilities", granted.join(" ")));
        }

        // The same, for devices, under the baseline's closed policy: each line
        // once, as two words of one class -- `audio`, `microphone` -- admit it
        // alike.
        let mut devices = self.program.devices.clone();
        devices.sort_unstable();
        devices.dedup();
        let mut admitted: Vec<String> = Vec::new();
        for directive in devices.into_iter().flat_map(Device::directives) {
            if !admitted.contains(&directive) {
                lines.push(Line::directive("DeviceAllow", directive.clone()));
                admitted.push(directive);
            }
        }
        // The console a person answers on, which systemd opens as the
        // program's standard input within the unit's own device policy.
        if self.program.standard_input == crate::Input::Console {
            lines.push(Line::directive("DeviceAllow", "/dev/console rw"));
        }
        if self.program.private_devices {
            lines.push(Line::directive("PrivateDevices", "yes"));
        }
        if self.program.private_ipc {
            lines.push(Line::directive("PrivateIPC", "yes"));
        }
        // Its profile, by name, without `-`: where it is not loaded,
        // systemd refuses the start rather than run it unconfined.
        if self.program.enforced() {
            lines.push(Line::directive("AppArmorProfile", &self.program.name));
        }
        lines.extend(self.program.executes.directives());
        lines
    }

    /// The baseline as this program's unit says it, as text
    /// ([`Line::text`]): every directive of [`BASELINE`] but those its
    /// exception lifts, narrowed where its case narrows one, with the system
    /// calls it makes beyond the baseline's set and those it is refused
    /// after the filter -- and, as a comment, each directive its grants
    /// leave out and why; for a program whose realtime is granted from
    /// outside alone, its realtime limit at 0 in `RestrictRealtime=`'s
    /// place, said why ([`Realtime::Limited`]); and for a program of a login
    /// session, the person's mask ([`PERSON_UMASK`]).
    #[must_use]
    pub fn decided(self) -> Vec<String> {
        texts(&self.baseline())
    }

    /// The baseline as this program's unit says it, typed
    /// ([`Self::decided`]).
    fn baseline(self) -> Vec<Line> {
        let mut lines = Vec::new();
        for (directive, value) in BASELINE {
            // An excepted unit is missing exactly the directives its case
            // cannot live with, and the unit says which and why.
            if self
                .program
                .exception
                .is_some_and(|exception| exception.lifts(directive))
            {
                continue;
            }
            if *directive == "ProtectProc" && self.reads_the_machine_s_processes() {
                // hidepid= hides from a process every one whose
                // capabilities it does not hold (ptrace's access check,
                // proc(5)); a root case with none that reads the machine's
                // processes by number would be shown none of the units that
                // ask it. Its /proc is still the processes alone
                // (ProcSubset=pid). The console's holder, among the
                // machine's processes to lead its own session, reads its
                // own alone, which hidepid= leaves it.
                lines.push(Line::Comment(
                    "ProtectProc= left out: it reads the machine's processes by number, which \
                     hidepid= would hide from it."
                        .to_owned(),
                ));
                continue;
            }
            if *directive == "ProtectClock"
                && let Some(why) = self.protect_clock_left_out()
            {
                lines.push(Line::Comment(format!("ProtectClock= left out: {why}")));
                continue;
            }
            if *directive == "RestrictRealtime" && self.program.realtime == Realtime::Limited {
                // Its threads granted realtime from outside alone: the same
                // wall, by its realtime limit at 0, in the filter's place --
                // the one or the other, never neither (decision 0253).
                lines.extend(
                    REALTIME_LIMITED_BECAUSE
                        .iter()
                        .map(|line| Line::Comment((*line).to_owned())),
                );
                lines.push(Line::directive("LimitRTPRIO", "0"));
                continue;
            }
            if *directive == "RestrictSUIDSGID"
                && self.program.opens_beneath()
                && self.beneath_unlifted().is_none()
            {
                // Only where it writes nowhere; any other unit of such a
                // program the unit writer refuses before it writes it.
                lines.push(Line::Comment(format!(
                    "RestrictSUIDSGID= left out: {OPENS_BENEATH}; harmless, as it writes \
                     nowhere but what is its own unit's alone and gone when it stops -- \
                     ProtectSystem=strict, no writable path and no directory of its own -- \
                     so that no file it could make set-user-ID is there for another, and \
                     NoNewPrivileges=yes keeps whatever it runs from gaining by one."
                )));
                continue;
            }
            let value = self
                .program
                .exception
                .and_then(|exception| exception.narrows(directive))
                .unwrap_or(value);
            // A program of a session: the person's mask, whatever else it
            // says -- the unit writer refuses one whose group reads what it
            // writes; any other: what its group reads of it, said in its
            // directories.
            let value = match (*directive, self.runs_in_a_session()) {
                ("UMask", true) => PERSON_UMASK,
                ("UMask", false) if self.program.directories.group_access == GroupAccess::Read => {
                    "0027"
                }
                _ => value,
            };
            lines.push(Line::directive(*directive, value));
            if *directive == "SystemCallFilter" {
                lines.extend(self.system_calls());
            }
            // What holds the directive, after every call it allows -- the
            // baseline's filter and its own are said before -- and lifted
            // with it.
            if *directive == "MemoryDenyWriteExecute" {
                lines.extend(
                    WRITE_XOR_EXECUTE
                        .iter()
                        .map(|(directive, value)| Line::directive(*directive, *value)),
                );
            }
        }
        lines
    }

    /// What follows the baseline's `SystemCallFilter=`: the calls its case
    /// makes beyond the set, `@mount` for one that mounts, `@sandbox` for one
    /// whose helpers confine themselves, and the groups it is refused.
    fn system_calls(self) -> Vec<Line> {
        let mut lines = Vec::new();
        if let Some(calls) = self
            .program
            .exception
            .map(Exception::calls)
            .filter(|calls| !calls.is_empty())
        {
            lines.push(Line::directive("SystemCallFilter", calls.join(" ")));
        }
        if self.program.clock == ClockAccess::Read
            || self.program.capabilities.contains(&Capability::SetClock)
        {
            // The clock's calls, which @system-service leaves out.
            lines.push(Line::directive("SystemCallFilter", "@clock"));
        }
        if matches!(self.program.mounting, Mounting::OwnNamespace { .. }) {
            lines.push(Line::directive(
                "SystemCallFilter",
                SystemCalls::Mount.group(),
            ));
            lines.push(Line::directive("PrivateMounts", "yes"));
        }
        if self.program.helpers == Helpers::Confined {
            // A helper lays its own Landlock domain and seccomp filter
            // (decision 0139): `landlock_*` and `seccomp` are systemd's
            // `@sandbox`, which `@system-service` leaves out -- without it the
            // helper is refused them and ends before its work (initstudy
            // F-I1).
            lines.push(Line::directive("SystemCallFilter", Helpers::SANDBOX));
        }
        // Refused groups, sorted and deduplicated as capabilities are.
        let mut groups = self.program.refused_calls.clone();
        groups.sort_unstable();
        groups.dedup();
        lines.extend(
            groups
                .into_iter()
                .map(|group| Line::directive("SystemCallFilter", format!("~{}", group.group()))),
        );
        lines
    }

    /// Whether it runs in a login session: a program on a console's
    /// session ([`ProgramManifest::session`]) -- a person's, the login
    /// screen's or the kiosk's -- or one that sees what is the person's own
    /// ([`ProgramManifest::persons_own`]), the sound server's daemons among
    /// them. Its unit starts it with the person's mask ([`PERSON_UMASK`]).
    fn runs_in_a_session(self) -> bool {
        self.program.session.is_some() || self.program.persons_own.is_some()
    }

    /// Why a program that opens files beneath a directory cannot have
    /// `RestrictSUIDSGID=` left out of its unit at no cost, if it cannot
    /// ([`ProgramManifest::opens_beneath`]); nothing for one that can, or
    /// that opens nothing so. The lift is harmless only where the unit
    /// writes nowhere a file it made set-user-ID would outlast it or reach
    /// another -- `ProtectSystem=strict`, which every unit has, no writable
    /// path, no state or runtime directory of its own, no home of its
    /// account's and nothing of a person's or a session's bound into it --
    /// and where
    /// `NoNewPrivileges=yes` holds; and it takes only where the unit runs
    /// as a user fixed in the image, its own account or `root`, as systemd
    /// lays the directive on every unit of a user of the moment whatever
    /// the unit says (`DynamicUser=` implies it, systemd.exec(5)). A program that opens beneath and
    /// writes somewhere is a case for the coordinator to rule, with its
    /// reason, before it is written.
    #[must_use]
    pub fn beneath_unlifted(self) -> Option<&'static str> {
        let program = self.program;
        if !program.opens_beneath() {
            return None;
        }
        if program.user == User::Dynamic {
            return Some(
                "it opens files beneath a directory with openat2(2), and runs as a user of the \
                 moment, on whose every unit systemd lays RestrictSUIDSGID=, which answers that \
                 call ENOSYS: give it a user fixed in the image",
            );
        }
        if program
            .exception
            .is_some_and(|exception| exception.lifts("NoNewPrivileges"))
        {
            return Some(
                "it opens files beneath a directory with openat2(2), and its case lifts \
                 NoNewPrivileges=, under which leaving RestrictSUIDSGID= out would let what it \
                 runs gain by a set-user-ID file",
            );
        }
        let writes = !program.writable.is_empty()
            || !program.directories.state.is_empty()
            || !program.directories.runtime.is_empty()
            || program.persons_own.is_some()
            || program.session.is_some()
            || program.person_bus.is_some()
            || program.exception == Some(Exception::OwnHome);
        writes.then_some(
            "it opens files beneath a directory with openat2(2), which RestrictSUIDSGID= answers \
             ENOSYS, and writes somewhere -- a writable path, a directory of its own, its \
             account's home bound in, or a place of a person's or a session's -- where a set-user-ID file it made would outlast it: \
             lifting the directive there is a case for the coordinator to rule, with its reason",
        )
    }

    /// Why what it reads of `/proc` beside its own processes
    /// ([`ProgramManifest::proc_reads`]) does not reach it, if it does not:
    /// a path that is no plain path under `/proc`, or a process's, which
    /// `ProcSubset=pid` leaves shown and is no read to declare, or one
    /// its walls hide, as `ProcSubset=pid` hides every other, where its
    /// manager hands it no credential read from it nor opens it for it, and
    /// its case's exception does not lift `ProcSubset=`. Nothing for one that reads
    /// none, or reaches each. The unit writer refuses such a unit before it
    /// writes it: a program that reads what its walls hide reads nothing,
    /// which it would take for what the kernel says.
    #[must_use]
    pub fn proc_unreached(self) -> Option<String> {
        let program = self.program;
        let lifted = program
            .exception
            .is_some_and(|exception| exception.lifts("ProcSubset"));
        program.proc_reads.iter().find_map(|path| {
            let Some(beneath) = path.strip_prefix("/proc/") else {
                return Some(format!(
                    "{} reads {path:?} of /proc, which is no path under /proc",
                    program.name
                ));
            };
            if beneath
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
            {
                return Some(format!(
                    "{} reads {path:?} of /proc, which is no plain path: each part of it names \
                     a file, none empty, `.` or `..`",
                    program.name
                ));
            }
            // A process's: its number, `self` or `thread-self`.
            let first = beneath.split_once('/').map_or(beneath, |(first, _)| first);
            if first.bytes().all(|byte| byte.is_ascii_digit())
                || matches!(first, "self" | "thread-self")
            {
                return Some(format!(
                    "{} reads {path:?} of /proc, which is a process's: ProcSubset=pid leaves the \
                     processes shown, and a read of one is no read to declare",
                    program.name
                ));
            }
            let handed = program.credentials.iter().any(|(_, source)| source == path)
                || program.open_files.iter().any(|(_, opened)| opened == path);
            (!lifted && !handed).then(|| {
                format!(
                    "{} reads {path} of /proc, which ProcSubset=pid hides from it: have its \
                     manager hand it in, a credential read from {path} as it starts it, where \
                     it holds for the boot, or the file opened for it before its walls stand \
                     (OpenFile=), read again from its start; read it where its walls show it \
                     -- uname(2), sysinfo(2), CPUID, sysfs; or, where it can be neither, ask the \
                     coordinator for an exception that lifts ProcSubset= (CONTRIBUTING §15), \
                     never lifted by a unit of its own",
                    program.name
                )
            })
        })
    }

    /// Why the baseline's `ProtectClock=` is left out of its unit, if it
    /// is: it takes `CAP_SYS_TIME` and `CAP_WAKE_ALARM` out of the bounding
    /// set again and refuses every call of `@clock` -- what a program
    /// granted one of them, or the reading of the clock's discipline, is
    /// for.
    fn protect_clock_left_out(self) -> Option<&'static str> {
        if self.program.capabilities.contains(&Capability::SetClock) {
            // The real-time clock's device stays behind DevicePolicy=closed
            // -- the kernel writes it itself, every eleven minutes, while
            // the clock is synchronised.
            Some(
                "setting the clock is what this unit is for; the real-time clock's device \
                 stays closed to it.",
            )
        } else if self.program.capabilities.contains(&Capability::WakeAlarm) {
            // What else it does holds without it: the calls that set the
            // clock are outside @system-service, the real-time clock's
            // device behind DevicePolicy=closed, and CAP_SYS_TIME outside
            // the bounding set.
            Some(
                "it would take CAP_WAKE_ALARM away again; the clock's calls and device stay \
                 closed to it.",
            )
        } else if self.program.clock == ClockAccess::Read {
            // The capability a change takes stays outside the bounding set.
            Some(
                "it reads the kernel's discipline of the clock, which ProtectClock= refuses; \
                 without CAP_SYS_TIME the kernel refuses every change.",
            )
        } else {
            None
        }
    }

    /// Whether it runs among the machine's processes and reads them by
    /// number: one of root's cases that does (`Root::shares_processes`),
    /// or a service account's that reads its callers ([`Pids::Callers`]).
    fn sees_the_machine_s_processes(self) -> bool {
        match &self.program.user {
            User::Root(case) => case.shares_processes().is_some(),
            User::Fixed(_) => matches!(self.program.pids, Pids::Callers(_)),
            User::Dynamic => false,
        }
    }

    /// Whether it is among the machine's processes and reads others by
    /// number: all of them but the console's holder, which reads its own
    /// alone.
    fn reads_the_machine_s_processes(self) -> bool {
        self.sees_the_machine_s_processes() && self.program.user != User::Root(Root::ConsoleHolder)
    }

    /// Whether its unit shows it other processes than its own: where
    /// `ProtectProc=` is left out, for one that reads the machine's
    /// processes by number or whose exception lifts it -- the one fact its
    /// `AppArmor` profile's reading of them follows.
    pub(crate) fn shows_other_processes(self) -> bool {
        self.reads_the_machine_s_processes()
            || self
                .program
                .exception
                .is_some_and(|exception| exception.lifts("ProtectProc"))
    }
}
