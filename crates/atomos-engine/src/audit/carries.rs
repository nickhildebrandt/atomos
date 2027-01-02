// SPDX-License-Identifier: Apache-2.0

//! What a finished image must not carry, each said as the refusal a
//! person acts on: the audit's findings (the module above).

use atomos_config::accounts::{LEAVES_NOTHING, MACHINE_PIDS, STOP_ANSWERED, WHOLE_PROC};
use atomos_config::schema::firewall::RULESET_UNIT as RULESET;
use atomos_debian::status;

use super::Unread;
use crate::tmpfiles;

atomos_error::error! {
    /// The image carries something it must not.
    #[derive(Debug)]
    pub enum Carries {
        /// A private key.
        #[error(
            "{path:?} in the finished image looks like private key material, and an image that \
             carries one carries it to every machine built from this configuration. If a package's \
             script made it as the package was installed, the package is missing from the catalogue \
             of what a package makes for one machine, which takes such material out after every \
             install: report the package to atomos, so that it is added (docs/modules/apt.md, \
             \"What a package makes for one machine\"); if a package ships it as a file, that \
             package does not belong in `packages`; if `files` copies it, take it out of `files`; if \
             it is a secret this machine needs, it belongs in the vault; if it is somebody's own key, \
             `keys: [generate]` hands the private half to the operator instead"
        )]
        Secret {
            /// The path, as the image keys it.
            path: String,
        },

        /// A path anybody on the machine may write to.
        #[error(
            "{path:?} in the finished image is writable by anybody ({mode:o}), so any account on \
             the machine can replace it. A shared temporary directory says so with the sticky bit \
             -- 1777, where anybody may create and only the owner may remove -- and everything \
             else with this bit is a file somebody other than this configuration decides"
        )]
        Writable {
            /// The path, as the image keys it.
            path: String,
            /// The mode it has.
            mode: u32,
        },

        /// A unit written in place of one a package shipped.
        #[error(
            "{path:?} in the finished image takes the place of the {unit} a package installed, \
             which would quietly stop being started. Give the service a name of its own"
        )]
        InPlaceOf {
            /// The unit written, as the image keys it.
            path: String,
            /// The packaged unit, or the alias, it takes the place of.
            unit: String,
        },

        /// A log daemon, or log rotation, beside the journal.
        #[error(
            "the finished image holds {package}, {what}{wanted}, and an atomos machine logs \
             everything to the journal, with no log daemon and no log rotation beside it. Take \
             {remedy} out of `packages`",
            wanted = wanted_by.as_ref().map_or_default(|by| format!(", which {by} depends on")),
            remedy = wanted_by.as_deref().unwrap_or(package),
        )]
        OwnLog {
            /// The package.
            package: String,
            /// What it is.
            what: &'static str,
            /// The installed package that depends on it, if one does.
            wanted_by: Option<String>,
        },

        /// dpkg's database in the image, which a rule reads, does not read.
        #[error(
            "the finished image's dpkg database, {}, does not read as Debian Policy writes it: a \
             step wrote it after dpkg, or a package's control file holds what the policy does not \
             allow, which dpkg may take",
            status::PATH
        )]
        Database {
            /// Why it does not.
            #[source]
            why: status::Error,
        },

        /// A service whose standard output or standard error leads where no
        /// journal reads it.
        #[error(
            "{unit:?} in the finished image sends its {stream} {lead} by {by}, where no journal \
             reads it, and everything an atomos machine runs logs to the journal (CONTRIBUTING \
             section 12d, STD-DIAG-04). A service's output and errors lead to the journal -- \
             systemd's default, which the unit, its drop-ins and its manager's \
             DefaultStandardOutput= and DefaultStandardError= leave as it is -- or, for a program a \
             person types into or a peer speaks with, to the stream its standard input is. A unit \
             of atomos's is written by the unit builder, which says so; a package's is turned to \
             the journal by a drop-in of the module that installs the package"
        )]
        Unlogged {
            /// The unit, as the image keys its file.
            unit: String,
            /// `standard output` or `standard error`.
            stream: &'static str,
            /// Where it leads instead.
            lead: Unread,
            /// The lines that lead it there, each `key=value in file`, in the
            /// order they are followed.
            by: String,
        },

        /// A service that starts a program the image does not have.
        #[error(
            "{unit:?} in the finished image starts {program}, {why}, so the service fails every \
             time it is started. A program a service runs comes from a package in `packages`, or \
             from a file in `files`"
        )]
        Unstartable {
            /// The unit, or the drop-in, as the image keys it.
            unit: String,
            /// The program, as the unit names it.
            program: String,
            /// What is wrong with it.
            why: &'static str,
        },

        /// A unit or a drop-in holding a line systemd refuses: past it systemd
        /// reads nothing of the file, and of a unit's own file it loads nothing
        /// at all, so that what it says there is never started.
        #[error(
            "{unit:?} in the finished image holds a line systemd refuses, so systemd reads nothing \
             of it past that line -- of a unit's own file, nothing at all -- and nothing said there \
             is started. A unit comes from a package in `packages`, whose file it is to mend, or \
             from a module, which writes none systemd refuses"
        )]
        RefusedUnit {
            /// The unit, or the drop-in, as the image keys it.
            unit: String,
            /// The line, and why systemd refuses it.
            #[source]
            why: atomos_unit_file::Refused,
        },

        /// A service whose program's path goes round the image's symbolic
        /// links: a fault of whatever laid them, said rather than answered for
        /// another file.
        #[error("{unit:?} in the finished image starts {program}")]
        Unresolvable {
            /// The unit, or the drop-in, as the image keys it.
            unit: String,
            /// The program, as the unit names it.
            program: String,
            /// Why, naming the path and the links: boxed, as the rarest of
            /// what an audit answers is no reason to make every answer larger.
            #[source]
            why: Box<atomos_modulekit::rootfs::Unresolvable>,
        },

        /// A file that belongs to an id the image gives nobody.
        #[error(
            "{path:?} in the finished image belongs to {what} {id}, which the image's /etc/{table} \
             does not define: the account or group made with that id later would be given it. A \
             file belongs to root or to an account or group the image defines -- a package's own, \
             made by its scripts, or one `users` declares"
        )]
        Unowned {
            /// The path, as the image keys it.
            path: String,
            /// `user` or `group`.
            what: &'static str,
            /// The id.
            id: u32,
            /// `passwd` or `group`.
            table: &'static str,
        },

        /// A user of the moment that may leave something behind it.
        #[error(
            "{unit:?} in the finished image runs as a user of the moment (DynamicUser=yes) and \
             {what}, and says nothing of why it leaves nothing there: what it leaves belongs to the \
             uid systemd hands the next such service it starts (§12b). A unit of atomos's says why \
             it makes nothing that outlasts it, as {LEAVES_NOTHING}=, or runs as an account of its \
             own; a package's runs as an account of its own, by a drop-in that names one"
        )]
        LeftBehind {
            /// The unit, as the image keys its file.
            unit: String,
            /// What it may do.
            what: String,
        },

        /// A unit of root's the keyring gives a credential to, which may reach
        /// the keyring itself.
        #[error(
            "{unit:?} in the finished image runs as root, is given its credential {credential} by \
             the keyring at {socket}, and may open a socket of the family AF_UNIX: the keyring takes \
             a process of root's in the unit for systemd setting its credentials up, so the unit's \
             own program could ask for them again (§12b). A unit given a credential by the keyring \
             runs as an account of its own, or as root with RestrictAddressFamilies=none"
        )]
        RootAsksTheKeyring {
            /// The unit, as the image keys its file.
            unit: String,
            /// The credential.
            credential: String,
            /// Where the keyring answers.
            socket: &'static str,
        },

        /// A unit of root's written for the machine that runs in the machine's
        /// PID namespace and says nothing of why.
        #[error(
            "{unit:?} in the finished image runs as root in the machine's PID namespace, where \
             kill(-1) reaches every process of root's -- the keyring and PID 1 among them -- \
             whatever its capabilities (§12b). A unit of root's written for the machine runs each \
             process the first of a PID namespace of its own, PrivatePIDs=yes, or says why it needs \
             the machine's process numbers, as {MACHINE_PIDS}="
        )]
        RootSharesProcesses {
            /// The unit, as the image keys its file.
            unit: String,
        },

        /// A unit in a PID namespace of its own that its stop may not reach,
        /// and that says nothing of why it does.
        #[error(
            "{unit:?} in the finished image runs each command the first process of a PID \
             namespace of its own (PrivatePIDs=yes), which the kernel gives no signal from outside \
             it that it has no handler for but SIGKILL (pid_namespaces(7)), and is stopped by \
             {signal}: a stop its \
             program does not answer waits for the program's own end or systemd's limit, and every \
             halt and shutdown during its run with it (measurement 0358). Stop it by \
             KillSignal=SIGKILL -- what a stop cuts short, a power cut could -- or, where its \
             program answers SIGTERM, say why as {STOP_ANSWERED}="
        )]
        StopUnreached {
            /// The unit, as the image keys its file.
            unit: String,
            /// The signal it is stopped by, as the unit says it.
            signal: String,
        },

        /// A unit or a profile that names atomos's directory on the ESP
        /// otherwise than by its one spelling.
        #[error(
            "{path} in the finished image names atomos's directory on the ESP {named}, which the \
             kernel names {}/{} as PID 1 looked it up: systemd compares a unit's places with that \
             name byte for byte, so a place spelt otherwise is left read-only and every write there \
             fails as on a read-only file system; spell it as atomos_init::esp::DIRECTORY does",
            atomos_init::esp::RUNNING_AT,
            atomos_init::esp::DIRECTORY
        )]
        EspPlaceMisspelt {
            /// The file, from the root.
            path: String,
            /// The directory, as it names it.
            named: String,
        },

        /// A unit written for the machine that keeps the baseline and sees the
        /// whole of `/proc`, and says nothing of why.
        #[error(
            "{unit:?} in the finished image keeps the baseline of every service (§12) and lifts \
             ProcSubset=pid, so it sees what /proc says beside its own processes -- the kernel's \
             settings, every processor's and the memory's state -- which only an exception \
             CONTRIBUTING §15 grants does, and says as {WHOLE_PROC}= (decision 0099). Read what it \
             needs elsewhere -- the processor's capabilities with CPUID, the rest from sysfs -- or \
             have the exception granted"
        )]
        WholeProc {
            /// The unit, as the image keys its file.
            unit: String,
        },

        /// A state directory the state model does not know.
        #[error(
            "{unit:?} in the finished image keeps state in /var/lib/{directory} \
             (StateDirectory=), which the state model does not know: the writable layer is memory, \
             so it is lost at every start unless the model keeps it on the pool, and a place it \
             keeps nowhere says why. Add it to atomos_config::state -- PLACES where what is there \
             outlives a start, REBUILT where it need not (decision 0094)"
        )]
        Unclassified {
            /// The unit, as the image keys its file.
            unit: String,
            /// The directory, as the unit names it.
            directory: String,
        },

        /// A unit of a kept place that keeps it otherwise than the state model
        /// writes it.
        #[error(
            "{unit:?} in the finished image keeps {place} as {found}, and the state model writes it \
             as {written}: the place's dataset is made and claimed as the model writes it, so the \
             service would find it of another owner or mode than its unit makes it. Change \
             atomos_config::state's place to what the unit says, or the unit back (decision 0094)"
        )]
        Unkept {
            /// The unit, as the image keys its file.
            unit: String,
            /// The place.
            place: &'static str,
            /// What the unit says.
            found: String,
            /// What the model writes.
            written: String,
        },

        /// The kiosk's unit, which logs its account in with no password,
        /// beside another unit that opens a login session on a console.
        #[error(
            "{kiosk:?} in the finished image logs the kiosk's account in at boot with no password, \
             and {other:?} opens a login session on a console too: a machine with a session for \
             people never carries the kiosk's. A machine's screen is a kiosk's or a desktop's -- \
             keep `kiosk` for a machine that shows one thing to whoever walks past, `desktop` for \
             one people log in to"
        )]
        KioskBeside {
            /// The kiosk's unit, as the image keys its file.
            kiosk: String,
            /// The other session's unit.
            other: String,
        },

        /// A chain of waits from a target the boot's assessment waits for to
        /// `network-online.target`.
        #[error(
            "the boot waits for the network in the finished image: {chain} -- each waits for the \
             next, so a network that never answers (a link with no DHCP server, a Wi-Fi not \
             joined) holds the boot and fails a version's trial (decision 0061; the brief \
             trialnetwork). Start the unit that waits for the network without it and have it act \
             when the network comes, or let no target wait for it (DefaultDependencies=no, after \
             basic.target)"
        )]
        WaitsForTheNetwork {
            /// The chain, from the boot's target to `network-online.target`,
            /// each name joined to the next by an arrow.
            chain: String,
        },

        /// A unit atomos laid that hard-needs a unit the image does not hold.
        #[error(
            "{file:?} in the finished image needs {name} by {said}, and the image holds no such unit \
             -- no file of it or its template in its manager's directories, or the unit masked: \
             systemd fails every start of it, \"{fails}\", and nothing else at the build says so. \
             Lay what it needs where it is laid, or name the need only on the machines whose image \
             lays that unit -- never as Wants= in its place; a package's unit is the package's to bring"
        )]
        Unheld {
            /// The file that says the need: a unit's, a drop-in's or a `.requires` link.
            file: String,
            /// How: `Requires=`, `Requisite=`, `BindsTo=`, or `<unit>.requires/` for a link.
            said: String,
            /// The unit it names, as written.
            name: String,
            /// What systemd says failing the start: `Unit <name> not found.` or `... is masked.`
            fails: String,
        },

        /// A unit given a credential by a keyring that is not ordered after it.
        #[error(
            "{unit:?} in the finished image loads {credential:?} from {socket}, and is not ordered \
             after {giver}, until which nothing answers there: started beside it, the unit asks before anything \
             answers, is refused its credential and fails -- closed, but by a race rather than by \
             design (STD-SEC-77). A unit given a credential by a keyring says After={giver}"
        )]
        Unordered {
            /// The unit, as the image keys its file.
            unit: String,
            /// The credential.
            credential: String,
            /// Where the keyring answers.
            socket: &'static str,
            /// The unit until which nothing answers there.
            giver: &'static str,
        },

        /// A unit that runs a program of atomos's in a process that ends by
        /// itself, and names it its stream to journald, by which the program
        /// says its entries natively.
        #[error(
            "{unit:?} in the finished image runs {program} ({key}=) in a process that ends by \
             itself, and names it its stream to journald ({stream}), by which the program says its \
             entries by journald's socket: journald learns a datagram's unit from its sender's \
             /proc, which a process that has ended no longer has, so `journalctl -u` misses its last \
             lines by chance. A unit any of whose processes ends by itself withholds the variable, \
             UnsetEnvironment={stream}, as the unit module writes it for every such unit, and its \
             program says its entries by the stream, whose unit journald knows as it is opened \
             (decision 0256)",
            stream = atomos_journal::STREAM
        )]
        Unattributable {
            /// The unit, as the image keys its file.
            unit: String,
            /// The program of atomos's, by its path.
            program: String,
            /// The key of the command that runs it: `ExecStart`, `ExecStartPost`.
            key: String,
        },

        /// A unit that takes a credential by its name, which what the machine
        /// was handed at its start answers first.
        #[error(
            "{unit:?} in the finished image takes the credential {credential:?} by its name \
             ({setting}=): systemd looks a name up first in what the machine was handed at its \
             start -- a hypervisor's, a firmware's -- so a credential of that name handed from \
             outside the image stands in for the image's own (decision 0337). A unit loads each \
             credential from an absolute path -- LoadCredential=<name>:<path> -- and a package's \
             import is reset by a drop-in (ImportCredential= empty); atomos.vault, the keyring's, \
             is the one credential taken by its name"
        )]
        TakenByName {
            /// The unit, as the image keys its file.
            unit: String,
            /// The setting that takes it: `ImportCredential`,
            /// `LoadCredential` or `LoadCredentialEncrypted`.
            setting: &'static str,
            /// The credential's name, or the pattern, as its unit or a
            /// drop-in says it.
            credential: String,
        },
        /// A firmware file with no owner, or with two (roadmap M24.15).
        #[error(
            "{path:?} in the finished image is under the firmware's directory and {why}: every \
             firmware file is the kernel step's, named with its SHA-256 in /usr/lib/atomos/firmware \
             and claimed by it on the running machine, or a package's, named by dpkg's list of its \
             files or its alternatives -- one or the other"
        )]
        Firmware {
            /// The path, as the image keys it.
            path: String,
            /// What is wrong with it.
            why: String,
        },

        /// A file in OpenSSH's own directory of `sshd`'s configuration, which
        /// atomos never writes and `sshd` reads before atomos's policy.
        #[error(
            "{path:?} in the finished image is a part of sshd's configuration atomos did not write \
             ({by}): atomos writes /etc/ssh/sshd_config whole, which includes \
             /etc/ssh/sshd_config.d first, and sshd takes the first value it reads, so the file \
             would override the ssh module's policy -- a key type, a password, a cipher -- before \
             any claim on a running machine could see it. Leave out what brings it, or ask the \
             `ssh` block for what it sets"
        )]
        OverSshd {
            /// The path, as the image shows it.
            path: String,
            /// The package that ships it, or that none does.
            by: String,
        },

        /// A unit the boot's targets wait for that waits for a network's card.
        #[error(
            "{unit:?} in the finished image is ordered before {target}, and waits for the card of a \
             network ({device}): on a machine where that card is not there -- dead, or not plugged \
             in -- its start waits until the device's job times out, and {target}, and the whole boot \
             behind it, wait with it, a minute and a half before the machine serves its other \
             networks. A unit bound to a card is ordered before no target of the boot or the \
             networks: DefaultDependencies=no, its own dependencies written out without \
             Before={target}; its card's device starts it once the card is there"
        )]
        HoldsTheBoot {
            /// The unit, by the name it is started by: an instance's own, its
            /// template's where only the machine names the instance.
            unit: String,
            /// The target of the boot it is ordered before.
            target: &'static str,
            /// The device it waits for, first or through the units between.
            device: String,
        },

        /// A unit that brings a card up, started where the firewall's ruleset
        /// failed or before it is loaded.
        #[error(
            "{unit:?} in the finished image runs {command:?}, which brings a network card up, and \
             does not say {missing}={RULESET}: where the ruleset fails to load, or before it is \
             loaded, the card comes up with nothing in front of it, and every service listening on \
             it answers (measurement 0043). A unit that brings a card up requires the firewall's \
             unit and starts after it, as the firewall module's drop-in 20-atomos-firewall.conf has \
             NetworkManager do"
        )]
        Unguarded {
            /// The unit, as the image keys its file.
            unit: String,
            /// The setting that runs the command, as its file says it.
            command: String,
            /// The setting it lacks the firewall's unit in: `Requires` (or
            /// `BindsTo`), or `After`.
            missing: &'static str,
        },

        /// The firewall's unit, done or succeeded where its ruleset did not
        /// load.
        #[error(
            "{unit:?} in the finished image says {setting:?}: the firewall's unit is then done, or \
             succeeds, though its ruleset is not loaded, and what waits for it brings every card up \
             with nothing in front of it (measurement 0043). The firewall's unit loads the ruleset \
             as a oneshot that fails where it fails: Type=oneshot, a command that runs nft with \
             neither '-' nor '|' before it, no SuccessExitStatus=, and no condition that skips it"
        )]
        FirewallMaySucceed {
            /// The unit, as the image keys its file.
            unit: String,
            /// The setting, as its file says it.
            setting: String,
        },

        /// A file of a bus's or of udev's that brings a network card up itself,
        /// outside any unit.
        #[error(
            "{unit:?} in the finished image runs {command:?}, which brings a network card up outside \
             any unit: nothing orders it after {RULESET}, so a card this brings up answers \
             before the ruleset is loaded, or where it failed to load, with nothing in front of it. \
             A network of the machine is a profile of the networks module, which NetworkManager \
             brings up once the firewall's unit has loaded the ruleset; take the program that brings \
             one up some other way out of the image, or run it from a unit that requires the \
             firewall's unit and starts after it"
        )]
        BringsACardUp {
            /// The file of a bus's system services, or the file of udev's
            /// rules, as the image keys it.
            unit: String,
            /// The setting that runs it, as its file says it.
            command: String,
        },

        /// An identity the build machine or its sandbox decided.
        #[error(
            "{path:?} in the finished image says who this machine is, and it was written where the \
             image was built -- so every machine built from this configuration would be that same \
             one. {remedy}"
        )]
        Identity {
            /// The path, as the image keys it.
            path: String,
            /// What to do about it, which for the file the machine writes for
            /// itself is not to point it at itself.
            remedy: &'static str,
        },

        /// A file that raises the privilege of whoever runs it.
        #[error(
            "{path:?} in the finished image {raises}, and no file of an atomos image raises a \
             privilege: whoever runs it would be more than their account (decision 0325). A \
             package's or a recipe's file is laid without it; take it out of whatever wrote it \
             -- a `files` copy, a module -- and give the program what it needs as a service, by \
             its unit"
        )]
        RaisesPrivilege {
            /// The path, as the image keys it.
            path: String,
            /// What it carries: its mode's bits, or its capabilities.
            raises: String,
        },

        /// A line or a command that sets a persistent place's state again at
        /// every start.
        #[error(
            "{file:?} in the finished image{at} sets the state of {place}, {what}, again at every \
             start: {said}. A place that outlives a start is given its state once, by what makes it \
             -- the build, Setup, the act that makes the pool, the dataset or the home -- and a \
             departure from it is said, never put right (D-20261226-1659, D-20261226-1701, \
             D-20261223-0423-2): a line of tmpfiles.d is written for a place in memory alone. Leave \
             out what brings it, or have the owner name it on the closed list \
             atomos_config::repairs::RepairDebt, with the brief that removes it",
            at = line.map_or_default(|line| format!(", at line {line},"))
        )]
        SetAgain {
            /// The `tmpfiles.d` file or the unit, absolute.
            file: String,
            /// The line's number, where it is a `tmpfiles.d` file's.
            line: Option<usize>,
            /// What it says.
            said: String,
            /// The persistent place it reaches.
            place: String,
            /// What the place is.
            what: String,
        },

        /// A `tmpfiles.d` file whose line does not read as `systemd-tmpfiles`
        /// reads it.
        #[error(
            "{file:?} in the finished image is a tmpfiles.d file systemd-tmpfiles reads at every \
             start, and its {why}: what is not read cannot be judged, so it is not taken for a line \
             that sets nothing. Mend the line, or leave out what brings it"
        )]
        UnreadTmpfiles {
            /// The file, absolute.
            file: String,
            /// The line, and why.
            why: tmpfiles::Refused,
        },

        /// A bus's service file no bus starts a service by.
        #[error(
            "{path:?} in the finished image is a bus's service file no bus can start its service \
             by: {why}. Name the service's unit (`SystemdService=<name>.service`), in a file named \
             for its name, as every packaged service of the system bus does; a person's bus starts \
             the person's instance of that unit, `<name>@<uid>.service`, a template the image lays \
             (decisions 0325 and 0228)"
        )]
        Unactivatable {
            /// The service file, as the image keys it.
            path: String,
            /// Why no bus starts it.
            why: String,
        },

        /// A person's bus's service file past the names the bus starts.
        #[error(
            "{path:?} in the finished image is a service file of a person's bus past the {} names \
             the bus starts (decision 0228, amended 2026-12-26): each a start that may be in flight \
             between the bus's two processes at once. Carry fewer services on a person's bus",
            atomos_dbus::service::MOST
        )]
        PastActivatable {
            /// The first service file past them, in the order of their names.
            path: String,
        },

        /// A unit that holds a terminal, and is none of the image's declared
        /// consoles.
        #[error(
            "{unit:?} in the finished image holds a terminal -- its input, its output or a console \
             its program opens -- and is none of what an atomos machine's consoles carry: no image \
             has a text login on any console, the serial line among them (D-20261226-1715). Leave \
             out what brings it, or, where it carries no login, declare it and what it carries in \
             atomos_config::expectations::CONSOLES"
        )]
        Undeclared {
            /// The unit, as the image keys its file.
            unit: String,
        },

        /// A declared console whose unit runs something other than declared.
        #[error(
            "{unit:?} in the finished image runs {runs:?}, where atomos_config::expectations::CONSOLES \
             declares {declared:?}: what a console carries is what its unit runs, and a unit that \
             runs another program could open a login there (D-20261226-1715). Take out what changes \
             it, or, where systemd changed it and it still carries no login, declare what it runs"
        )]
        ConsoleChanged {
            /// The unit, as the image keys its file.
            unit: String,
            /// Its `ExecStart=`'s words, once every drop-in over it is read.
            runs: Vec<String>,
            /// What is declared.
            declared: &'static [&'static str],
        },

        /// The login screen's session where it could log somebody in.
        #[error(
            "{unit:?} in the finished image is the login screen's session, which may log nobody in \
             (D-20261226-1715, the coordinator's ruling of 2026-12-27): {why}"
        )]
        GreeterLogsIn {
            /// The unit, as the image keys its file.
            unit: String,
            /// What it does that it may not.
            why: String,
        },

        /// One of systemd's own consoles every image has, not in it.
        #[error(
            "the finished image has no {unit} holding a terminal, which every image has from systemd \
             and which carries {carries}: an image without it says less on its console than \
             declared. Take it out of atomos_config::expectations::CONSOLES where systemd no longer \
             ships it"
        )]
        ConsoleMissing {
            /// The unit.
            unit: &'static str,
            /// What it carries.
            carries: &'static str,
        },

        /// A bus's policy files that do not compile.
        #[error(
            "the finished image's {bus} bus policy does not compile -- {why} -- and atomos's bus \
             compiles the same files by the same compiler as it starts, so the bus would not start \
             on any machine built from this configuration (roadmap M22.37). Change the file, or \
             leave out the module or the package that ships it"
        )]
        BusPolicy {
            /// The bus: `system` or `session`.
            bus: &'static str,
            /// Why, as the compiler says it whole: the file, its line and
            /// column where it has them, and the reason.
            why: String,
        },

        /// Two of atomos's own holders set the kernel two ways at every boot
        /// (`crate::kernel_set`, decision 0276 point 6): atomos's defect.
        #[error(
            "the finished image sets the kernel otherwise than atomos declares: {findings}. Each is \
             between two of atomos's own holders, so no configuration mends it: it is a defect of \
             atomos's, to be reported (decision 0276, roadmap M3.164)"
        )]
        KernelSetTwoWays {
            /// Every finding, said.
            findings: String,
        },

        /// A file the kernel is set by at boot holds a line its reader would
        /// not read or atomos cannot spell (`crate::kernel_set`).
        #[error(
            "{path} sets the kernel at every boot, and atomos cannot judge what it sets: {unread}. \
             What sets the kernel is read whole, or the image is not built (decision 0276, roadmap \
             M3.164)"
        )]
        KernelFileUnread {
            /// The file, absolute.
            path: String,
            /// The line, and why it is not read.
            unread: String,
        },
    }
}
