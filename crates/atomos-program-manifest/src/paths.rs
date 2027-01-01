// SPDX-License-Identifier: Apache-2.0

//! Where a program keeps what it writes: the directories its manager makes
//! and hands to it, and what its group may do with them.

/// Which of a service's directories are its own alone to enter, mode
/// `0700`, rather than everybody's to list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Alone {
    /// What is under `/run` (`RuntimeDirectoryMode=0700`): where it keeps
    /// what nobody else may list -- the keyring's.
    pub runtime: bool,
    /// What it keeps (`StateDirectoryMode=0700`): a project's service,
    /// whose kept files' names are no other service's business.
    pub state: bool,
    /// What it keeps, withheld from every other process of its account as
    /// well: systemd's private places, which it makes for a user of the
    /// moment (`DynamicUser=yes`, said beside the account named, which
    /// systemd then runs it as; systemd.exec(5)) -- its state below
    /// `/var/lib/private`, and its runtime directory where it keeps it past
    /// its run ([`Directories::runtime_preserved`]) below `/run/private`,
    /// each root's alone and `0700`, which `/var/lib/<name>` and
    /// `/run/<name>` link to, bound into the service's own mount namespace
    /// alone. No process of its account passes into them by either path:
    /// not another service of the account, not a program of a person's that
    /// runs as the service does. What it does not close is the service's
    /// own root, `/proc/<pid>/root`, which the kernel opens to a process of
    /// the same account that sees the service's in `/proc` -- the way into
    /// every place the service writes, these among them; an undumpable
    /// program would close it, and hides itself from every reader that
    /// judges it by its `/proc/<pid>` under `ProtectProc=invisible`
    /// (measurement 0588). For a program of a person's session that keeps
    /// what no other program of the person's may plant for it to read by a
    /// path: the overview's compiled shaders, in its runtime directory. Only
    /// for a named account, beside [`Self::state`] or beside [`Self::runtime`]
    /// kept past its run.
    pub withheld: bool,
}

/// Directories systemd creates and gives to the service.
///
/// The right way to give a service somewhere to write: systemd makes them with
/// the right owner and mode, they survive what they should survive, and none
/// of them needs `ProtectSystem` relaxed.
///
/// No logs directory: what a service of atomos's says is the journal's
/// (§12d). And no cache directory: what a service keeps that it can make
/// again is in its state directory, which the state model names as rebuilt
/// (decision 0094), so that one list says what of a machine outlives a start.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Directories {
    /// Under `/var/lib`, one the state model knows
    /// (`atomos_config::state::class`, decision 0094): kept on the pool where
    /// it is one of its places and the machine has one; on the writable
    /// layer, which is memory, otherwise, and gone at every start.
    pub state: Vec<String>,
    /// Whether the state directory is a service's the operator declares
    /// (`services:`), its own name: said in its unit as
    /// `X-AtomosOperatorService=<name>`, which systemd reads past and the
    /// build's audit reads -- a dataset of its own the state model names
    /// (`atomos_config::state::OPERATORS`, decision 0094).
    pub operator_service: bool,
    /// Under `/run`. Gone at reboot.
    pub runtime: Vec<String>,
    /// How long what is under `/run` outlasts a run of the service
    /// ([`Preserved`]).
    pub runtime_preserved: Preserved,
    /// Which of its directories are its own alone to enter ([`Alone`]):
    /// none, by default. Never beside a [`GroupAccess`] other than none.
    pub alone: Alone,
    /// Under `/etc`, read-only to the service.
    pub configuration: Vec<String>,
    /// What the members of its group may do with what it keeps and leaves
    /// ([`GroupAccess`]): nothing beyond the baseline, by default.
    pub group_access: GroupAccess,
}

/// How long what a service keeps under `/run` outlasts a run of it
/// (`RuntimeDirectoryPreserve=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Preserved {
    /// Not at all: removed as each run ends, systemd's default.
    #[default]
    No,
    /// Over a restart of the unit -- the watchdog's, one after a failure,
    /// `systemctl restart` -- and removed when it stops
    /// (`RuntimeDirectoryPreserve=restart`): for a service whose last
    /// moment a restart takes up, so that it says nothing again -- the
    /// health watch's (roadmap M7.16). A user of the moment may keep it so:
    /// systemd removes it when the unit stops, so that nothing of it is
    /// left to whoever is given the uid next, and hands it to the uid the
    /// restarted run is given (§12b).
    Restart,
    /// Until the machine stops (`RuntimeDirectoryPreserve=yes`): for a
    /// oneshot whose last word another program reads after it ended -- the
    /// firewall's sets' metrics --, and for what a service keeps for its
    /// later starts in a boot: the overview's compiled shaders, withheld
    /// ([`Alone::withheld`]). Never for a user of the moment, whose
    /// files would be left to whoever is given its uid next (§12b).
    Yes,
}

/// What the members of a service's group may do with its directories and
/// files, beyond the baseline's nothing: a positive act, as a group is, and
/// one of a closed list. Never for a user of the moment, whose group is its
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GroupAccess {
    /// Nothing: the baseline's `UMask=0077`, and systemd's own modes.
    #[default]
    None,
    /// Read what it writes: its state and runtime directories its group's
    /// to enter (`StateDirectoryMode=0750`, `RuntimeDirectoryMode=0750`)
    /// and every file it makes its group's to read (`UMask=0027`, in place
    /// of the baseline's `0077`). For a service whose files another reads
    /// as a member of its group -- Kea's leases, which the names of the
    /// leases and the clients the ingress program knows are read from.
    Read,
    /// Make and remove files under `/run` too
    /// (`RuntimeDirectoryMode=0770`), and nobody else may look: where it
    /// leaves requests that services of other accounts take away, each of
    /// which is in its group (the unit writer's `Watch`).
    RuntimeRequests,
    /// Connect to a socket it serves under `/run`: its runtime directory its
    /// group's to enter (`RuntimeDirectoryMode=0750`), every file it makes
    /// still its own alone (`UMask=0077`), and the socket made its group's
    /// to write -- which `connect(2)` asks -- by the program itself. For a
    /// service whose clients run as other accounts, in its group: a kiosk's
    /// compositor, and the program it shows; Unbound, and the names of the
    /// leases and the threat feeds' loader, which drive it.
    Connect,
}

/// A path of the machine's `/run` a program with a `/run` of its own is
/// shown ([`crate::ProgramManifest::own_run`]): bound where it is,
/// read-only or to write.
///
/// Never `/run/systemd` or anything in it but the password agents'
/// directory ([`PASSWORD_QUESTIONS`]) and, to read, the image's signed PCR
/// policy ([`PCR_POLICY`]), logind's records ([`SESSION_RECORDS`]) and the
/// user database's multiplexer ([`USER_DATABASE`]) -- and, by the unit
/// module alone, the measuring service ([`PCR_EXTENSION`]) and journald's
/// Varlink service ([`JOURNAL_CONTROL`]) --, and never the bus's directory:
/// what of them a program reaches is the unit module's to show, by the
/// program's kind and case (the unit module refuses any other). The
/// manager's own sockets -- `/run/systemd/private`, its Varlink services --
/// take a process of root's for an administrator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// The path, under `/run`.
    pub path: String,
    /// Whether the program cannot start without it: a path another service
    /// makes, which may not be there yet, is left out where it is not
    /// (systemd's `-`). The bind is made once, as the program starts, and a
    /// path left out then stays out for the program's life, made later or
    /// not: so a path is left out only where its caller says why it may be
    /// missing and what the program does without it, never one the program
    /// waits for (decision 0327 as amended 2026-12-28).
    pub needed: bool,
    /// Whether it writes there (`BindPaths=`) rather than reads
    /// (`BindReadOnlyPaths=`): a directory it leaves what another reads in.
    /// A socket is reached either way.
    pub writable: bool,
}

impl Shown {
    /// `path`, read-only, left out where it is not there.
    #[must_use]
    pub fn read(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            needed: false,
            writable: false,
        }
    }

    /// `path`, to write, left out where it is not there.
    #[must_use]
    pub fn written(path: &str) -> Self {
        Self {
            writable: true,
            ..Self::read(path)
        }
    }
}

/// Where systemd's password agents read a question for a passphrase, and
/// what asks one writes it (`systemd-ask-password(1)`): the one directory
/// of `/run/systemd` a caller may show a program with a `/run` of its own.
pub const PASSWORD_QUESTIONS: &str = "/run/systemd/ask-password";

/// Where `atomos-init` hands systemd the image's signed PCR policy
/// (decision 0065): the public key a secret is sealed to and the signature
/// of PCR 11 that opens it -- two files, no socket, which a caller may show
/// a program with a `/run` of its own to read, as the keyring opens the
/// vault's seal by them itself (decision 0258 as amended 2026-12-23).
pub const PCR_POLICY: [&str; 2] = [
    "/run/systemd/tpm2-pcr-public-key.pem",
    "/run/systemd/tpm2-pcr-signature.json",
];

/// `systemd-pcrextend`'s Varlink service (`systemd-pcrextend.socket`,
/// systemd 257): it extends the PCR it is sent by the text it is sent, and
/// appends the measurement to systemd's record of its measurements
/// (`/run/log/systemd/tpm2-measure.log`), for root alone -- the socket is
/// root's, `0600`, and the service answers no other
/// (`SD_VARLINK_SERVER_ROOT_ONLY`). A socket unit's service, never the
/// manager's: it starts nothing. Shown by the unit module, never by a
/// caller, to the one case of root's that asks for a measurement
/// (`Root::asks_for_a_measurement`), the barrier before the pools (decision
/// 0065 as amended 2026-12-29).
pub const PCR_EXTENSION: &str = "/run/systemd/io.systemd.PCRExtend";

/// journald's Varlink service (systemd 257, `io.systemd.Journal`): it
/// flushes the journal from memory to `/var/log/journal`, synchronises, and
/// leaves `/var` for memory (`journalctl --flush`, `--sync`,
/// `--smart-relinquish-var`), for root alone -- the socket is root's, and
/// the service answers no other. journald's own, never the manager's: it
/// starts nothing, and reads no entry out. Shown by the unit module, never
/// by a caller, to the one case of root's that asks journald
/// (`Root::asks_journald`), what has the journal written to the pool again
/// once its mount is back (ESC-57).
pub const JOURNAL_CONTROL: &str = "/run/systemd/journal/io.systemd.journal";

/// logind's records of the sessions and of the users
/// (`/run/systemd/sessions/<id>`, `/run/systemd/users/<uid>`): files, no
/// socket, which a caller may show a program with a `/run` of its own to
/// read -- each directory itself, nothing above it -- where it judges who
/// is in front of the machine by them, as the power service does
/// (decision 0327's table). systemd's own `tmpfiles.d` makes both at every
/// boot, before any service of the machine's starts.
pub const SESSION_RECORDS: [&str; 2] = ["/run/systemd/sessions", "/run/systemd/users"];

/// The manager's notify socket (`sd_notify(3)`), which the unit module
/// shows a program that tells its manager it is ready
/// ([`crate::Kind::tells_its_manager`]) with a `/run` of its own: what
/// arrives there is said of the sender's own unit alone.
pub const NOTIFY_SOCKET: &str = "/run/systemd/notify";

/// The system bus's directory, which the unit module shows a case of
/// root's that reaches the manager over it (`Root::acts_on_the_manager`):
/// the directory rather than its socket, which a restarted bus makes anew,
/// and one the unit cannot start without -- a bind is made once, as the
/// unit starts, and a directory left out then would never be there for it,
/// made later or not (decision 0327 as amended 2026-12-28).
pub const BUS_DIRECTORY: &str = "/run/dbus";

/// systemd's user database's multiplexer's socket (decision 0317): what a
/// program with a `/run` of its own that asks the database for an account
/// is shown, read-only, and nothing else of the database's directory
/// (0317 point 7) -- where the manager's own `io.systemd.DynamicUser` is
/// too, which no caller shows (decision 0327). The socket rather than the
/// directory: `systemd-userdbd.socket` makes it once, early in every boot,
/// and never anew.
pub const USER_DATABASE: &str = "/run/systemd/userdb/io.systemd.Multiplexer";

/// How a program sees `/dev` ([`crate::ProgramManifest::dev`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevSeen {
    /// As its devices allow: the machine's, or a private one
    /// ([`crate::ProgramManifest::private_devices`]), each node opened as
    /// the device policy allows.
    AsItsDevicesAllow,
    /// Read-only, bound so (`BindReadOnlyPaths=/dev`): no link udev made is
    /// replaced, and a device node opens as the device policy allows. Not
    /// `ReadOnlyPaths=/dev`, which the API filesystems' own mounts leave
    /// writable (measured on systemd 257, 2026-12-14).
    ReadOnly,
}
