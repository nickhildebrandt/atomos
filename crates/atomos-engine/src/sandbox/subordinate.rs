// SPDX-License-Identifier: Apache-2.0

//! The range of subordinate ids the package path's sandbox maps, and
//! whether this machine can map it: dpkg's, in the images' package path
//! until the exit's stage B5 (roadmap M24.29) and in the Debian
//! environments atomos's bootstrapper lays for good (decision 0055 as
//! amended 2026-12-24); a recipe maps the builder's own id
//! ([`super::own`]).
//!
//! Decision 0055 and §15's fourth exception: the sandbox's user namespace
//! maps the person building to root and a range of ids given to them to
//! every other id an image can have, through the set-user-ID `newuidmap`
//! and `newgidmap`. So dpkg and the maintainer scripts meet real ids, and
//! the kernel answers for them. What that needs is asked here, before
//! anything is written out: the two programs where the distribution
//! installs them, and a process the kernel lets them work for -- one
//! without `no_new_privs`, under which a set-user-ID program runs without
//! its privilege ([`ready`]).
//!
//! The range is the two programs' to grant (build-host #9, M15.54), and
//! atomos chooses the one they grant, read where they read it (M15.115):
//! the source `/etc/nsswitch.conf` names for `subid:` -- `/etc/subuid` and
//! `/etc/subgid`, or SSSD, which serves a directory's accounts and
//! FreeIPA's ranges -- read by `atomos_accounts::subid` and asked by
//! `atomos_accounts::sssd` as shadow and `libsubid_sss.so` read and ask
//! ([`ranges`]). Where no range of [`MAPPED`] ids is given, the
//! conventional one from [`CONVENTIONAL`] is asked for, and where the
//! programs refuse it, what atomos read is said with their verdict
//! ([`Unlisted`]), naming both ways to a range: a line of the files, or a
//! directory's range through `subid:`.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Instant;

use atomos_accounts::sssd::{self, Command};
use atomos_accounts::subid::{self, Owner, SUBGID, SUBUID, Source};
use atomos_cryptography::tls::Uninterrupted;
use atomos_syscall::net::SocketAddrUnix;
use atomos_syscall_process::Errno;

/// The program that writes the user ids of another process's namespace, at
/// the place Debian, Ubuntu and Fedora install it: never looked for along
/// `PATH` (§15's fourth exception).
pub(super) const NEWUIDMAP: &str = "/usr/bin/newuidmap";

/// The same for the group ids.
pub(super) const NEWGIDMAP: &str = "/usr/bin/newgidmap";

/// How many ids the namespace maps besides root: 1 to 65,535, every id a
/// Debian package or an account of an image has -- `nobody`'s 65,534
/// included.
pub(super) const MAPPED: u32 = 65_535;

/// Where the range asked for starts where no source gives this user one:
/// the start Debian's `useradd` gives the first user's range
/// (`SUB_UID_MIN` of login.defs(5)).
pub(super) const CONVENTIONAL: u32 = 100_000;

/// The ways to give a user a range, both named wherever none is found:
/// what a machine's administrator does for a local account, and what a
/// directory's does for its accounts (the manual's range plan,
/// `docs/building.md`).
const BOTH_WAYS: &str = "Give the user a range of 65536 one of two ways. A local account: as \
                         root, `usermod --add-subuids 100000-165535 --add-subgids 100000-165535 \
                         <user>`, with a start no other user's range covers. An account from a \
                         directory (SSSD, LDAP, FreeIPA): its range through /etc/nsswitch.conf's \
                         `subid:` source -- in FreeIPA `ipa subid-generate --owner <user>`, with \
                         `subid: sss` in /etc/nsswitch.conf -- or, where the directory serves \
                         none, a line in /etc/subuid and /etc/subgid above the directory's \
                         highest uidNumber";

atomos_error::error! {
    /// Why this machine cannot map the sandbox's ids, each with the way to make
    /// it able to.
    #[derive(Debug)]
    pub enum Unready {
        /// `no_new_privs` is set: the set-user-ID helpers run without their
        /// privilege, and the kernel refuses what they write.
        #[error(
            "no_new_privs is set on this process, and under it the set-user-ID {NEWUIDMAP} and \
             {NEWGIDMAP} cannot map the sandbox's subordinate ids (decision 0055). A step that \
             installs packages runs in that sandbox, so a build here finishes only where every \
             such step is in the cache. Build from a process without no_new_privs -- a login \
             shell, a systemd service, a container or CI job run without `no-new-privileges` -- \
             or on a machine whose cache already holds the steps"
        )]
        NoNewPrivileges,

        /// One of the two helpers is not where the distribution installs it.
        #[error(
            "{program} is not installed, and it maps the sandbox's subordinate ids (§15's fourth \
             exception). Debian and Ubuntu have it in the `uidmap` package, Fedora in \
             `shadow-utils`"
        )]
        Missing {
            /// Which, by its path.
            program: &'static str,
        },
    }
}

atomos_error::error! {
    /// What atomos read of this user's ranges where it found none the sandbox
    /// can take, or where what it read may not be what the programs read: said
    /// beside their verdict where they refuse the range asked for, and the two
    /// ways to a range after them ([`Range::said`]).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum Unlisted {
        /// The files give this user no line of one kind.
        #[error(
            "{file} gives this user no range of ids, and the sandbox maps {MAPPED} besides the user's own"
        )]
        NoRange {
            /// The file, `/etc/subuid` or `/etc/subgid`.
            file: &'static str,
        },

        /// The files give this user no range of one kind that the programs map
        /// [`MAPPED`] ids from.
        #[error(
            "{file} gives this user {count} ids from {first} at most, and the sandbox maps \
             {MAPPED}: every id a Debian package or an account can give a file"
        )]
        TooFew {
            /// The file, `/etc/subuid` or `/etc/subgid`.
            file: &'static str,
            /// Where the user's largest range starts.
            first: u64,
            /// How many ids it has.
            count: u64,
        },

        /// The files give this user [`MAPPED`] ids, and the sandbox maps none
        /// of them: the range holds root's id 0 or the user's own id, which is
        /// root inside, or ends past the 32 bits of an id.
        #[error(
            "{file} gives this user {count} ids from {first}, and the sandbox maps none of them: a \
             range it maps holds neither root's id 0 nor the user's own id {own}, which is root \
             inside, and ends within the 32 bits of an id"
        )]
        Unmappable {
            /// The file, `/etc/subuid` or `/etc/subgid`.
            file: &'static str,
            /// Where the first such range starts.
            first: u64,
            /// How many ids its line gives.
            count: u64,
            /// The user's own id of the kind.
            own: u32,
        },

        /// SSSD, the source `/etc/nsswitch.conf` names, gives this user no
        /// range of one kind the sandbox maps: the range asked for was chosen
        /// from the files, which the programs read where `libsubid_sss.so` is
        /// not installed.
        #[error(
            "SSSD, the subid source /etc/nsswitch.conf names (`subid: sss`), gives {user} {given}, \
             and none the sandbox maps: {MAPPED} ids in one range, holding neither root's id 0 nor \
             the user's own. Where libsubid_sss.so is installed, newuidmap and newgidmap ask SSSD \
             alone and read neither {SUBUID} nor {SUBGID}; where it is not, they read those \
             files, and the range asked for was chosen from them",
            given = largest.map_or_else(
                || "no range of ids".to_owned(),
                |largest| format!("{} ids from {} as its largest range", largest.count, largest.first)
            )
        )]
        Directory {
            /// The user, by the name SSSD was asked by.
            user: String,
            /// Their largest range of this kind, where SSSD gives one.
            largest: Option<sssd::Range>,
        },

        /// `/etc/nsswitch.conf` names SSSD, and it gave no answer atomos can
        /// use -- none, an error, or one in a form atomos does not know: the
        /// range was chosen from the files, which the programs read where
        /// `libsubid_sss.so` is not installed.
        #[error(
            "/etc/nsswitch.conf names `subid: sss`, and SSSD gave no answer atomos can use \
             ({why}). newuidmap \
             and newgidmap ask SSSD alone where libsubid_sss.so is installed, and read {SUBUID} \
             and {SUBGID} where it is not; the range asked for was chosen from those files"
        )]
        Unreached {
            /// What the conversation ended on.
            why: String,
        },

        /// Neither `/etc/passwd` nor SSSD names the user: the files were read
        /// for lines naming their id.
        #[error(
            "neither /etc/passwd nor SSSD names the user id {uid} ({why}), and newuidmap and \
             newgidmap map ids only for a user with a name; the range was looked for by the id \
             alone"
        )]
        Unnamed {
            /// The user id.
            uid: u32,
            /// What SSSD said.
            why: String,
        },

        /// `/etc/nsswitch.conf` names a source other than SSSD, whose library
        /// atomos does not ask: the range was chosen from the files, which the
        /// programs read where that library is not installed.
        #[error(
            "/etc/nsswitch.conf names the subid source `{shown}`, which newuidmap and newgidmap ask \
             through libsubid_{shown}.so instead of {SUBUID} and {SUBGID} where that library is \
             installed, and read those files where it is not; atomos asks SSSD's `sss` alone, so \
             the range asked for was chosen from the files",
            shown = name.escape_debug()
        )]
        Unasked {
            /// The source's name.
            name: String,
        },
    }
}

/// One kind of id's mapping: the person building's own id, which is root
/// inside, and where the range that is everybody else starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Range {
    own: u32,
    first: u32,
    /// What atomos read, where the range may not be one the programs grant.
    said: Vec<Unlisted>,
}

impl Range {
    /// The mapping as `newuidmap` and `newgidmap` take it, after the process:
    /// inside, outside and how many, twice. Root inside is the person
    /// building, so that every file the image gives root is theirs on the
    /// build machine and the build reads the result back; every other id is
    /// one of the range set aside for them.
    #[must_use]
    pub(super) fn arguments(&self) -> [String; 6] {
        [
            "0".to_owned(),
            self.own.to_string(),
            "1".to_owned(),
            "1".to_owned(),
            self.first.to_string(),
            MAPPED.to_string(),
        ]
    }

    /// What atomos read, where the range may not be one the programs
    /// grant, as said beside their verdict: each, and then both ways to a
    /// range; nothing where atomos read a range they grant.
    #[must_use]
    pub(super) fn said(&self) -> String {
        if self.said.is_empty() {
            return String::new();
        }
        self.said
            .iter()
            .map(ToString::to_string)
            .chain([BOTH_WAYS.to_owned()])
            .flat_map(|said| [". ".to_owned(), said])
            .collect()
    }

    /// What atomos read, each on its own.
    #[cfg(test)]
    fn unlisted(&self) -> &[Unlisted] {
        &self.said
    }

    /// The conventional range, with what was read.
    fn conventional(own: u32, said: Vec<Unlisted>) -> Self {
        Self {
            own,
            first: CONVENTIONAL,
            said,
        }
    }
}

/// Both mappings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Ranges {
    uid: Range,
    gid: Range,
}

impl Ranges {
    /// The user ids'.
    #[must_use]
    pub(super) fn uid(&self) -> &Range {
        &self.uid
    }

    /// The group ids'.
    #[must_use]
    pub(super) fn gid(&self) -> &Range {
        &self.gid
    }
}

/// Whether this process can map the sandbox's ids.
///
/// Asked of the calling thread, since `no_new_privs` is a thread's: a build
/// starts its sandbox from the thread that asks.
///
/// # Errors
///
/// [`Unready`], naming what is missing and how to get it.
pub(super) fn ready() -> Result<(), Unready> {
    judged(
        atomos_syscall::thread::no_new_privs().unwrap_or(false),
        |program| Path::new(program).is_file(),
    )
}

/// [`ready`], from what the machine said: whether `no_new_privs` is set,
/// and whether a program is installed.
fn judged(no_new_privs: bool, installed: impl Fn(&str) -> bool) -> Result<(), Unready> {
    if no_new_privs {
        return Err(Unready::NoNewPrivileges);
    }
    if let Some(program) = [NEWUIDMAP, NEWGIDMAP]
        .into_iter()
        .find(|program| !installed(program))
    {
        return Err(Unready::Missing { program });
    }
    Ok(())
}

/// The ranges this machine gives the person building, read and asked where
/// `newuidmap` and `newgidmap` read and ask them.
pub(super) fn ranges() -> Ranges {
    let read = |path: &str| {
        std::fs::read(path)
            .ok()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    };
    let [nsswitch, for_users, for_groups, passwd] = [
        subid::NSSWITCH,
        SUBUID,
        SUBGID,
        atomos_accounts::Database::Passwd.path(),
    ]
    .map(read);
    chosen(
        &Machine {
            nsswitch: nsswitch.as_deref(),
            for_users: for_users.as_deref(),
            for_groups: for_groups.as_deref(),
            passwd: passwd.as_deref(),
            uid: atomos_syscall::process::getuid().as_raw(),
            gid: atomos_syscall::process::getgid().as_raw(),
        },
        &mut Sssd {
            socket: Path::new(sssd::SOCKET),
            deadline: Instant::now() + sssd::PATIENCE,
        },
    )
}

/// What the machine says of its ranges: the four files' contents, where
/// they could be read, and who is building.
#[derive(Debug, Clone, Copy)]
struct Machine<'text> {
    nsswitch: Option<&'text str>,
    /// `/etc/subuid`'s.
    for_users: Option<&'text str>,
    /// `/etc/subgid`'s.
    for_groups: Option<&'text str>,
    passwd: Option<&'text str>,
    uid: u32,
    gid: u32,
}

/// The two questions SSSD is asked.
trait Directory {
    /// The name of the user `uid`, none where SSSD knows no such user.
    fn name(&mut self, uid: u32) -> Result<Option<String>, Unreached>;

    /// The ranges of the user `name`.
    fn ranges(&mut self, name: &str) -> Result<sssd::Ranges, Unreached>;
}

/// The accounts of `/etc/passwd`, both ways, as the C library's
/// `getpwuid(3)` and `getpwnam(3)` find them there: the first entry of an
/// id or a name.
struct Accounts<'text> {
    by_id: BTreeMap<u32, &'text str>,
    by_name: BTreeMap<&'text str, u32>,
}

impl<'text> Accounts<'text> {
    /// The accounts of `passwd`, passwd(5)'s text.
    fn read(passwd: &'text str) -> Self {
        let mut accounts = Self {
            by_id: BTreeMap::new(),
            by_name: BTreeMap::new(),
        };
        for entry in atomos_accounts::passwd::entries(passwd) {
            accounts.by_id.entry(entry.uid).or_insert(entry.name);
            accounts.by_name.entry(entry.name).or_insert(entry.uid);
        }
        accounts
    }

    /// The name of the user `uid`.
    fn name(&self, uid: u32) -> Option<&'text str> {
        self.by_id.get(&uid).copied()
    }

    /// The user id of the name `name`.
    fn uid(&self, name: &str) -> Option<u32> {
        self.by_name.get(name).copied()
    }
}

/// The ranges `machine` gives, as `newuidmap` and `newgidmap` find them:
/// the user named by `/etc/passwd`, or else by SSSD through `directory`,
/// as `getpwuid(3)` names a directory's account; then the source
/// `/etc/nsswitch.conf` names. SSSD is asked for the ranges where that is
/// `sss`; the files are read where it is no other, and where a library
/// would be asked that atomos cannot ask or that gives nothing the sandbox
/// maps -- with that said, since the programs read the files only where
/// the library is not installed.
fn chosen(machine: &Machine<'_>, directory: &mut dyn Directory) -> Ranges {
    let accounts = Accounts::read(machine.passwd.unwrap_or_default());
    let mut said = Vec::new();
    let name = accounts.name(machine.uid).map(str::to_owned).or_else(|| {
        let why = match directory.name(machine.uid) {
            Ok(Some(name)) => return Some(name),
            Ok(None) => "SSSD knows no such user".to_owned(),
            Err(unreached) => atomos_error::said(&unreached),
        };
        said.push(Unlisted::Unnamed {
            uid: machine.uid,
            why,
        });
        None
    });
    let owner = Owner {
        name: name.as_deref(),
        uid: machine.uid,
    };
    let uid_of = |name: &str| accounts.uid(name);
    let files = |own, file, contents: Option<&str>, mut said: Vec<Unlisted>| match from_file(
        own,
        file,
        contents.unwrap_or_default(),
        owner,
        &uid_of,
    ) {
        Ok(first) => Range { own, first, said },
        Err(unlisted) => {
            said.push(unlisted);
            Range::conventional(own, said)
        }
    };
    let asked = match (
        subid::source(machine.nsswitch.unwrap_or_default()),
        owner.name,
    ) {
        (Source::Module("sss"), Some(user)) => match directory.ranges(user) {
            Ok(ranges) => Some((user, ranges)),
            Err(unreached) => {
                said.push(Unlisted::Unreached {
                    why: atomos_error::said(&unreached),
                });
                None
            }
        },
        (Source::Module("sss"), None) | (Source::Files(_), _) => None,
        (Source::Module(other), _) => {
            said.push(Unlisted::Unasked {
                name: other.to_owned(),
            });
            None
        }
    };
    let range = |own, file, contents, kind: fn(&sssd::Ranges) -> &[sssd::Range]| {
        let mut said = said.clone();
        if let Some((user, ranges)) = &asked {
            match from_directory(own, user, kind(ranges)) {
                Ok(first) => return Range { own, first, said },
                Err(unlisted) => said.push(unlisted),
            }
        }
        files(own, file, contents, said)
    };
    Ranges {
        uid: range(machine.uid, SUBUID, machine.for_users, |ranges| {
            ranges.uid.as_slice()
        }),
        gid: range(machine.gid, SUBGID, machine.for_groups, |ranges| {
            ranges.gid.as_slice()
        }),
    }
}

/// Where a range of [`MAPPED`] ids from `first` starts, where the sandbox
/// maps it beside the user's `own` id: within the 32 bits of an id, and
/// holding neither root's id 0 nor `own`, which is root inside -- the
/// kernel refuses a map whose ranges outside overlap.
fn mappable(first: u64, own: u32) -> Option<u32> {
    let first = u32::try_from(first).ok()?;
    let end = first.checked_add(MAPPED)?;
    (first > 0 && !(first..end).contains(&own)).then_some(first)
}

/// The first of SSSD's ranges the sandbox maps, as `libsubid_sss.so`'s
/// `shadow_subid_has_range` grants one: within one range, never across
/// two; or what SSSD gives `user` instead.
fn from_directory(own: u32, user: &str, ranges: &[sssd::Range]) -> Result<u32, Unlisted> {
    ranges
        .iter()
        .filter(|range| range.count >= MAPPED)
        .find_map(|range| mappable(u64::from(range.first), own))
        .ok_or_else(|| Unlisted::Directory {
            user: user.to_owned(),
            largest: ranges.iter().max_by_key(|range| range.count).copied(),
        })
}

/// Where the range one of the two files gives `owner` starts: the first of
/// their ranges from whose start the programs grant [`MAPPED`] ids -- one
/// line, or lines that run on ([`subid::Ranges::grants`]) -- and the
/// sandbox maps them ([`mappable`]); or what the file gives instead.
fn from_file(
    own: u32,
    file: &'static str,
    contents: &str,
    owner: Owner<'_>,
    uid_of: &dyn Fn(&str) -> Option<u32>,
) -> Result<u32, Unlisted> {
    let ranges = subid::Ranges::read(contents);
    let mut unmappable = None;
    for range in ranges.owned(owner, uid_of) {
        if !ranges.grants(owner, uid_of, range.first, u64::from(MAPPED)) {
            continue;
        }
        if let Some(first) = mappable(range.first, own) {
            return Ok(first);
        }
        unmappable.get_or_insert(Unlisted::Unmappable {
            file,
            first: range.first,
            count: range.count,
            own,
        });
    }
    Err(unmappable.unwrap_or_else(|| {
        ranges
            .owned(owner, uid_of)
            .max_by_key(|range| range.count)
            .map_or(Unlisted::NoRange { file }, |largest| Unlisted::TooFew {
                file,
                first: largest.first,
                count: largest.count,
            })
    }))
}

atomos_error::error! {
    /// Why SSSD gave no answer.
    #[derive(Debug)]
    enum Unreached {
        /// Its socket could not be connected to.
        #[error("SSSD's socket {} could not be connected to", socket.display())]
        Connect {
            /// The socket.
            socket: PathBuf,
            /// What the system said.
            #[source]
            source: Errno,
        },
        /// A request could not be sent, or its reply not read whole.
        #[error("the exchange of {command:?} with SSSD broke off")]
        Exchange {
            /// What was asked.
            command: Command,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// The responder answered with an error.
        #[error("SSSD's responder answered {command:?} with an error")]
        Refused {
            /// What was asked.
            command: Command,
            /// The error, errno(3)'s.
            #[source]
            errno: Errno,
        },
        /// The responder's answer is none to go by.
        #[error("SSSD's answer could not be read")]
        Answer(#[source] sssd::Error),
    }
}

/// SSSD's NSS responder at its socket, every question to it answered
/// before one deadline: SSSD's own client's patience
/// ([`sssd::PATIENCE`]), the one `newuidmap` has, across the name and the
/// ranges a directory's user costs.
struct Sssd<'socket> {
    socket: &'socket Path,
    deadline: Instant,
}

impl Directory for Sssd<'_> {
    fn name(&mut self, uid: u32) -> Result<Option<String>, Unreached> {
        let body = conversation(
            self.socket,
            self.deadline,
            Command::PasswdByUid,
            &sssd::passwd_by_uid(uid),
        )?;
        sssd::name(&body).map_err(Unreached::Answer)
    }

    fn ranges(&mut self, name: &str) -> Result<sssd::Ranges, Unreached> {
        let request = sssd::subid_ranges(name).map_err(Unreached::Answer)?;
        let body = conversation(self.socket, self.deadline, Command::SubidRanges, &request)?;
        sssd::ranges(&body).map_err(Unreached::Answer)
    }
}

/// One question to SSSD at `socket`, in a conversation of its own as
/// `libsubid_sss.so` opens one: the version agreed, then `request` sent and
/// the body of its reply read -- the whole, the connection included,
/// before `deadline`. What is waited for is said first, since a build
/// waits on it in silence otherwise.
fn conversation(
    socket: &Path,
    deadline: Instant,
    command: Command,
    request: &[u8],
) -> Result<Vec<u8>, Unreached> {
    atomos_journal::event!(
        Info,
        &atomos_journal::message::build::SSSD_ASKED,
        "asking SSSD at {}, for {command:?}, as newuidmap does, waiting {} s at most",
        socket.display(),
        deadline.saturating_duration_since(Instant::now()).as_secs()
    );
    let stream = connected(socket, deadline).map_err(|source| Unreached::Connect {
        socket: socket.to_owned(),
        source,
    })?;
    let mut stream = Uninterrupted::new(stream, sssd::PATIENCE);
    stream.set_deadline(Some(deadline));
    let version = exchange(&mut stream, Command::Version, &sssd::version())?;
    sssd::agreed(&version).map_err(Unreached::Answer)?;
    exchange(&mut stream, command, request)
}

/// A stream connected to `socket` before `deadline`, by atomos-syscall's
/// connect bounded by the socket's send timeout -- which bounds the wait
/// while the responder's queue of connections is full -- and handed out
/// with the timeout taken off again
/// (`atomos_syscall::net::sockopt::connect_unix_stream_within`): what is
/// read and written goes through `Uninterrupted`. `ETIMEDOUT` where the
/// deadline passes.
fn connected(socket: &Path, deadline: Instant) -> Result<UnixStream, Errno> {
    let address = SocketAddrUnix::new(socket)?;
    atomos_syscall::net::sockopt::connect_unix_stream_within(
        &address,
        deadline.saturating_duration_since(Instant::now()),
    )
}

/// `request` written to `stream`, and the body of the reply to `command`
/// read back.
fn exchange(
    stream: &mut (impl Read + Write),
    command: Command,
    request: &[u8],
) -> Result<Vec<u8>, Unreached> {
    let broke = |source| Unreached::Exchange { command, source };
    stream.write_all(request).map_err(broke)?;
    let mut header = [0; sssd::HEADER];
    stream.read_exact(&mut header).map_err(broke)?;
    let length = sssd::body_length(header, command).map_err(|error| match error {
        // A status that is no error number is no answer to go by.
        sssd::Error::Status(status) => match i32::try_from(status).ok().and_then(Errno::new) {
            Some(errno) => Unreached::Refused { command, errno },
            None => Unreached::Answer(sssd::Error::Status(status)),
        },
        error => Unreached::Answer(error),
    })?;
    let mut body = vec![0; length];
    stream.read_exact(&mut body).map_err(broke)?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::time::{Duration, Instant};

    use atomos_accounts::sssd::{self, Command};
    use atomos_journal::message::build::SSSD_ASKED;
    use atomos_serving::accepting::{Accepted, Accepting, Polled};
    use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType};
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Accounts, CONVENTIONAL, Directory, MAPPED, Machine, NEWGIDMAP, NEWUIDMAP, Ranges, Unlisted,
        Unreached, Unready, chosen, connected, conversation, exchange, judged,
    };

    /// SSSD as a test plays it: the name it gives, the ranges, or that it
    /// could not be reached; and what it was asked.
    #[derive(Default)]
    struct Played {
        name: Option<String>,
        ranges: sssd::Ranges,
        unreached: bool,
        asked: Vec<String>,
    }

    impl Directory for Played {
        fn name(&mut self, uid: u32) -> Result<Option<String>, Unreached> {
            self.asked.push(format!("name {uid}"));
            if self.unreached {
                return Err(nowhere());
            }
            Ok(self.name.clone())
        }

        fn ranges(&mut self, name: &str) -> Result<sssd::Ranges, Unreached> {
            self.asked.push(format!("ranges {name}"));
            if self.unreached {
                return Err(nowhere());
            }
            Ok(self.ranges.clone())
        }
    }

    /// SSSD's socket not there, as a machine without SSSD answers.
    fn nowhere() -> Unreached {
        Unreached::Connect {
            socket: "/var/lib/sss/pipes/nss".into(),
            source: Errno::NOENT,
        }
    }

    const PASSWD: &str = "root:x:0:0::/root:/bin/sh\nbuilder:x:1000:1000::/home/b:/bin/sh\n";

    fn machine<'text>(
        nsswitch: Option<&'text str>,
        for_users: Option<&'text str>,
        for_groups: Option<&'text str>,
    ) -> Machine<'text> {
        Machine {
            nsswitch,
            for_users,
            for_groups,
            passwd: Some(PASSWD),
            uid: 1000,
            gid: 1001,
        }
    }

    /// Where each range starts.
    fn firsts(ranges: &Ranges) -> [String; 2] {
        [
            ranges.uid().arguments()[4].clone(),
            ranges.gid().arguments()[4].clone(),
        ]
    }

    /// That a range's refusal text names both ways to a range, once: a
    /// local line by `usermod`, and a directory's range through `subid:`.
    fn both(range: &super::Range) {
        let text = range.said();
        assert_eq!(text.matches("usermod --add-subuids").count(), 1, "{text}");
        assert!(text.contains("ipa subid-generate --owner"), "{text}");
        assert!(text.contains("highest uidNumber"), "{text}");
    }

    fn freeipa(first: u32, count: u32) -> sssd::Ranges {
        let range = sssd::Range { first, count };
        sssd::Ranges {
            uid: vec![range],
            gid: vec![range],
        }
    }

    /// Verifies: REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// The range asked for is one the source `newuidmap` reads grants
    /// (M15.115). Partitioned over the source -- a local line, nsswitch's
    /// `sss`, another module, none -- and over who names the user. Against
    /// shadow 4.17.5's resolution order (`lib/nss.c`: one source, the files
    /// where none other is named or its library does not load;
    /// `get_my_pwent` naming the user through every NSS source) and
    /// `libsubid_sss.so`'s `shadow_subid_has_range`.
    #[test]
    fn the_range_is_read_from_the_one_source_nsswitch_names() {
        // A local line, by name and by number, with no subid line.
        let mut sssd = Played::default();
        let local = chosen(
            &machine(
                None,
                Some("other:200000:65536\nbuilder:100000:65536\n"),
                Some("1000:300000:70000\n"),
            ),
            &mut sssd,
        );
        assert_eq!(
            local.uid().arguments(),
            ["0", "1000", "1", "1", "100000", "65535"]
        );
        assert_eq!(
            local.gid().arguments(),
            ["0", "1001", "1", "1", "300000", "65535"]
        );
        assert_eq!(local.uid().said(), "");
        assert_eq!(sssd.asked, [] as [String; 0], "a local user asks nobody");

        // nsswitch names SSSD: its range, the files not read.
        let mut sssd = Played {
            ranges: freeipa(2_147_483_648, 65_536),
            ..Played::default()
        };
        let directory = chosen(
            &machine(
                Some("passwd: files sss\nsubid: sss\n"),
                Some("builder:100000:65536\n"),
                None,
            ),
            &mut sssd,
        );
        assert_eq!(firsts(&directory), ["2147483648", "2147483648"]);
        assert_eq!(directory.gid().said(), "");
        assert_eq!(sssd.asked, ["ranges builder"]);

        // A directory's user has no line in /etc/passwd: SSSD names them,
        // and its range or their line of the files is theirs.
        for (nsswitch, first) in [("subid: sss\n", "2147549184"), ("", "600000")] {
            let mut sssd = Played {
                name: Some("ada@example.org".to_owned()),
                ranges: freeipa(2_147_549_184, 65_536),
                ..Played::default()
            };
            let mut nameless = machine(
                Some(nsswitch),
                Some("ada@example.org:600000:65536\n"),
                Some("1234567:600000:65536\n"),
            );
            nameless.uid = 1_234_567;
            let ranges = chosen(&nameless, &mut sssd);
            assert_eq!(ranges.uid().arguments()[1], "1234567");
            assert_eq!(firsts(&ranges), [first, first], "{nsswitch:?}");
            assert_eq!(ranges.uid().said(), "", "{nsswitch:?}");
            assert_eq!(sssd.asked[0], "name 1234567");
        }

        // Another module, a carriage return included: the files, as the
        // programs read them where its library is not installed, and why.
        for (nsswitch, shown) in [("subid: ldap\n", "`ldap`"), ("subid: sss\r\n", "`sss\\r`")] {
            let mut sssd = Played::default();
            let other = chosen(
                &machine(Some(nsswitch), Some("builder:300000:65536\n"), None),
                &mut sssd,
            );
            assert_eq!(other.uid().arguments()[4], "300000");
            assert!(matches!(other.uid().unlisted(), [Unlisted::Unasked { .. }]));
            assert!(
                matches!(
                    other.gid().unlisted(),
                    [Unlisted::Unasked { .. }, Unlisted::NoRange { .. }]
                ),
                "{:?}",
                other.gid()
            );
            let said = other.gid().said();
            assert!(said.contains(shown), "{said}");
            assert!(said.contains("where it is not"), "{said}");
            assert_eq!(sssd.asked, [] as [String; 0]);
        }

        // `subid: files`, and a subid line shadow reads as none: the files.
        for nsswitch in ["subid: files\n", "subid: sss"] {
            let files = chosen(
                &machine(Some(nsswitch), Some("builder:400000:65536\n"), None),
                &mut Played::default(),
            );
            assert_eq!(files.uid().arguments()[4], "400000", "{nsswitch:?}");
        }
    }

    /// Verifies: REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// Where the files give no range the sandbox maps, the refusal names
    /// both ways to one (M15.115, hostupdate F3). Partitioned over what is
    /// missing -- a line, enough ids, a range clear of root's and the
    /// user's own id and within 32 bits. Against the brief's two ways,
    /// shadow's files, FreeIPA's `ipa subid-generate` (its
    /// `ipaserver/plugins/subid.py`) and `user_namespaces(7)`'s overlapping
    /// ranges.
    #[test]
    fn no_range_asks_for_the_conventional_one_and_says_both_ways_to_one() {
        // No line, and a file not read.
        let none = chosen(
            &machine(None, Some("other:100000:65536\n"), None),
            &mut Played::default(),
        );
        assert_eq!(
            firsts(&none),
            [CONVENTIONAL.to_string(), CONVENTIONAL.to_string()]
        );
        assert!(matches!(
            none.uid().unlisted(),
            [Unlisted::NoRange {
                file: "/etc/subuid"
            }]
        ));
        assert!(matches!(
            none.gid().unlisted(),
            [Unlisted::NoRange {
                file: "/etc/subgid"
            }]
        ));
        both(none.uid());
        assert!(
            none.uid()
                .said()
                .starts_with(". /etc/subuid gives this user no range")
        );

        // Too few, the largest said; lines that run on are enough.
        let few = chosen(
            &machine(
                None,
                Some("builder:100000:1000\nbuilder:200000:4000\nbuilder:300000:10\n"),
                Some("builder:100000:1000\nbuilder:101000:64535\n"),
            ),
            &mut Played::default(),
        );
        assert!(matches!(
            few.uid().unlisted(),
            [Unlisted::TooFew {
                first: 200_000,
                count: 4000,
                ..
            }]
        ));
        assert!(few.uid().said().contains(&MAPPED.to_string()));
        both(few.uid());
        assert_eq!(few.gid().arguments()[4], "100000");
        assert_eq!(few.gid().said(), "");

        // Root's id, the user's own, the end of the 32 bits: passed over
        // for a later range, and said where there is none.
        for (line, first) in [
            ("builder:0:70000\n", 0),
            ("builder:990:65536\n", 990),
            ("builder:4294967000:65536\n", 4_294_967_000),
        ] {
            let unmappable = chosen(&machine(None, Some(line), None), &mut Played::default());
            assert_eq!(unmappable.uid().arguments()[4], CONVENTIONAL.to_string());
            assert!(
                matches!(
                    unmappable.uid().unlisted(),
                    [Unlisted::Unmappable { first: said, own: 1000, .. }] if *said == first
                ),
                "{line}"
            );
            assert!(unmappable.uid().said().contains("root's id 0"));
            both(unmappable.uid());
            let later = format!("{line}builder:500000:65536\n");
            let later = chosen(&machine(None, Some(&later), None), &mut Played::default());
            assert_eq!(later.uid().arguments()[4], "500000", "{line}");
        }
    }

    /// Verifies: REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// Where SSSD is the source and gives no range, is not reached, or
    /// cannot name the user, the files are read as the programs read them
    /// where `libsubid_sss.so` is not installed, and the refusal says so and
    /// names both ways to a range. Against shadow 4.17.5's `lib/nss.c` (the
    /// files where the library does not load) and FreeIPA's
    /// `ipa subid-generate`.
    #[test]
    fn a_directory_without_a_range_or_out_of_reach_is_said_with_both_ways_to_one() {
        // SSSD gives too few, or one holding the user's own id: the files.
        for given in [freeipa(2_147_483_648, 1000), freeipa(1, 70_000)] {
            let mut sssd = Played {
                ranges: given.clone(),
                ..Played::default()
            };
            let small = chosen(
                &machine(Some("subid: sss\n"), Some("builder:700000:65536\n"), None),
                &mut sssd,
            );
            assert_eq!(
                firsts(&small),
                ["700000", CONVENTIONAL.to_string().as_str()]
            );
            assert!(matches!(
                small.uid().unlisted(),
                [Unlisted::Directory { user, largest: Some(largest) }]
                    if user == "builder" && *largest == given.uid[0]
            ));
            assert!(matches!(
                small.gid().unlisted(),
                [Unlisted::Directory { .. }, Unlisted::NoRange { .. }]
            ));
            let said = small.gid().said();
            assert!(
                said.contains(&format!(
                    "{} ids from {}",
                    given.uid[0].count, given.uid[0].first
                )),
                "{said}"
            );
            assert!(
                said.contains("Where libsubid_sss.so is installed"),
                "{said}"
            );
            both(small.gid());
        }
        let empty = chosen(
            &machine(Some("subid: sss\n"), None, None),
            &mut Played::default(),
        );
        let said = empty.gid().said();
        assert!(said.contains("gives builder no range of ids"), "{said}");
        both(empty.gid());

        // SSSD not reached: the files, and that said first.
        let mut sssd = Played {
            unreached: true,
            ..Played::default()
        };
        let unreached = chosen(
            &machine(Some("subid: sss\n"), Some("builder:500000:65536\n"), None),
            &mut sssd,
        );
        assert_eq!(unreached.uid().arguments()[4], "500000");
        assert!(matches!(
            unreached.uid().unlisted(),
            [Unlisted::Unreached { why }] if why.contains("/var/lib/sss/pipes/nss could not be connected")
        ));
        assert!(matches!(
            unreached.gid().unlisted(),
            [Unlisted::Unreached { .. }, Unlisted::NoRange { .. }]
        ));
        assert!(
            unreached
                .uid()
                .said()
                .contains("where libsubid_sss.so is installed")
        );

        // Nobody names the user: the files by their id alone.
        let mut stranger = machine(Some("subid: sss\n"), Some("4242:800000:65536\n"), None);
        stranger.uid = 4242;
        let mut sssd = Played::default();
        let unnamed = chosen(&stranger, &mut sssd);
        assert_eq!(unnamed.uid().arguments()[4], "800000");
        assert!(matches!(
            unnamed.uid().unlisted(),
            [Unlisted::Unnamed { uid: 4242, why }] if why == "SSSD knows no such user"
        ));
        assert_eq!(sssd.asked, ["name 4242"], "no ranges asked by no name");
        both(unnamed.gid());
        let mut unreached = Played {
            unreached: true,
            ..Played::default()
        };
        let lost = chosen(&stranger, &mut unreached);
        assert!(matches!(
            &lost.uid().unlisted()[0],
            Unlisted::Unnamed { why, .. } if why.contains("could not be connected")
        ));
    }

    /// Verifies: REQ-BUILD-736. Technique: partition. Oracle: specification.
    #[test]
    fn no_new_privs_and_a_helper_not_installed_are_refused_first() {
        assert!(judged(false, |_| true).is_ok());
        let nnp = judged(true, |_| true).expect_err("refused");
        assert!(
            matches!(nnp, Unready::NoNewPrivileges),
            "{}",
            atomos_error::said(&nnp)
        );
        assert!(
            nnp.to_string().contains("no-new-privileges"),
            "{}",
            atomos_error::said(&nnp)
        );
        for missing in [NEWUIDMAP, NEWGIDMAP] {
            let error = judged(false, |program| program != missing).expect_err("refused");
            assert!(
                matches!(error, Unready::Missing { program } if program == missing),
                "{}",
                atomos_error::said(&error)
            );
            assert!(
                error.to_string().contains("`uidmap` package"),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    /// Verifies: REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// Against glibc's `files` NSS module: `getpwuid(3)` and `getpwnam(3)`
    /// give the first entry of an id or a name.
    #[test]
    fn a_user_s_name_and_id_are_the_first_entry_s() {
        let accounts = Accounts::read(
            "root:x:0:0::/root:/bin/sh\nbuilder:x:1000:1000::/home/b:/bin/sh\n\
             alias:x:1000:1000::/:/bin/sh\nbuilder:x:1002:1002::/:/bin/sh\n",
        );
        assert_eq!(accounts.name(1000), Some("builder"));
        assert_eq!(accounts.name(1001), None);
        assert_eq!(accounts.uid("builder"), Some(1000));
        assert_eq!(accounts.uid("alias"), Some(1000));
        assert_eq!(accounts.uid("nobody"), None);
    }

    /// SSSD at `socket`, its questions answered before the deadline of a
    /// test's answer.
    fn at(socket: &Path) -> super::Sssd<'_> {
        super::Sssd {
            socket,
            deadline: Instant::now() + Timeout::Answer.duration(),
        }
    }

    /// Verifies: REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// Both questions a directory's user costs are answered before one
    /// deadline, the patience `newuidmap` has through `libsubid_sss.so`
    /// (`SSS_CLI_SOCKET_TIMEOUT`), not one each. Inputs: a responder that
    /// takes the connection and never answers, and a deadline that passed
    /// while it was waited for. Against SSSD 2.10.2's `sss_cli.h`.
    #[test]
    fn the_questions_to_sssd_share_one_deadline() {
        let directory = atomos_testkit::shallow::directory("engine-sssd").expect("a directory");
        let socket = directory.path().join("nss");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
        let started = Instant::now();
        let mut sssd = super::Sssd {
            socket: &socket,
            deadline: started + Duration::from_millis(100),
        };
        let silent = sssd.name(1000).expect_err("no answer");
        assert!(
            matches!(
                silent,
                Unreached::Exchange {
                    command: Command::Version,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&silent)
        );
        assert!(started.elapsed() >= Duration::from_millis(100));
        let late = Instant::now();
        let after = sssd.ranges("ada").expect_err("past the deadline");
        assert!(
            matches!(
                after,
                Unreached::Connect {
                    source: Errno::TIMEDOUT,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&after)
        );
        assert!(
            late.elapsed() < Duration::from_millis(100),
            "no wait of its own"
        );
        let said = super::Unlisted::Unreached {
            why: atomos_error::said(&after),
        }
        .to_string();
        assert!(
            said.contains("SSSD gave no answer atomos can use ("),
            "{said}"
        );
    }

    /// A socket of the test's own: the request it is to be written, and the
    /// reply after it. Written at the start, the request overwrites itself,
    /// so the bytes before the reply are the request still only where the
    /// exchange wrote exactly it; the reply is read from where it stopped.
    fn scripted(request: &[u8], reply: &[u8]) -> std::io::Cursor<Vec<u8>> {
        std::io::Cursor::new([request, reply].concat())
    }

    /// The clients of a server of the test's own at `listener`, one at a
    /// time: accepted as atomos-serving accepts them (decision 0381), each
    /// waited for within the bound of an answer.
    fn clients(listener: UnixListener) -> impl FnMut() -> UnixStream {
        listener.set_nonblocking(true).expect("not waiting");
        let mut polled = Polled::new(Accepting::new(listener, "nss")).expect("a loop");
        let mut waiting = VecDeque::new();
        move || loop {
            if let Some(stream) = waiting.pop_front() {
                return stream;
            }
            assert!(
                atomos_testkit::peers::readable(&polled, Timeout::Answer),
                "no client came"
            );
            for taken in polled.taken().expect("what the socket brought") {
                match taken {
                    Accepted::Connection(stream) => waiting.push_back(stream),
                    Accepted::Resumed(_) => {}
                    Accepted::Refused { .. } | Accepted::Shut(_) => {
                        panic!("the test's own client was not accepted")
                    }
                }
            }
        }
    }

    fn reply(command: u32, status: u32, body: &[u32]) -> Vec<u8> {
        let length = u32::try_from(16 + 4 * body.len()).expect("small");
        [length, command, status, 0]
            .iter()
            .chain(body)
            .flat_map(|word| word.to_ne_bytes())
            .collect()
    }

    /// Verifies: REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// SSSD is asked as `libsubid_sss.so` asks it (M15.115). Inputs: an
    /// exchange over a scripted socket -- an answer, an error, a status that
    /// is no error number, an answer to another command, a reply cut short. Against SSSD 2.10.2's
    /// `sss_cli_make_request_nochecks`, and CONTRIBUTING §6's errno by its
    /// name.
    #[test]
    fn an_exchange_sends_the_request_and_reads_the_reply_s_body() {
        let request = sssd::subid_ranges("ada").expect("a request");
        let mut socket = scripted(&request, &reply(0x0130, 0, &[1, 1, 5, 65_536, 6, 65_536]));
        let body = exchange(&mut socket, Command::SubidRanges, &request).expect("a reply");
        assert_eq!(socket.get_ref()[..request.len()], request);
        assert_eq!(sssd::ranges(&body).expect("ranges").uid[0].first, 5);

        let mut refused = scripted(&request, &reply(0x0130, 11, &[]));
        let why = exchange(&mut refused, Command::SubidRanges, &request).expect_err("refused");
        assert!(
            matches!(
                why,
                Unreached::Refused {
                    command: Command::SubidRanges,
                    errno: Errno::AGAIN
                }
            ),
            "{}",
            atomos_error::said(&why)
        );
        assert!(atomos_error::said(&why).contains(&format!(
            "answered SubidRanges with an error: {}",
            Errno::AGAIN
        )));

        // A status above every error number errno(3) has is no answer to go
        // by, never an error number made up.
        let beyond = u32::try_from(Errno::MAX).expect("positive") + 1;
        let mut unnumbered = scripted(&request, &reply(0x0130, beyond, &[]));
        let why = exchange(&mut unnumbered, Command::SubidRanges, &request).expect_err("no errno");
        assert!(
            matches!(why, Unreached::Answer(sssd::Error::Status(status)) if status == beyond),
            "{}",
            atomos_error::said(&why)
        );

        let mut other = scripted(&request, &reply(0x0012, 0, &[]));
        let why = exchange(&mut other, Command::SubidRanges, &request).expect_err("another");
        assert!(
            matches!(why, Unreached::Answer(sssd::Error::Command { .. })),
            "{}",
            atomos_error::said(&why)
        );

        let mut cut = reply(0x0130, 0, &[1, 1, 5, 65_536, 6, 65_536]);
        cut.truncate(20);
        let mut short = scripted(&request, &cut);
        let why = exchange(&mut short, Command::SubidRanges, &request).expect_err("cut short");
        assert!(
            matches!(
                why,
                Unreached::Exchange {
                    command: Command::SubidRanges,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&why)
        );
        assert!(
            atomos_error::said(&why).contains("the exchange of SubidRanges with SSSD broke off")
        );
    }

    /// Verifies: REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// A conversation agrees the version first and then asks (M15.115).
    /// Inputs: a responder of the test's own on a socket in its directory,
    /// played from SSSD's protocol; a socket nobody listens at; a path no
    /// socket can have. Against SSSD 2.10.2's `sss_cli_check_socket` and
    /// `sss_cli_check_version`.
    #[test]
    fn a_conversation_agrees_the_version_and_then_asks() {
        let directory = atomos_testkit::shallow::directory("engine-sssd").expect("a directory");
        let socket = directory.path().join("nss");
        let listener = UnixListener::bind(&socket).expect("a socket");
        let responder = std::thread::spawn(move || {
            let mut next = clients(listener);
            let mut asked = Vec::new();
            let mut entry = reply(0x0012, 0, &[1, 0, 1000, 1000]);
            entry.extend_from_slice(b"ada\0x\0\0/\0/bin/sh\0");
            let length = u32::try_from(entry.len()).expect("small");
            entry[..4].copy_from_slice(&length.to_ne_bytes());
            let ranges = reply(
                0x0130,
                0,
                &[1, 1, 2_147_483_648, 65_536, 2_147_483_648, 65_536],
            );
            // Each client: the version answered, then its one question.
            for (version, answer) in [(1, Some(entry)), (1, Some(ranges)), (2, None)] {
                let mut stream = next();
                let mut header = [0; 20];
                stream.read_exact(&mut header).expect("the version asked");
                asked.push(header.to_vec());
                stream
                    .write_all(&reply(0x0001, 0, &[version]))
                    .expect("the version");
                if let Some(answer) = answer {
                    let mut question = [0; 20];
                    stream.read_exact(&mut question).expect("the question");
                    asked.push(question.to_vec());
                    stream.write_all(&answer).expect("the answer");
                }
            }
            asked
        });
        let log = atomos_testkit::heard::listen();
        let mut sssd = at(&socket);
        assert_eq!(sssd.name(1000).expect("a name"), Some("ada".to_owned()));
        let ranges = sssd.ranges("ada").expect("ranges");
        assert_eq!(ranges.gid[0].first, 2_147_483_648);
        let waited: Vec<_> = log
            .said()
            .into_iter()
            .filter(|line| line.is(&SSSD_ASKED))
            .collect();
        assert_eq!(waited.len(), 2, "each question said: {waited:?}");
        assert!(
            waited
                .iter()
                .all(|line| line.priority == atomos_journal::Priority::Info),
            "{waited:?}"
        );
        assert!(
            waited[0].text.starts_with(&format!(
                "asking SSSD at {}, for PasswdByUid, as newuidmap does",
                socket.display()
            )),
            "{waited:?}"
        );
        assert!(
            waited[1]
                .text
                .contains(", for SubidRanges, as newuidmap does"),
            "{waited:?}"
        );
        let other = conversation(
            &socket,
            sssd.deadline,
            Command::PasswdByUid,
            &sssd::passwd_by_uid(1000),
        )
        .expect_err("another version");
        assert!(
            matches!(other, Unreached::Answer(sssd::Error::Version(2))),
            "{}",
            atomos_error::said(&other)
        );
        let asked = responder.join().expect("the responder");
        assert_eq!(asked[0], sssd::version());
        assert_eq!(asked[1], sssd::passwd_by_uid(1000));
        assert_eq!(asked[2], sssd::version());
        assert_eq!(asked[3], sssd::subid_ranges("ada").expect("a request"));

        let nowhere = directory.path().join("none");
        let why = at(&nowhere).ranges("ada").expect_err("nobody");
        assert!(
            matches!(&why, Unreached::Connect { socket, source: Errno::NOENT } if *socket == nowhere),
            "{}",
            atomos_error::said(&why)
        );
        assert!(atomos_error::said(&why).contains("could not be connected to"));
        assert!(at(Path::new("/")).ranges("a\0b").is_err());
        let unaddressed = at(Path::new("a\0b")).name(1000).expect_err("no address");
        assert!(
            matches!(
                unaddressed,
                Unreached::Connect {
                    source: Errno::INVAL,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&unaddressed)
        );
    }

    /// Verifies: REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// A responder whose queue of connections stays full holds the
    /// connection no longer than the deadline. Inputs: a listener of the
    /// test's own with a backlog of none, one client already waiting in it;
    /// a deadline that has passed, and one 100 ms on. Against Linux's
    /// `unix_stream_connect` (`net/unix/af_unix.c`), which waits for room for
    /// the socket's send timeout and then answers `EAGAIN`.
    #[test]
    fn a_connection_waits_for_a_full_queue_until_the_deadline() {
        let directory = atomos_testkit::shallow::directory("engine-sssd").expect("a directory");
        let path = directory.path().join("nss");
        let listener = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)
            .expect("a socket");
        let address = SocketAddrUnix::new(&path).expect("short");
        atomos_syscall::net::bind(&listener, &address).expect("bound");
        atomos_syscall::net::listen(&listener, 0).expect("listening");
        let far = Instant::now() + Timeout::Answer.duration();
        let _waiting = connected(&path, far).expect("one waits in the queue");

        let started = Instant::now();
        let full = connected(&path, started + Duration::from_millis(100));
        assert_eq!(full.err(), Some(Errno::TIMEDOUT));
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert!(started.elapsed() < Timeout::Answer.duration());
        assert_eq!(connected(&path, started).err(), Some(Errno::TIMEDOUT));
    }
}
