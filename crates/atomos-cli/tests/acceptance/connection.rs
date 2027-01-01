// SPDX-License-Identifier: Apache-2.0

//! The SSH connection a test's logins to a machine run on: one for each
//! machine, account and key, kept by OpenSSH's own connection master
//! (`ControlMaster`, `ssh_config(5)`), each login a session on it -- and the
//! connections a login makes of its own, each waiting its turn in the
//! machine's firewall.
//!
//! Every login of a test comes from the one address 10.0.2.2, QEMU's user
//! network, and the product's firewall admits five new SSH connections from
//! one address at once and one more every two seconds after
//! ([`atomos_config::openings::Limit::of`] for SSH): rightly, and a test's
//! quick series of logins, each a connection of its own, had a SYN dropped
//! about every third or fourth time, waited six seconds for slirp to send it
//! again, and now and then longer than its client's bound (three reds of the
//! look of 8d0b2706f7, 2026-12-28). A login on the kept connection is a
//! session on a connection the machine admitted once.
//!
//! The kept connection's master is the test's own child, `ssh -M -N`,
//! started in `connections/` of the test's workspace that holds the
//! login's key ([`atomos_testkit::qemu::workspace_holding`]) -- never in the
//! key's own directory, which a test copies and hands to `atomos` as its
//! keys -- and its socket named there, reached by its name from that
//! directory (CONTRIBUTING §5d rule 40), so that it ends with the
//! workspace's machine: a machine that goes away closes the connection, and
//! the master ends with it, saying why in its file beside its socket; one
//! that stands still is given up on after two minutes of silence
//! ([`master_options`]). It is the test's, not the thread's that made it:
//! ended and waited for as the thread that started its machine ends
//! ([`OWNERS`]), at the latest. A login reaches
//! it as `ssh -O proxy` (ssh(1)), which never makes a connection of its own
//! where the master is gone: a client of a master whose socket is gone
//! otherwise connects by itself, unasked (OpenSSH 10.0p2, measured on a
//! build host 2026-12-28).
//!
//! What one connection holds for every login on it is one session of
//! logind's: one scope, one `/tmp`, `/var/tmp` and `/dev/shm` of the
//! login's, one share of what the logins may hold, and the account's slice
//! and service manager kept from the first login to the connection's end.
//! A test whose subject is the login itself or its session asks for a
//! connection of its own by name, and says why ([`Anew`]). After a machine
//! is started or resumed the connection is made anew ([`anew`]).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use atomos_config::expectations::SSH_POLICY;
use atomos_config::openings::{Limit, Of};
use atomos_config::schema::firewall::Protocol;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::evidence::{Phase, phase};
use atomos_testkit::qemu::{Machine, Said, plain};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::watched::{Making, made_by};

/// Why a login is made on a connection of its own rather than on the one
/// kept for its machine, account and key: what a test that asks for one
/// says by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Anew {
    /// The login itself is the subject: its key taken or refused, sshd's
    /// penalty for an address, the greeting it is shown, the server that
    /// takes it.
    Login,
    /// The login's own session is the subject: its scope, what it may hold
    /// -- its `/tmp`, `/var/tmp` and `/dev/shm`, its share of the memory --
    /// what the kernel kills in it, what of it outlives it.
    Session,
}

impl Anew {
    /// The reason in words, as a login that failed on a connection of its
    /// own says it.
    pub(crate) const fn said(self) -> &'static str {
        match self {
            Self::Login => "the login itself is the subject",
            Self::Session => "the login's own session is the subject",
        }
    }
}

/// What changed of a machine that a kept connection to it is made anew
/// for ([`anew`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Again {
    /// A machine started -- a new one, or the same one rebooted: its
    /// firewall's count of new connections begins anew with it.
    Started,
    /// A machine resumed from a pause or a suspend: its firewall counts on
    /// as it counted before, by its own clock, which stood while it was
    /// held.
    Resumed,
}

/// The most sessions -- logins' commands at once -- sshd opens on one
/// connection: the product's `MaxSessions` ([`SSH_POLICY`]). A login past
/// it is given a second connection, never a session too many: sshd refuses
/// such a session's channel, and OpenSSH's master ends the whole connection
/// with every session on it for it (OpenSSH 10.0p2 in proxy mode, measured
/// on a build host 2026-12-28: four at once ran, a fifth ended all five
/// and the master, `chan_send_close2: channel 10: no remote_id`).
///
/// # Panics
///
/// Where the policy says no number for it: a defect of the policy's table.
fn sessions_at_most() -> usize {
    SSH_POLICY
        .iter()
        .find(|directive| directive.keyword == "MaxSessions")
        .and_then(|directive| directive.value.parse().ok())
        .expect("the SSH policy says how many sessions a connection holds")
}

/// How many logins this side puts on one connection at once: one fewer than
/// sshd opens ([`sessions_at_most`]). A login gives its place back once its
/// client has ended, and sshd counts the session until it has cleared the
/// closed channel, after it has read what came with the close: a next
/// login's open that comes in the same read finds the session still
/// counted. The place kept free is that one's, never a session too many.
fn logins_at_once() -> usize {
    sessions_at_most() - 1
}

/// A connection kept to a machine: OpenSSH's master, the test's child,
/// and where its socket and what it said are.
#[derive(Debug)]
struct Master {
    /// The account it logged in as.
    user: String,
    /// The account's number on the machine, as `id -u` said it over the
    /// connection -- what the account's service manager is named by -- or
    /// what the login said instead: an account whose shell runs no command
    /// says none.
    number: Result<String, String>,
    /// The port on the build host the machine's SSH is forwarded from.
    port: u16,
    /// The directory it was started in, `connections/` of the test's
    /// workspace: its socket's and its file's.
    directory: PathBuf,
    /// Its socket's name in [`Self::directory`].
    name: String,
    /// The file what it says goes to, beside its socket.
    said: PathBuf,
    /// The master itself.
    ssh: Mutex<Child>,
    /// How many sessions it carries now.
    sessions: AtomicUsize,
}

/// A login's session on a kept connection, its place held until it is
/// dropped.
#[derive(Debug)]
pub(crate) struct KeptSession {
    master: Arc<Master>,
}

/// The connections kept for one machine, account and key.
type Kept = Arc<Mutex<Masters>>;

/// The masters of one machine, account and key, and whether they were
/// ended for good ([`ended_on`]): a list taken out of [`KEPT`] while a login
/// held it is let go by that login, which looks for the list anew.
#[derive(Debug, Default)]
struct Masters {
    standing: Vec<Arc<Master>>,
    ended: bool,
}

/// Every connection kept, by the port its machine's SSH is forwarded from,
/// the account and the key.
static KEPT: Mutex<BTreeMap<(u16, String, PathBuf), Kept>> = Mutex::new(BTreeMap::new());

/// How many masters this process started: the next one's number, which
/// names its socket.
static STARTED: AtomicUsize = AtomicUsize::new(0);

/// The firewall's count of new connections, by the port its machine's SSH
/// is forwarded from, as this side reckons it ([`reckoned`]).
static ADMISSIONS: Mutex<BTreeMap<u16, Admissions>> = Mutex::new(BTreeMap::new());

/// `mutex`, locked: what another thread held when it failed is the state it
/// left, which every user here reads anew.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A session of `user`'s, by `key`, on the connection kept to the machine
/// behind `port`: on one it holds already with room for another, or on one
/// made for it -- once its machine admitted it ([`admitted_by_its_firewall`]) -- where it
/// holds none with room. A connection that ended -- its machine gone,
/// rebooted, its session killed -- is let go first.
///
/// # Errors
///
/// What the master said where no connection could be made: the machine not
/// up yet, the key refused.
///
/// # Panics
///
/// Where `key` lies in no directory, or ssh cannot be started.
pub(crate) fn kept_session(user: &str, port: u16, key: &Path) -> Result<KeptSession, String> {
    loop {
        let kept = Arc::clone(
            locked(&KEPT)
                .entry((port, user.to_owned(), key.to_owned()))
                .or_default(),
        );
        let mut masters = locked(&kept);
        if masters.ended {
            continue;
        }
        masters.standing.retain(|master| master.stands());
        let room = masters.standing.iter().find(|master| {
            master
                .sessions
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |sessions| {
                    (sessions < logins_at_once()).then_some(sessions + 1)
                })
                .is_ok()
        });
        if let Some(master) = room {
            return Ok(KeptSession {
                master: Arc::clone(master),
            });
        }
        let master = Arc::new(Master::started(user, port, key)?);
        masters.standing.push(Arc::clone(&master));
        owned_here(port, Claim::WhereNoneOwns);
        return Ok(KeptSession { master });
    }
}

/// Whose a machine's kept connections are: the test's -- the thread of the
/// test, or of the part of it, that started the machine behind the port
/// ([`anew`] with [`Again::Started`]) -- never the thread that happened to
/// make a master, which other threads of the test share through [`KEPT`]
/// and which may end while they still log in on it. A port no start was
/// told of is the first thread's that made a master for it. Each owner ends
/// and waits for its ports' masters as it ends (CONTRIBUTING §5d rule 50),
/// after every thread it started for them has ended -- a scoped one ends
/// within it -- and once its machines have gone.
static OWNERS: Mutex<BTreeMap<u16, std::thread::ThreadId>> = Mutex::new(BTreeMap::new());

/// How a thread takes a port ([`owned_here`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Claim {
    /// From whichever thread owned it: the machine behind it was started
    /// here.
    Started,
    /// Only where no thread owns it.
    WhereNoneOwns,
}

/// `port` taken by this thread as `claim` says, where it is not `main` --
/// where the harness runs a test only when it could start no thread for
/// it, and which ends with the whole program.
fn owned_here(port: u16, claim: Claim) {
    let here = std::thread::current();
    if here.name() == Some("main") {
        return;
    }
    let mut owners = locked(&OWNERS);
    if claim == Claim::WhereNoneOwns && owners.contains_key(&port) {
        return;
    }
    if PORTS_OF_THE_THREAD
        .try_with(|ports| ports.borrow_mut().0.insert(port))
        .is_ok()
    {
        owners.insert(port, here.id());
    }
}

/// The ports a thread took ([`owned_here`]): each whose owner it still is
/// as it ends has its kept connections ended and waited for.
#[derive(Debug, Default)]
struct PortsOfTheThread(BTreeSet<u16>);

impl Drop for PortsOfTheThread {
    fn drop(&mut self) {
        let here = std::thread::current().id();
        for port in std::mem::take(&mut self.0) {
            let mine = {
                let mut owners = locked(&OWNERS);
                let mine = owners.get(&port) == Some(&here);
                if mine {
                    owners.remove(&port);
                }
                mine
            };
            if mine {
                ended_on(port);
            }
        }
    }
}

std::thread_local! {
    /// The ports this thread took, where it is not `main`.
    static PORTS_OF_THE_THREAD: std::cell::RefCell<PortsOfTheThread> =
        std::cell::RefCell::new(PortsOfTheThread::default());
}

/// Every connection kept to the machine behind `port` ended, so that the
/// next login makes one anew, after the machine `again`: one started on the
/// port -- a new machine on a port an earlier one had, the machine
/// rebooted -- or resumed, whose connection a suspend may have left
/// half-open.
pub(crate) fn anew(port: u16, again: Again) {
    ended_on(port);
    let mut admissions = locked(&ADMISSIONS);
    match again {
        Again::Started => {
            admissions.remove(&port);
            owned_here(port, Claim::Started);
        }
        Again::Resumed => {
            if let Some(admitted) = admissions.get_mut(&port) {
                admitted.bucket = resumed(admitted.bucket, Instant::now());
            }
        }
    }
}

/// The connections kept for `user`'s logins to the machine behind `port`
/// ended and waited for: for a test of a machine nobody has logged in to
/// but at its seat, whose kept connection asks the machine every fifteen
/// seconds whether it is there ([`master_options`]). The next login of
/// `user`'s makes one anew.
pub(crate) fn logins_ended(user: &str, port: u16) {
    ended_of(|kept_port, kept_user| kept_port == port && kept_user == user);
}

/// Every connection kept to the machine behind `port` ended and waited
/// for: the accounts whose connections still stood until then, each once,
/// with their numbers.
fn ended_on(port: u16) -> BTreeSet<(String, Result<String, String>)> {
    ended_of(|kept_port, _| kept_port == port)
}

/// [`ended_on`], of the connections whose port and account `of` names.
fn ended_of(of: impl Fn(u16, &str) -> bool) -> BTreeSet<(String, Result<String, String>)> {
    let ended: Vec<Kept> = locked(&KEPT)
        .extract_if(.., |(port, user, _), _| of(*port, user))
        .map(|(_, kept)| kept)
        .collect();
    let mut accounts = BTreeSet::new();
    for kept in ended {
        let mut masters = locked(&kept);
        masters.ended = true;
        for master in masters.standing.drain(..) {
            if master.stands() {
                accounts.insert((master.user.clone(), master.number.clone()));
            }
            master.ended();
        }
    }
    accounts
}

/// Every connection kept to `machine` behind `port` ended before its
/// claims are asked again, and waited for until the service manager each
/// account's logins kept running has stopped: a kept connection is a
/// session of logind's that holds the account's `user@.service` for as long
/// as it stands, where a login of its own let it go ten seconds after it
/// ended (`UserStopDelaySec`). A server's claims ask every running service,
/// and name an account's service manager unconfined
/// (`hardening:apparmor/every_process_profiled`); what they are asked of is
/// the machine as a login leaves it. The next login makes a connection
/// anew. The stand-in of Q-722 -- whether an administrator's unconfined
/// service manager is accepted on a server -- and taken away with its
/// answer.
///
/// # Panics
///
/// Where a service manager of theirs has not stopped within
/// [`Timeout::Start`] -- a login of the account's own still open, which
/// keeps it -- saying which; where the account's number was never said,
/// saying what its login said instead.
pub(crate) fn ended_before_its_claims(machine: &Machine, port: u16) {
    let before = plain(&machine.said());
    let accounts: Vec<(String, String)> = ended_on(port)
        .into_iter()
        .map(|(user, number)| {
            let number = number.unwrap_or_else(|why| {
                panic!(
                    "{user}'s service manager cannot be waited for, as the account's number \
                     was never said: {why}"
                )
            });
            (user, number)
        })
        .collect();
    if accounts.is_empty() {
        return;
    }
    // systemd's line as the account's service manager has stopped, by the
    // account's number: on the console, to which journald forwards every
    // line (the test images' command line). The PAM session's line, which
    // names the account, is not said for every account.
    let stopped = |said: &Said| {
        let said = plain(said);
        accounts.iter().all(|(_, number)| {
            let line = format!("Stopped user@{number}.service");
            said.matches(line.as_str()).count() > before.matches(line.as_str()).count()
        })
    };
    let _ = machine.waiting_for(
        &format!(
            "the service managers of {} stopped once their kept connections ended",
            accounts
                .iter()
                .map(|(user, number)| format!("{user} ({number})"))
                .collect::<Vec<_>>()
                .join(" and ")
        ),
        Timeout::Start.duration(),
        stopped,
    );
}

impl Master {
    /// A connection of `user`'s by `key` to the machine behind `port`, kept
    /// by a master started in `connections/` of the test's workspace once
    /// the machine admits it, and waited for until its socket is there --
    /// which OpenSSH links into place once it listens, after the login -- or
    /// it ended; then asked the account's number once.
    ///
    /// # Errors
    ///
    /// What the master said, with how it ended, where it ended without its
    /// socket or did not make it within [`Timeout::Start`]; what its first
    /// login said where it could not say the account's number.
    ///
    /// # Panics
    ///
    /// Where `key` lies in no test's workspace, the directory or its file
    /// for what it says cannot be made, or ssh cannot be started.
    fn started(user: &str, port: u16, key: &Path) -> Result<Self, String> {
        let turn = admitted_by_its_firewall(port);
        let waited = turn.waited();
        let directory = atomos_testkit::qemu::workspace_holding(key)
            .filter(|workspace| workspace.is_absolute())
            .unwrap_or_else(|| {
                panic!(
                    "a login's key lies in its test's workspace, by its absolute path: {}",
                    key.display()
                )
            })
            .join("connections");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)
            .expect("the workspace's directory of connections");
        // Ordering: Relaxed -- a count that numbers the masters' sockets: the
        // read-modify-write alone gives each master a number of its own, and no
        // other data is published or read through it.
        let name = format!(
            "kept-{user}-{}",
            STARTED.fetch_add(1, Ordering::Relaxed) + 1
        );
        let said = directory.join(format!("{name}.said"));
        let file = std::fs::File::create(&said).expect("the master's file in the workspace");
        let _marked = phase(
            Phase::Program,
            &format!("ssh, a connection kept for {user}"),
        );
        let began = Instant::now();
        let mut ssh = atomos_testkit::run::command("ssh");
        ssh.current_dir(&directory)
            .arg("-i")
            .arg(key)
            .args(super::login::client_options(port))
            .args(master_options(&name))
            .arg(format!("{user}@127.0.0.1"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(file);
        let mut ssh = ssh
            .spawn()
            .expect("ssh runs; the effect stage checks that it is installed");
        let made = made_by(&directory.join(&name), &ssh, Timeout::Start.duration());
        // Logged in, or ended: counted by now.
        drop(turn);
        if made == Making::Overrun {
            let _ = ssh.kill();
        }
        if made != Making::Made {
            let status = ssh.wait().expect("ssh is waited for");
            return Err(format!(
                "(no connection of {user}'s to port {port} could be kept: ssh ended with \
                 {status} after {:.2} s{}{}; it said: {})",
                began.elapsed().as_secs_f64(),
                if made == Making::Overrun {
                    ", killed without its socket at its bound"
                } else {
                    ""
                },
                waited_for_the_limit(waited),
                said_on_one_line(&said)
            ));
        }
        let mut master = Self {
            user: user.to_owned(),
            number: Err(String::new()),
            port,
            directory,
            name,
            said,
            ssh: Mutex::new(ssh),
            sessions: AtomicUsize::new(1),
        };
        master.number = master.numbered();
        Ok(master)
    }

    /// The account's number, as `id -u` says it in a login on the
    /// connection, within [`Timeout::Answer`].
    ///
    /// # Errors
    ///
    /// What the login said, and how the connection stands, where it said no
    /// number.
    fn numbered(&self) -> Result<String, String> {
        let asked = atomos_testkit::run::Run::new("ssh")
            .current_dir(&self.directory)
            .args(proxied(&self.name, &self.user, "id -u"))
            .timeout(Timeout::Answer)
            .output();
        let said = match &asked {
            Ok(out) if out.status.success() => {
                String::from_utf8_lossy(&out.stdout).trim().to_owned()
            }
            _ => String::new(),
        };
        if !said.is_empty() && said.bytes().all(|byte| byte.is_ascii_digit()) {
            return Ok(said);
        }
        Err(format!(
            "(the connection kept for {} to port {} said no number of the account: {}{})",
            self.user,
            self.port,
            match asked {
                Ok(out) => format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
                Err(error) => atomos_error::said(&error),
            },
            self.told()
        ))
    }

    /// Whether it still runs: one that ended is waited for here.
    fn stands(&self) -> bool {
        matches!(locked(&self.ssh).try_wait(), Ok(None))
    }

    /// Ended where it still runs, as `ssh` ends at `SIGTERM`, taking its
    /// socket away; killed where it has not ended within
    /// [`Timeout::Answer`]; and waited for.
    fn ended(&self) {
        let mut ssh = locked(&self.ssh);
        if !matches!(ssh.try_wait(), Ok(None)) {
            return;
        }
        if let Some(pid) = Pid::from_child(ssh.id()) {
            let _ = kill_process(pid, Signal::TERM);
        }
        let _ = atomos_testkit::run::ended(&ssh, Timeout::Answer);
        let _ = ssh.wait();
    }
}

/// What a master is told beside the connection's options: to be the master
/// of the socket `name` in the directory it is started in, to run no command
/// of its own, to end with its connection rather than outlive it as a
/// process of nobody's, and to give a machine up that has answered nothing
/// for two minutes -- eight asks fifteen seconds apart, as a machine
/// stopped, hung or lost in its memory answers none -- saying so in its
/// file, so that a login on it ends with that reason rather than waiting
/// out its own bound in silence. Two minutes, as a loaded build host has
/// stood still for seconds and a guest filling its memory for longer.
fn master_options(name: &str) -> [&str; 10] {
    [
        "-M",
        "-N",
        "-S",
        name,
        "-o",
        "ControlPersist=no",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=8",
    ]
}

impl KeptSession {
    /// The directory a login on it is started in, where its socket's name
    /// leads to it.
    pub(crate) fn directory(&self) -> &Path {
        &self.master.directory
    }

    /// What ssh is given to run `script` in a login on it: its socket, and
    /// the master asked to carry the login's own protocol (`-O proxy`),
    /// which never connects by itself where the master is gone.
    pub(crate) fn arguments(&self, user: &str, script: &str) -> Vec<OsString> {
        proxied(&self.master.name, user, script)
    }

    /// How the connection under a login that failed stands: running still,
    /// or ended with its status and what it said -- the machine gone, the
    /// connection closed -- so that a login cut off says why.
    pub(crate) fn told(&self) -> String {
        self.master.told()
    }
}

impl Master {
    /// How it stands: [`KeptSession::told`].
    fn told(&self) -> String {
        // A master whose connection closed ends a moment after its logins
        // are cut off: its end waited for on its descriptor, for as long as
        // an answer takes, held all the while, so that no other thread reaps
        // it and its number names no other process meanwhile; one that
        // stands is told standing after it.
        let status = {
            let mut ssh = locked(&self.ssh);
            if matches!(ssh.try_wait(), Ok(None)) {
                let _ =
                    atomos_testkit::processes::ended_within(ssh.id(), Timeout::Answer.duration());
            }
            ssh.try_wait()
        };
        let on = format!(
            "the connection kept for {} to port {}",
            self.user, self.port
        );
        match status {
            Ok(None) => format!("\n({on} stands)"),
            Ok(Some(status)) => format!(
                "\n({on} ended with {status}; it said: {})",
                said_on_one_line(&self.said)
            ),
            Err(error) => format!(
                "\n({on} could not be asked: {})",
                atomos_error::said(&error)
            ),
        }
    }
}

impl Drop for KeptSession {
    /// Its place on the connection given back.
    fn drop(&mut self) {
        self.master.sessions.fetch_sub(1, Ordering::SeqCst);
    }
}

/// What ssh is given to run `script` as `user` through the master of the
/// socket `name`, in the directory it is in.
fn proxied(name: &str, user: &str, script: &str) -> Vec<OsString> {
    ["-q", "-S", name, "-O", "proxy"]
        .into_iter()
        .map(OsString::from)
        .chain([format!("{user}@127.0.0.1"), script.to_owned()].map(OsString::from))
        .collect()
}

/// What a master said into its file, its lines on one: nothing where it
/// cannot be read.
fn said_on_one_line(file: &Path) -> String {
    std::fs::read_to_string(file)
        .unwrap_or_default()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The firewall's limit of new SSH connections from one address
/// ([`Limit::of`] for SSH): how long one connection costs of its
/// allowance, and how many it allows at once.
fn limit() -> (Duration, u32) {
    let limit = Limit::of(&Of::Ssh, Protocol::Tcp);
    (
        Duration::from_secs(u64::from(limit.per.seconds())) / limit.rate.get(),
        limit.burst.get(),
    )
}

/// What the firewall of a machine allows from this side, as this side
/// reckons it ([`reckoned`]): at `at`, `credit` of allowance -- one connection's cost for
/// each it allows -- which grows with the time after `at` up to the
/// limit's burst, as nftables' `limit` grows its tokens (`nft_limit_eval`:
/// a packet costs the interval over the rate, a bucket holds the burst of
/// them, and a packet over it is dropped without taking any).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bucket {
    /// When the allowance was `credit`: a connection's admission, which may
    /// lie ahead where it was waited for.
    at: Instant,
    /// The allowance then.
    credit: Duration,
}

/// What a machine's firewall was reckoned to have admitted.
#[derive(Debug, Clone, Copy)]
struct Admissions {
    /// Its allowance.
    bucket: Bucket,
    /// How many connections waited for it, and how long together.
    waits: (u32, Duration),
    /// How many connections it was reckoned to have admitted.
    begun: u32,
}

/// A connection's turn in the firewall's limit
/// ([`admitted_by_its_firewall`]), held by its caller until the connection
/// has ended or has shown that it stands. The firewall counts a connection
/// as its handshake completes, which is after its turn came -- its client
/// has to start, and QEMU's user network to hand it on -- and by then: as
/// the turn is let go, the allowance is reckoned as if it counted only now
/// ([`counted_by`]). A caller that holds its session open and lets the turn
/// go at once has it reckoned from its turn.
#[must_use = "the connection is reckoned as counted when its turn is let go"]
#[derive(Debug)]
pub(crate) struct Turn {
    port: u16,
    /// Which of the machine's connections it is, from one.
    number: u32,
    waited: Duration,
}

impl Turn {
    /// How long the connection waited for the firewall.
    pub(crate) const fn waited(&self) -> Duration {
        self.waited
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if let Some(admitted) = locked(&ADMISSIONS).get_mut(&self.port) {
            // None on a port whose machine was started anew meanwhile.
            if let Some(after) = admitted.begun.checked_sub(self.number) {
                admitted.bucket = counted_by(admitted.bucket, Instant::now(), after + 1, limit());
            }
        }
    }
}

/// `bucket` -- none for a machine nothing connected to since it started,
/// whose allowance is whole -- after one connection more at `now`, of a
/// limit that `cost`s each connection and allows `burst` at once: the
/// allowance after it, and how long the connection waits until it is
/// allowed -- at once where the allowance holds its cost, else until it has
/// grown to it. A connection is reckoned at the moment it is allowed, so
/// that one waited for holds its place against the next.
fn reckoned(
    bucket: Option<Bucket>,
    now: Instant,
    (cost, burst): (Duration, u32),
) -> (Bucket, Duration) {
    let whole = cost * burst;
    let Bucket { at, credit } = bucket.unwrap_or(Bucket {
        at: now,
        credit: whole,
    });
    let from = at.max(now);
    let credit = (credit + (from - at)).min(whole);
    let wait = cost.saturating_sub(credit);
    let allowed = from + wait;
    (
        Bucket {
            at: allowed,
            credit: (credit + wait).saturating_sub(cost),
        },
        allowed - now,
    )
}

/// `bucket` after its machine was resumed at `now` from a pause: grown by
/// nothing since its last connection, as the firewall's clock -- the
/// machine's monotonic clock -- stood for an unknown part of it, and
/// assumed to have stood for all.
fn resumed(bucket: Bucket, now: Instant) -> Bucket {
    Bucket {
        at: bucket.at.max(now),
        credit: bucket.credit,
    }
}

/// `bucket` once the firewall is known to have counted `connections` by
/// `now`, the last of them perhaps only then: no more allowance than a
/// whole one that they were all taken from now. What grew between a
/// connection's turn and its count is no allowance where the bucket was
/// whole until the count.
fn counted_by(
    bucket: Bucket,
    now: Instant,
    connections: u32,
    (cost, burst): (Duration, u32),
) -> Bucket {
    let at = bucket.at.max(now);
    let left = cost * burst.saturating_sub(connections);
    Bucket {
        at,
        credit: (bucket.credit + (at - bucket.at)).min(left + (at - now)),
    }
}

/// A new connection to the machine behind `port`, waited for until its
/// firewall allows it, as this side reckons that ([`reckoned`]): never sent
/// to be refused with a reset, which ends its client at once. Every
/// connection a test makes to the machine itself takes its turn here first.
/// A wait is counted, the port's waits with it, and marked on the test's
/// timeline. Its turn, to be held until the connection ended or stands
/// ([`Turn`]).
pub(crate) fn admitted_by_its_firewall(port: u16) -> Turn {
    let (wait, waits, number) = {
        let mut admissions = locked(&ADMISSIONS);
        let before = admissions.get(&port).copied();
        let (bucket, wait) = reckoned(
            before.map(|admitted| admitted.bucket),
            Instant::now(),
            limit(),
        );
        let (count, together) = before.map_or((0, Duration::ZERO), |admitted| admitted.waits);
        let waits = if wait.is_zero() {
            (count, together)
        } else {
            (count + 1, together + wait)
        };
        let begun = before.map_or(0, |admitted| admitted.begun) + 1;
        admissions.insert(
            port,
            Admissions {
                bucket,
                waits,
                begun,
            },
        );
        (wait, waits, begun)
    };
    if !wait.is_zero() {
        let _marked = phase(
            Phase::Other,
            &format!(
                "the firewall's SSH limit on port {port}: wait {} of {:.2} s, {:.2} s in all",
                waits.0,
                wait.as_secs_f64(),
                waits.1.as_secs_f64()
            ),
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "exhaustion backoff: no event can end it -- the machine's firewall admits \
                      new SSH connections from an address at its limit's rate past its burst \
                      (`limit`, the firewall's own) and says when nowhere; a connection waits \
                      only once the allowance this side reckons is used up, until it has grown, \
                      rather than be refused with a reset (ci/owners.tsv names this \
                      file, D-20261231-1857-2)"
        )]
        std::thread::sleep(wait);
    }
    Turn {
        port,
        number,
        waited: wait,
    }
}

/// What a login that failed says of its wait for the firewall: nothing
/// where it did not wait.
pub(crate) fn waited_for_the_limit(waited: Duration) -> String {
    if waited.is_zero() {
        String::new()
    } else {
        format!(
            ", having waited {:.2} s for the firewall's limit first",
            waited.as_secs_f64()
        )
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use super::{
        Again, Bucket, Claim, KEPT, Master, anew, counted_by, limit, locked, logins_at_once,
        master_options, owned_here, proxied, reckoned, resumed, sessions_at_most,
    };

    /// A master the test made on a thread of its own, for a machine the
    /// test's thread started, is the test's: it stands after the thread
    /// that made it ended -- another thread of the test may log in on it
    /// still -- and is ended and waited for as the test's thread ends.
    /// Oracle: the stand-in master's process, `cat` waiting on its input.
    ///
    /// Verifies: M0.572
    #[test]
    fn a_master_is_the_test_s_and_outlives_the_thread_that_made_it() {
        // A port no machine of this program is forwarded from.
        let port = 1;
        let master = std::thread::Builder::new()
            .name("connection::a_master_is_the_test_s".to_owned())
            .spawn(move || {
                anew(port, Again::Started);
                let master = std::thread::scope(|scope| {
                    scope
                        .spawn(|| {
                            let ssh = atomos_testkit::run::command("cat")
                                .stdin(Stdio::piped())
                                .spawn()
                                .expect("cat starts");
                            let master = Arc::new(Master {
                                user: "ada".to_owned(),
                                number: Ok("1000".to_owned()),
                                port,
                                directory: PathBuf::from("/"),
                                name: "kept-ada-0".to_owned(),
                                said: PathBuf::from("/dev/null"),
                                ssh: Mutex::new(ssh),
                                sessions: AtomicUsize::new(1),
                            });
                            let kept = Arc::clone(
                                locked(&KEPT)
                                    .entry((port, "ada".to_owned(), PathBuf::from("ada")))
                                    .or_default(),
                            );
                            locked(&kept).standing.push(Arc::clone(&master));
                            owned_here(port, Claim::WhereNoneOwns);
                            master
                        })
                        .join()
                        .expect("the thread that made it ended")
                });
                assert!(master.stands(), "it stands after the thread that made it");
                master
            })
            .expect("the test's thread")
            .join()
            .expect("the test's thread ended");
        assert!(!master.stands(), "ended with the test's thread");
    }

    /// The limit as the firewall writes it for SSH: thirty a minute, five
    /// at once -- a connection costs two seconds of allowance; and four
    /// sessions on a connection, as sshd is told, of which this side takes
    /// three.
    ///
    /// Verifies: M0.572
    #[test]
    fn the_limit_is_the_firewall_s_for_ssh() {
        assert_eq!(limit(), (Duration::from_secs(2), 5));
        assert_eq!((sessions_at_most(), logins_at_once()), (4, 3));
    }

    /// Boundary values, oracle nftables' `limit` (`nft_limit_eval`): a
    /// burst of connections at once is allowed at once, the next a cost
    /// later, the one after two; a machine quiet for a whole burst's cost
    /// is whole again, and one quiet for longer is never more than whole.
    ///
    /// Verifies: M0.572
    #[test]
    fn a_burst_is_allowed_at_once_and_each_after_it_a_cost_apart() {
        let (cost, burst) = limit();
        let start = Instant::now();
        let mut bucket = None;
        let mut waits = Vec::new();
        for _ in 0..burst + 2 {
            let (after, wait) = reckoned(bucket, start, (cost, burst));
            bucket = Some(after);
            waits.push(wait);
        }
        let at_once = vec![Duration::ZERO; usize::try_from(burst).expect("a few")];
        assert_eq!(waits, [at_once.clone(), vec![cost, cost * 2]].concat());
        // A whole burst's cost after the last was allowed, the bucket is
        // whole: the burst at once again, and the next waits.
        let later = start + cost * 2 + cost * burst;
        let mut waits = Vec::new();
        for _ in 0..=burst {
            let (after, wait) = reckoned(bucket, later, (cost, burst));
            bucket = Some(after);
            waits.push(wait);
        }
        assert_eq!(waits, [at_once, vec![cost]].concat());
        let quiet = later + cost * burst * 100;
        let (whole, wait) = reckoned(bucket, quiet, (cost, burst));
        assert_eq!(wait, Duration::ZERO);
        assert_eq!(whole.credit, cost * (burst - 1), "whole, less the one");
    }

    /// Partitions of the time between connections: one that comes while an
    /// earlier waits holds its place after it; one half a cost after an
    /// empty bucket waits the half that is left.
    ///
    /// Verifies: M0.572
    #[test]
    fn a_connection_waits_what_is_left_of_its_cost() {
        let (cost, burst) = limit();
        let start = Instant::now();
        let empty = Bucket {
            at: start,
            credit: Duration::ZERO,
        };
        let (_, wait) = reckoned(Some(empty), start + cost / 2, (cost, burst));
        assert_eq!(wait, cost / 2);
        let (waiting, first) = reckoned(Some(empty), start, (cost, burst));
        assert_eq!(first, cost);
        let (_, second) = reckoned(Some(waiting), start, (cost, burst));
        assert_eq!(second, cost * 2, "behind the one that waits");
    }

    /// The firewall counts a connection as its handshake completes, not as
    /// its turn came: five connections 0.1 s each from their turn to their
    /// end, the first from a whole allowance, leave the sixth to wait until
    /// two seconds after the first one's end, never after its turn -- the
    /// wait whose end came before the firewall's own on lj-cut8
    /// (2027-01-01), where the sixth was reset. Oracle: a firewall that
    /// counts each at its end, by `nft_limit_eval`'s arithmetic, admits it.
    ///
    /// Verifies: M0.572
    #[test]
    fn a_connection_is_reckoned_as_counted_by_its_end_not_from_its_turn() {
        let (cost, burst) = limit();
        let start = Instant::now();
        let took = cost / 20;
        let (mut reckoning, mut firewall) = (None, None);
        let mut now = start;
        for _ in 0..burst {
            let (after, wait) = reckoned(reckoning, now, (cost, burst));
            assert_eq!(wait, Duration::ZERO);
            now += took;
            reckoning = Some(counted_by(after, now, 1, (cost, burst)));
            firewall = Some(reckoned(firewall, now, (cost, burst)).0);
        }
        let (_, wait) = reckoned(reckoning, now, (cost, burst));
        assert_eq!(now + wait, start + took + cost);
        let (_, late) = reckoned(firewall, now + wait, (cost, burst));
        assert_eq!(late, Duration::ZERO, "the firewall admits it");
        // Two at once, the first's end known before the second's: both may
        // have been counted only then.
        let (one, _) = reckoned(None, start, (cost, burst));
        let (two, _) = reckoned(Some(one), start, (cost, burst));
        let counted = counted_by(two, start + took, 2, (cost, burst));
        assert_eq!(counted.credit, cost * (burst - 2));
        // A place held ahead by one that waits stays where it is.
        let ahead = Bucket {
            at: start + cost,
            credit: Duration::ZERO,
        };
        assert_eq!(counted_by(ahead, start, 1, (cost, burst)), ahead);
    }

    /// A resumed machine's firewall grew nothing while it stood: what was
    /// left at its last connection is what is left, and a place held ahead
    /// stays where it is.
    ///
    /// Verifies: M0.572
    #[test]
    fn a_resumed_machine_s_allowance_grew_nothing_meanwhile() {
        let (cost, burst) = limit();
        let start = Instant::now();
        let empty = Bucket {
            at: start,
            credit: Duration::ZERO,
        };
        let back = start + cost * burst * 6;
        let held = resumed(empty, back);
        assert_eq!(
            held,
            Bucket {
                at: back,
                credit: Duration::ZERO
            }
        );
        let (_, wait) = reckoned(Some(held), back, (cost, burst));
        assert_eq!(wait, cost);
        let ahead = Bucket {
            at: back,
            credit: cost,
        };
        assert_eq!(resumed(ahead, start), ahead, "a place held ahead stays");
    }

    /// A kept connection's master and the logins on it are told one socket
    /// by its name, the master to run nothing of its own and to end with its
    /// connection and to give a silent machine up, a login to be carried by
    /// the master alone.
    ///
    /// Verifies: M0.572
    #[test]
    fn a_master_and_its_logins_name_one_socket() {
        assert_eq!(
            master_options("kept-ada-1"),
            [
                "-M",
                "-N",
                "-S",
                "kept-ada-1",
                "-o",
                "ControlPersist=no",
                "-o",
                "ServerAliveInterval=15",
                "-o",
                "ServerAliveCountMax=8"
            ]
        );
        let said: Vec<OsString> = proxied("kept-ada-1", "ada", "id -u");
        assert_eq!(
            said,
            [
                "-q",
                "-S",
                "kept-ada-1",
                "-O",
                "proxy",
                "ada@127.0.0.1",
                "id -u"
            ]
            .map(OsString::from)
        );
    }
}
