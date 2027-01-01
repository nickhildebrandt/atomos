// SPDX-License-Identifier: Apache-2.0

//! A machine to log in to over SSH, and what a login may hold.

use std::ffi::{OsStr, OsString};
use std::io::{BufRead, BufReader, Read};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, asked, booted_from, card, described, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::{every_claim_it_makes_about_itself, it_handed_over, reported, tail};
use super::building::{
    build_from, enrolled_firmware, its_raw_disk, on_what_it_needs, started_from,
};
use super::connection::{self, admitted_by_its_firewall, waited_for_the_limit};
use super::kept::with_ssh_forwarded;
use super::vm::changed_in_its_project;
use crate::common::fixtures::edited;

pub(crate) use super::connection::Anew;
pub(crate) use crate::common::fixtures::EXAMPLE_KEY;

/// A virtual machine somebody logs in to: one network, SSH on it, and in
/// place of [`EXAMPLE_KEY`] a key the test makes for the occasion.
pub(crate) const BOUNDED_CONFIGURATION: &str = "data/machines/bounded/bounded.atomos.yaml";

/// [`BOUNDED_CONFIGURATION`]'s machine built for the hardware it is
/// installed on (`target: installation`), a file of its own that the
/// configuration check reads as it reads every machine a booting test
/// builds.
pub(crate) const HELD_CONFIGURATION: &str = "data/machines/held/bounded.atomos.yaml";

/// The `sleep` line of a machine of [`BOUNDED_CONFIGURATION`] given a
/// desktop session for `ada`: SSH that lets others in keeps a machine
/// awake, and the desktop session's own person's does not, so the choice
/// applies and is written (CONTRIBUTING 14a), as the machine's file wrote
/// it before.
pub(crate) const SLEEPS: &str = "sleep: allowed  # lid, keys and idle time may suspend it\n";

/// What `script` says, run by `ada` in a login of hers through `port` with
/// `key` on the connection kept for them ([`logged_in_as`]), and whether
/// the login ended as the script did.
pub(crate) fn logged_in(port: u16, key: &Path, script: &str) -> (bool, String) {
    logged_in_as("ada", port, key, script)
}

/// `ssh` as `user` to the machine reached through `port`, by `key`, with
/// `script` to run, on a connection of its own -- a login its caller holds
/// open for as long as it chooses, beside the logins of the kept connection,
/// which has room for a few sessions at once alone -- once the machine's
/// firewall admits it ([`admitted_by_its_firewall`]), with the one set of options every
/// login of the tests takes ([`ssh_command`]'s) -- no host key kept or
/// asked about, the machine's being made anew with each build, no prompt,
/// and a bound on connecting. Its input and output are the caller's to set.
pub(crate) fn ssh_as(user: &str, port: u16, key: &Path, script: &str) -> Command {
    let _ = admitted_by_its_firewall(port);
    let mut ssh = atomos_testkit::run::command("ssh");
    ssh.args(ssh_arguments(user, port, key, script));
    ssh
}

/// `ssh` as `user` to the machine reached through `port`, by `key`, with
/// `script` to run, as a session on the connection kept for them
/// ([`connection::kept_session`]), which spends nothing of the firewall's
/// allowance where one stands: for a command its caller reads while it
/// runs. The session's place is the caller's until it drops what comes
/// with the command, which it does once the command has ended on the
/// machine: sshd counts a session until then, whether its client is there
/// or not. Its input and output are the caller's to set.
///
/// # Errors
///
/// Why no connection could be made ([`connection::kept_session`]).
pub(crate) fn kept_ssh_as(
    user: &str,
    port: u16,
    key: &Path,
    script: &str,
) -> Result<(Command, connection::KeptSession), String> {
    let session = connection::kept_session(user, port, key)?;
    let mut ssh = atomos_testkit::run::command("ssh");
    ssh.args(session.arguments(user, script))
        .current_dir(session.directory());
    Ok((ssh, session))
}

/// How long after its first a dropped SYN is sent again, in seconds, by
/// slirp -- QEMU's user network, through which every login of a test
/// reaches its machine, all from the one address 10.0.2.2: its first
/// retransmission timeout is six seconds (libslirp's `tcp_timer`, half of
/// four times `TCPTV_SRTTDFLT`'s three), doubled after each repeat, so the
/// first repeat goes six seconds after the SYN and the second eighteen.
const SYN_AGAIN: [u64; 2] = [6, 18];

/// How long a machine may take to say its banner once its SSH server took
/// the connection: one more first timeout of slirp's, for a guest that is
/// slow under the load of a full effect stage.
const BANNER: u64 = 6;

/// How long a client waits for a machine's banner, in seconds. The product
/// limits new SSH connections from one address to 30 a minute with a burst
/// of 5 (the firewall's `update @ssh.<net> { ip saddr limit rate over
/// 30/minute burst 5 packets }`, one more allowed every two seconds, and one
/// past it refused with a reset).
/// Every connection of a test's waits its turn first
/// ([`admitted_by_its_firewall`]), as this side reckons it; where the
/// reckoning and the machine's clock part -- a machine that stood still
/// counts its allowance by its own clock -- the connection is reset, which
/// ends its client at once. A SYN the machine loses slirp sends again six
/// seconds later, and a build host can stand still for seconds on
/// top of that -- 6.5 s on two build hosts in the look on 8d0b2706f7
/// (2026-12-28), five machines' logins on one of them ending in the same
/// half second -- and a bound of ten seconds gave up inside six and six and
/// a half, without a word through `-q`. The bound is the second
/// repeat's eighteen seconds, or one repeat and a stall three times the one
/// measured, and the banner's six.
const CONNECT_WITHIN: u64 = SYN_AGAIN[1] + BANNER;

/// [`CONNECT_WITHIN`] as SSH's option, which every login of the tests
/// takes, here and where a test makes its own client.
pub(crate) const CONNECT_TIMEOUT: &str = "ConnectTimeout=24";

/// What every client here connects to `port` with: the machine's host key
/// taken unseen, nothing asked, the one key given alone, and the bound on
/// connecting [`CONNECT_TIMEOUT`].
pub(crate) fn client_options(port: u16) -> Vec<String> {
    [
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "BatchMode=yes",
        "-o",
        CONNECT_TIMEOUT,
        "-o",
        "IdentitiesOnly=yes",
    ]
    .iter()
    .map(|word| (*word).to_owned())
    .chain([format!("-oPort={port}")])
    .collect()
}

/// SFTP, as `user` through `port` with `key`, running the commands of the
/// file `batch`, on a connection of its own -- SFTP is its subject
/// ([`Anew::Login`]) -- once the machine's firewall admits it, within
/// [`Timeout::Scenario`]: whether it ended well, and what it said on each
/// stream -- and, where it did not end well, how it ended ([`said`]) and
/// why it had a connection of its own.
///
/// # Panics
///
/// Where sftp cannot be started, or has not ended within its bound.
pub(crate) fn moved_by_sftp(user: &str, port: u16, key: &Path, batch: &Path) -> (bool, String) {
    let turn = admitted_by_its_firewall(port);
    let began = Instant::now();
    let out = atomos_testkit::run::Run::new("sftp")
        .args([OsStr::new("-i"), key.as_os_str()])
        .args(client_options(port))
        .args([OsStr::new("-b"), batch.as_os_str()])
        .args([format!("{user}@127.0.0.1")])
        .timeout(Timeout::Scenario)
        .output()
        .unwrap_or_else(|why| {
            panic!(
                "sftp runs, which the effect stage checks is installed, and ends: {}",
                atomos_error::said(&why)
            )
        });
    let well = out.status.success();
    let mut told = said("sftp", &out, well, began.elapsed());
    if !well {
        told.push_str(&said_of_its_own(Anew::Login, turn.waited()));
    }
    (well, told)
}

/// What a client of a login said, its output and then its errors byte for
/// byte -- the answer its caller reads where the login ended `well` -- and,
/// where it did not, how the client ended after it: its status -- its exit
/// code, or the signal that ended it -- and how long it ran, so that a
/// login that failed without a word is told from one that was ended, and
/// from one that waited out its connection's bound.
fn said(client: &str, out: &Output, well: bool, took: Duration) -> String {
    let mut said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !well {
        said.push_str(&how_it_ended(client, out.status, took));
    }
    said
}

/// How a client of a login ended, said after what it said: its status and
/// how long it ran.
fn how_it_ended(client: &str, status: ExitStatus, took: Duration) -> String {
    format!(
        "\n({client} ended with {status} after {:.2} s)",
        took.as_secs_f64()
    )
}

/// What `script` says, run by `user` in a login through `port` with `key`,
/// and whether the login ended as the script did: a session on the
/// connection kept for them ([`connection::kept_session`]), made where none is kept
/// or the one kept has ended. A login that did not end well says after what
/// it said how its client ended and how long it ran ([`said`]), and where
/// ssh itself failed, how the connection under it stands -- or why none
/// could be made.
pub(crate) fn logged_in_as(user: &str, port: u16, key: &Path, script: &str) -> (bool, String) {
    let ran = ran_as(user, port, key, script, (Timeout::Scenario, None), &[]);
    (ran.well, ran.said())
}

/// [`logged_in_as`] on a connection of its own, made for this one login
/// once the machine's firewall admits it, for the reason `because` -- the
/// login itself, or its session, the test's subject.
pub(crate) fn logged_in_anew(
    user: &str,
    port: u16,
    key: &Path,
    script: &str,
    because: Anew,
) -> (bool, String) {
    let ran = ran_as(
        user,
        port,
        key,
        script,
        (Timeout::Scenario, Some(because)),
        &[],
    );
    (ran.well, ran.said())
}

/// What `script` writes, as it writes it -- bytes, which need be no text --
/// run by `user` through `port` with `key` within `within`, on the
/// connection kept for them.
///
/// # Panics
///
/// Where the login or the script fails, or does not end in time.
pub(crate) fn output_as(
    user: &str,
    port: u16,
    key: &Path,
    script: &str,
    within: Timeout,
) -> Vec<u8> {
    let ran = ran_as(user, port, key, script, (within, None), &[]);
    assert!(
        ran.well,
        "{user}: {script}:\n{}{}",
        String::from_utf8_lossy(ran.out.as_ref().map_or(&[][..], |out| &out.stderr)),
        ran.after
    );
    ran.out.map_or_else(Vec::new, |out| out.stdout)
}

/// What a login run to its end came to: its client's output -- none where
/// no connection could be kept for it -- whether it ended well, and, where
/// it did not, what is said after its streams.
struct LoginRan {
    /// What the client said on each stream, and how it ended.
    out: Option<Output>,
    /// Whether the client and the script ended well.
    well: bool,
    /// How the client ended and how long it ran, how the connection under
    /// it stands, or why none could be made: empty where it ended well.
    after: String,
}

impl LoginRan {
    /// Its output and then its errors, byte for byte, and what is said
    /// after them.
    fn said(&self) -> String {
        let (stdout, stderr) = self
            .out
            .as_ref()
            .map_or((&[][..], &[][..]), |out| (&out.stdout[..], &out.stderr[..]));
        format!(
            "{}{}{}",
            String::from_utf8_lossy(stdout),
            String::from_utf8_lossy(stderr),
            self.after
        )
    }
}

/// `script` run to its end in a login of `user`'s through `port` with
/// `key`, within `within`, `input` typed on its standard input: on the
/// connection kept for them, or, for a reason `anew` gives, on one of its
/// own once the machine admits it.
///
/// # Panics
///
/// Where SSH cannot be started, or has not ended within `within`.
fn ran_as(
    user: &str,
    port: u16,
    key: &Path,
    script: &str,
    (within, anew): (Timeout, Option<Anew>),
    input: &[u8],
) -> LoginRan {
    let (directory, arguments, session, turn) = match anew {
        Some(_) => {
            let turn = admitted_by_its_firewall(port);
            (
                None,
                ssh_arguments(user, port, key, script),
                None,
                Some(turn),
            )
        }
        None => match connection::kept_session(user, port, key) {
            Ok(session) => (
                Some(session.directory().to_owned()),
                session.arguments(user, script),
                Some(session),
                None,
            ),
            Err(unkept) => {
                return LoginRan {
                    out: None,
                    well: false,
                    after: unkept,
                };
            }
        },
    };
    let began = Instant::now();
    let mut ssh = atomos_testkit::run::Run::new("ssh")
        .args(arguments)
        .input(input);
    if let Some(directory) = directory {
        ssh = ssh.current_dir(directory);
    }
    let out = ssh.timeout(within).output().unwrap_or_else(|why| {
        panic!(
            "ssh runs, which the effect stage checks is installed, and ends: {}",
            atomos_error::said(&why)
        )
    });
    let well = out.status.success();
    let mut after = String::new();
    if !well {
        after.push_str(&how_it_ended("ssh", out.status, began.elapsed()));
        match (&session, anew) {
            (Some(session), _) if failed_itself(out.status) => after.push_str(&session.told()),
            (_, Some(because)) => after.push_str(&said_of_its_own(
                because,
                turn.as_ref()
                    .map_or(Duration::ZERO, connection::Turn::waited),
            )),
            _ => {}
        }
    }
    LoginRan {
        out: Some(out),
        well,
        after,
    }
}

/// Whether ssh itself failed rather than the script: its own exit code,
/// 255, or a signal.
fn failed_itself(status: ExitStatus) -> bool {
    status.code().is_none_or(|code| code == 255)
}

/// What a login on a connection of its own that failed says of it: why it
/// had one, and its wait for the machine's firewall.
fn said_of_its_own(because: Anew, waited: Duration) -> String {
    format!(
        "\n(on a connection of its own, as {}{})",
        because.said(),
        waited_for_the_limit(waited)
    )
}

/// What SSH is given to run `script` in a login of `user`'s through `port`
/// with `key` on a connection of its own: the one way every such login of
/// this module's is made, its options [`client_options`].
fn ssh_arguments(user: &str, port: u16, key: &Path, script: &str) -> Vec<OsString> {
    let mut arguments = connection(port, key);
    arguments.extend([format!("{user}@127.0.0.1"), script.to_owned()].map(OsString::from));
    arguments
}

/// [`logged_in_as`], `input` handed to the script on its standard input.
pub(crate) fn handed_as(
    user: &str,
    port: u16,
    key: &Path,
    script: &str,
    input: &[u8],
) -> (bool, String) {
    let ran = ran_as(user, port, key, script, (Timeout::Scenario, None), input);
    (ran.well, ran.said())
}

/// What a person sees as `user`'s interactive login through `port` with
/// `key` begin with, on a terminal of a connection of its own -- the
/// greeting is shown once a connection, at its session's start
/// ([`Anew::Login`]) -- made once the machine's firewall admits it:
/// everything sshd and the login's shell
/// print until `shown` has appeared, when the login is ended by `exit`, and
/// what ssh said of the login after it, `\r\n` read as `\n`. sshd shows what
/// PAM's session modules said -- the message of the day among it -- before
/// the shell starts, and only to an interactive login on a terminal: a
/// login with a command is shown none.
pub(crate) fn greeted(user: &str, port: u16, key: &Path, shown: &str) -> String {
    use std::io::Write as _;
    use std::sync::mpsc::RecvTimeoutError;
    let turn = admitted_by_its_firewall(port);
    let mut ssh = ssh_command(port, key);
    // A terminal, though this side has none: sshd's login on a pty.
    ssh.args(["-tt", &format!("{user}@127.0.0.1")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut ssh = ssh
        .spawn()
        .expect("ssh runs; the effect stage checks that it is installed");
    let mut input = ssh.stdin.take().expect("its input");
    let mut output = ssh.stdout.take().expect("its output");
    // Read as it comes, by a thread of its own, so that the login is ended
    // the moment what is awaited has been shown; the thread's end, at the
    // end of ssh's output, is ssh's.
    let (sender, received) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut chunk = [0_u8; 4096];
        while let Ok(read @ 1..) = output.read(&mut chunk) {
            if sender.send(chunk[..read].to_vec()).is_err() {
                break;
            }
        }
    });
    // Read whole, so that a `\r\n` two reads split is still one line's end.
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).replace("\r\n", "\n");
    let mut bound = atomos_testkit::run::Bound::new(ssh.id(), Timeout::Boot);
    let mut bytes = Vec::new();
    let mut not_shown = None;
    while !text(&bytes).contains(shown) {
        let rest = match bound.rest() {
            Ok(rest) => rest,
            Err(overrun) => {
                not_shown = Some(overrun.to_string());
                break;
            }
        };
        match received.recv_timeout(rest) {
            Ok(chunk) => bytes.extend(chunk),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    // Greeted, or not to be: counted by now.
    drop(turn);
    let _ = input.write_all(b"exit\n");
    drop(input);
    let ended = atomos_testkit::run::ended(&ssh, Timeout::Boot).unwrap_or(false);
    let _ = ssh.wait();
    let _ = reader.join();
    bytes.extend(received.try_iter().flatten());
    let mut errors = String::new();
    if let Some(mut stderr) = ssh.stderr.take() {
        let _ = stderr.read_to_string(&mut errors);
    }
    let mut said = text(&bytes);
    said.push_str(&text(errors.as_bytes()));
    if let Some(overrun) = not_shown {
        said.push_str("\n(what was awaited was not shown: ");
        said.push_str(&overrun);
        said.push(')');
    }
    if !ended {
        said.push_str("\n(the login did not end at its exit, and ssh was killed)");
    }
    said
}

/// SSH, with `key`, to `port`, and no question asked of anybody: the
/// destination and what to run are the caller's.
fn ssh_command(port: u16, key: &Path) -> Command {
    let mut ssh = atomos_testkit::run::command("ssh");
    ssh.args(connection(port, key));
    ssh
}

/// What SSH is given to connect to `port` with `key`, before the
/// destination: quiet, the key, and its options [`client_options`].
fn connection(port: u16, key: &Path) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = vec!["-q".into(), "-i".into(), key.into()];
    arguments.extend(client_options(port).into_iter().map(OsString::from));
    arguments
}

/// A login of an account's held open over SSH until it is [`ended`], on a
/// connection of its own -- its session, its scope, is its subject
/// ([`Anew::Session`]): what keeps the account's slice. logind removes an account's slice -- its
/// service manager, every unit of it and every counter of the kernel's for
/// it with it -- `UserStopDelaySec=` (systemd's default, ten seconds, which
/// atomos leaves) after the account's last login ended, whatever its
/// manager still runs, and makes it anew, its counters at nought, at its
/// next one: a test that reads the slice in several logins, one after
/// another, reads one slice only while a login holds it between them.
///
/// [`ended`]: HeldLogin::ended
pub(crate) struct HeldLogin {
    /// SSH, whose command waits for the end of what it is given.
    ssh: Child,
    /// What SSH gives the command: closed, it ends the login.
    input: Option<ChildStdin>,
    /// The login's control group as the login said it.
    scope: String,
}

impl HeldLogin {
    /// A login of `user`'s through `port` with `key`, held open once it said
    /// its control group.
    pub(crate) fn opened(user: &str, port: u16, key: &Path) -> Self {
        let mut ssh = ssh_as(
            user,
            port,
            key,
            "sed 's/^0:://' /proc/self/cgroup; exec cat >/dev/null",
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("ssh runs; the effect stage checks that it is installed");
        let input = ssh.stdin.take();
        let mut scope = String::new();
        BufReader::new(ssh.stdout.take().expect("its output"))
            .read_line(&mut scope)
            .expect("what the login says");
        let scope = scope.trim_end().to_owned();
        let mut held = Self { ssh, input, scope };
        if !(held.scope.starts_with("/user.slice/user-") && held.scope.contains(".slice/session-"))
        {
            let (status, said) = held.finished();
            panic!(
                "{user}'s login did not say its scope ({:?}); SSH ended {status}: {said}",
                held.scope
            );
        }
        held
    }

    /// The login's control group, as the login said it:
    /// `/user.slice/user-<uid>.slice/session-<n>.scope`.
    pub(crate) fn scope(&self) -> &str {
        &self.scope
    }

    /// The login ended by the end of its input, as a login ends: its command
    /// done and SSH with it, both successfully.
    pub(crate) fn ended(mut self) {
        let (status, said) = self.finished();
        assert!(
            status.success(),
            "the login of {} ended {status}: {said}",
            self.scope
        );
    }

    /// The end of the login's input, and how SSH ended then, with all it
    /// said of the login -- read to its end before SSH is waited for.
    fn finished(&mut self) -> (ExitStatus, String) {
        drop(self.input.take());
        let mut said = String::new();
        if let Some(mut errors) = self.ssh.stderr.take() {
            errors
                .read_to_string(&mut said)
                .expect("what SSH said of the login");
        }
        let status = self.ssh.wait().expect("ssh is waited for");
        (status, said)
    }
}

impl Drop for HeldLogin {
    /// A login a failed test leaves is ended with SSH.
    fn drop(&mut self) {
        if matches!(self.ssh.try_wait(), Ok(None)) {
            let _ = self.ssh.kill();
            let _ = self.ssh.wait();
        }
    }
}

/// `bytes` written as `user`'s file at `path` on the machine reached
/// through `port`, by `key`.
pub(crate) fn written_as(user: &str, port: u16, key: &Path, path: &str, bytes: &[u8]) {
    let (written, said) = handed_as(user, port, key, &format!("cat > {path}"), bytes);
    assert!(written, "{path} not written: {said}");
}

/// The memory the machine to log in to is booted with
/// ([`a_machine_to_log_in_to`]), in mebibytes: a gibibyte, what a test of
/// it declares its machine at (`atomos_testkit::qemu::Machines`).
pub(crate) const MEMORY: NonZeroU64 = machine::mebibytes(1024);

/// The machine of [`BOUNDED_CONFIGURATION`], built with a key of its own and
/// booted with a gibibyte ([`MEMORY`]), once every claim it makes held and
/// `ada` can log in -- and root, by the key its build made it: the machine,
/// the port its SSH is reached at, and `ada`'s key.
pub(crate) fn a_machine_to_log_in_to(at: &Path) -> (Machine, u16, PathBuf) {
    a_machine_of_its_project_to_log_in_to(at, MEMORY, |_| ())
}

/// [`a_machine_to_log_in_to`], booted with `memory`, its project in `at`
/// changed by `told` before the build: what else it holds -- a machine
/// beside, its administrators. A machine of a project with an administrator
/// is held to the memory its image needs (decision 0099), which a gibibyte
/// is less than.
pub(crate) fn a_machine_of_its_project_to_log_in_to(
    at: &Path,
    memory: NonZeroU64,
    told: impl FnOnce(&Path),
) -> (Machine, u16, PathBuf) {
    let (machine, port, key) = a_machine_of_its_project_started(at, memory, told);
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    it_handed_over(&said);
    for claim in [
        "memory:logins/session",
        "memory:logins/tmp",
        "memory:logins/var_tmp",
        "memory:logins/dev_shm",
        "memory:logins/each",
        "memory:logins/bounded",
        "memory:logins/swap",
        "memory:logins/account",
    ] {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(said.transcript())
        );
    }
    every_claim_it_makes_about_itself(&said, &[], 20);

    let until = std::time::Instant::now() + Timeout::Boot.duration();
    while !logged_in(port, &key, "true").0 {
        assert!(
            std::time::Instant::now() < until,
            "nobody could log in:\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): ada's first login over ssh after the boot, asked again every three seconds; the event it should wait on instead: systemd-user-sessions' start, which lifts /run/nologin for every user but root, on the serial console (the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once), after which the login is asked once"
        )]
        std::thread::sleep(Duration::from_secs(3));
    }
    // And root, by the key its build made it (Q-178), kept in the keys
    // directory the build was given.
    let (root, said) = logged_in_as("root", port, &at.join("keys/ssh-root"), "id -u");
    assert!(root && said.trim() == "0", "root did not log in: {said}");
    (machine, port, key)
}

/// The machine of [`a_machine_of_its_project_to_log_in_to`], built and
/// started, and nothing waited for: what a test that acts while it starts
/// is handed -- the machine, the port its SSH is reached at, and `ada`'s
/// key.
pub(crate) fn a_machine_of_its_project_started(
    at: &Path,
    memory: NonZeroU64,
    told: impl FnOnce(&Path),
) -> (Machine, u16, PathBuf) {
    let key = at.join("key");
    let made = atomos_testkit::run::command("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "bounded@test", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made");
    let public = std::fs::read_to_string(at.join("key.pub")).expect("its public half");
    let configuration = changed_in_its_project(at, BOUNDED_CONFIGURATION, |fixture| {
        edited(&fixture, EXAMPLE_KEY, public.trim())
    });
    told(at);
    build_from(at, &configuration.display().to_string());
    its_raw_disk(at);

    // Not restricted: a restricted user network hands out no name server,
    // and the machine claims it was told one.
    let (machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            at,
            // On its image's floor: a plane's, where `told` made its
            // project a managed one.
            &on_what_it_needs(
                at,
                machine::Machine {
                    memory,
                    disks: vec![booted_from(&started_from(at))],
                    cards: vec![card("52:54:00:00:04:02", Some(0x10), network)],
                    ports: vec![asked(at)],
                    ..described(at)
                },
            ),
        )
    });
    (machine, port, key)
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::process::ExitStatusExt as _;
    use std::path::Path;
    use std::process::{ExitStatus, Output};
    use std::time::Duration;

    use super::{CONNECT_TIMEOUT, CONNECT_WITHIN, said, ssh_arguments, ssh_as};

    /// The bound on connecting is said as SSH reads it, and is slirp's
    /// second repeat of a SYN and a banner.
    #[test]
    fn the_bound_on_connecting_is_a_second_repeat_of_a_syn_and_a_banner() {
        assert_eq!(CONNECT_TIMEOUT, format!("ConnectTimeout={CONNECT_WITHIN}"));
    }

    /// A login that ended well says its client's output and then its
    /// errors byte for byte, nothing added -- the answer its callers read
    /// -- and one that did not -- an exit code, a signal, or its input not
    /// taken -- says after them how its client ended and how long it ran.
    #[test]
    fn a_login_that_ended_well_says_its_answer_alone_and_another_how_it_ended() {
        let out = |status: i32| Output {
            status: ExitStatus::from_raw(status),
            stdout: b"pubkeyacceptedalgorithms ssh-ed25519\n".to_vec(),
            stderr: b"a warning\n".to_vec(),
        };
        let took = Duration::from_millis(10_860);
        let answer = "pubkeyacceptedalgorithms ssh-ed25519\na warning\n";
        assert_eq!(said("ssh", &out(0), true, took), answer);
        assert_eq!(
            said("ssh", &out(255 << 8), false, took),
            format!("{answer}\n(ssh ended with exit status: 255 after 10.86 s)")
        );
        assert_eq!(
            said("sftp", &out(15), false, took),
            format!("{answer}\n(sftp ended with signal: 15 (SIGTERM) after 10.86 s)")
        );
        assert_eq!(
            said("ssh", &out(0), false, took),
            format!("{answer}\n(ssh ended with exit status: 0 after 10.86 s)"),
            "its input not taken"
        );
    }

    /// Every login the module makes -- one run to its end, one held open --
    /// is made by one list of SSH's arguments: the key, no question asked
    /// of anybody, the port forwarded to the machine on the build host's
    /// loopback, the account, and the script last.
    #[test]
    fn every_login_is_made_by_one_list_of_arguments() {
        let key = Path::new("keys/ssh-root");
        let arguments = ssh_arguments("root", 2222, key, "id -u");
        let said: Vec<&OsStr> = arguments.iter().map(OsString::as_os_str).collect();
        assert_eq!(
            said[..3],
            [OsStr::new("-q"), OsStr::new("-i"), key.as_os_str()]
        );
        for (option, value) in [("-o", "BatchMode=yes"), ("-o", "IdentitiesOnly=yes")] {
            assert!(
                said.windows(2)
                    .any(|pair| pair == [OsStr::new(option), OsStr::new(value)]),
                "{option} {value}: {said:?}"
            );
        }
        assert!(said.contains(&OsStr::new("-oPort=2222")), "{said:?}");
        assert_eq!(
            said[said.len() - 2..],
            [OsStr::new("root@127.0.0.1"), OsStr::new("id -u")]
        );
        let held = ssh_as("root", 2222, key, "id -u");
        assert_eq!(held.get_args().collect::<Vec<_>>(), said);
    }
}
