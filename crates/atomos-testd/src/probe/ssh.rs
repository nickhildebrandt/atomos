// SPDX-License-Identifier: Apache-2.0

//! Logins: an account logged in to with the key the build made it, as the
//! operator logs in (Q-159) -- running a command, or as a person does, on a
//! terminal, where what the login shows before its prompt is read.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_secret::SecretString;
use atomos_test_answer::unescape;

use super::audits::Asker;
use super::{PATIENCE, Prober, RUN};
use crate::answer::{Answer, Outcome, Ran, Running, value};

/// What starts a login: the program and its arguments, given its standard
/// input, output and error ([`crate::answer::talk_to`]).
pub(super) type Start<'a> = &'a dyn Fn(&[&str]) -> Result<Running, String>;

/// How long a login told `exit` is given to end -- its shell's exit and the
/// server's close of the connection, which take a machine well under a
/// second -- before it is ended.
const ENDING: Duration = Duration::from_secs(10);

/// How long a person's login is read for its greeting: what is left of
/// [`PATIENCE`], one probe's whole time, once [`ENDING`] is kept for its
/// end -- so that a login that never greets ends within one probe's time
/// too.
const READING: Duration = PATIENCE.saturating_sub(ENDING);

impl Prober {
    /// Whether `account` logs in from `network`, with the key the build made
    /// it, as the operator does: its client run by `ask`.
    pub(super) fn as_the_operator(&self, network: &str, account: &str, ask: Asker<'_>) -> Answer {
        match self.logging_in(network, account) {
            Ok((namespace, address, key)) => logged_in((namespace, address), account, key, ask),
            Err(unasked) => unasked,
        }
    }

    /// Whether `account`'s login from `network`, with the key the build made
    /// it, made as a person makes one -- on a terminal, running no command
    /// -- is greeted with `greeting`: started by `start`, read for
    /// [`READING`] at most and given [`ENDING`] to end, [`PATIENCE`] in all.
    pub(super) fn as_a_person(
        &self,
        (network, account): (&str, &str),
        greeting: &str,
        start: Start<'_>,
    ) -> Answer {
        match self.logging_in(network, account) {
            Ok((namespace, address, key)) => {
                let argv = client(namespace, key, "-tt", &format!("{account}@{address}"), &[]);
                let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
                greeted(&argv, greeting, start, READING)
            }
            Err(unasked) => unasked,
        }
    }

    /// Where `account` logs in from on `network`: the namespace the prober
    /// stands in there, the machine's address there, and the key the test
    /// was handed for the account -- or the claim's answer, not asked, and
    /// why.
    fn logging_in(&self, network: &str, account: &str) -> Result<(&str, Ipv4Addr, &Path), Answer> {
        let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
        match (self.approach(network, network), self.logins.get(account)) {
            (Ok((from, address)), Some(key)) => Ok((&from.namespace, address, key)),
            (Err(why), _) => Err(unasked(why)),
            (_, None) => Err(unasked(format!(
                "the test was handed no key of {account}'s: `atomos test` hands the one the build \
                 kept in the keys directory, ssh-{account}, and an image's with --keys"
            ))),
        }
    }
}

/// The keys the accounts log in with, as the test hands them -- an account
/// and its private half a line, escaped -- each written where only root
/// reads it, as `ssh` takes no key others can: by the account's name.
pub(super) fn keys(handed: &str) -> Result<BTreeMap<String, PathBuf>, String> {
    keys_in(handed, &Path::new(RUN).join("logins"))
}

/// [`keys`], written in `directory`: nothing where none is handed, and
/// nothing at all where a line is no account and key.
fn keys_in(handed: &str, directory: &Path) -> Result<BTreeMap<String, PathBuf>, String> {
    let logins = logins(handed)?;
    let mut out = BTreeMap::new();
    if logins.is_empty() {
        return Ok(out);
    }
    crate::restricted::directory(directory)?;
    for (account, key) in logins {
        let file = directory.join(&account);
        crate::restricted::file(&file, key.expose_secret().as_bytes())?;
        out.insert(account, file);
    }
    Ok(out)
}

/// Each account and its private half, as the test hands them: an account,
/// a tab and the key escaped as the claims are, a line each. A line that is
/// no account and key is said by its number alone, since what it holds may
/// be a key.
fn logins(handed: &str) -> Result<Vec<(String, SecretString)>, String> {
    if handed.trim().is_empty() {
        return Ok(Vec::new());
    }
    handed
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.is_empty())
        .map(|(index, line)| match line.split_once('\t') {
            Some((account, key)) => Ok((account.to_owned(), SecretString::from(unescape(key)))),
            None => Err(format!(
                "logins: line {} is no account and its key, apart by a tab",
                index + 1
            )),
        })
        .collect()
}

/// The SSH client that logs in to `at`, `account@address`, from inside
/// `namespace` with `key` alone, as the operator does -- no other key, no
/// question asked, and the server's host key not asked about: that is what
/// the machine's own claims ask of it -- `how`: with no input, `-n`, or on
/// a terminal, `-tt`; then `command`, where it runs one.
fn client(namespace: &str, key: &Path, how: &str, at: &str, command: &[&str]) -> Vec<String> {
    let key = key.to_string_lossy();
    [
        "ip",
        "netns",
        "exec",
        namespace,
        "ssh",
        how,
        "-i",
        &key,
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "LogLevel=ERROR",
        at,
    ]
    .into_iter()
    .chain(command.iter().copied())
    .map(str::to_owned)
    .collect()
}

/// Whether `account` logs in to the SSH server at `address` with the key in
/// `key`, from inside `namespace`, as the operator does -- its client run
/// by `ask` within [`PATIENCE`]: the server is asked who it let in, and
/// says the account.
fn logged_in(
    (namespace, address): (&str, Ipv4Addr),
    account: &str,
    key: &Path,
    ask: Asker<'_>,
) -> Answer {
    let argv = client(
        namespace,
        key,
        "-n",
        &format!("{account}@{address}"),
        &["id", "-un"],
    );
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let ran = ask(&argv, PATIENCE).map_err(Answer::from);
    let_in_as(account, address, ran.as_ref().map_err(Clone::clone))
}

/// The answer to whether the SSH server at `address` let `account` in, by
/// what `ssh ... id -un` did -- whether it worked, what it printed: the
/// account the server let in, which is the raw answer where it is
/// `account`, and all it said ([`unlogged`]) -- or why it could not be run.
fn let_in_as(account: &str, address: Ipv4Addr, ran: Result<&Ran, Answer>) -> Answer {
    match ran {
        Ok(ran) if ran.worked && ran.printed.trim() == account => {
            Answer::Ok(value(ran.printed.trim()))
        }
        Ok(ran) => unlogged(
            ran.code(),
            ran.complained(),
            format!(
                "{account} did not log in at {address} with the key the build made: {}",
                ran.said.trim()
            ),
        ),
        Err(unasked) => unasked,
    }
}

/// The answer to a login that did not end in the account's name, `why`
/// said: as ssh says it was turned away or met no answer where ssh itself
/// failed, exiting `code` 255 -- with the command's status where it ran
/// one, so that what a command that ran complained of is never ssh turned
/// away -- and another answer else.
fn unlogged(code: Option<i32>, complained: &str, why: String) -> Answer {
    match turned_away(complained) {
        Some(Outcome::Silent) if code == Some(SSH_FAILED) => Answer::Silent(why),
        Some(_) if code == Some(SSH_FAILED) => Answer::Refused(why),
        _ => Answer::Failed(why),
    }
}

/// The status ssh(1) exits with where ssh itself failed -- its
/// connection, or the login -- rather than the command it ran.
const SSH_FAILED: i32 = 255;

/// How `ssh` says on its standard error that it was not let in, where it
/// says so: no answer where its connection, or the server's greeting, timed
/// out; a refusal where the server, or the way to it, turned it away -- a
/// connection refused, reset or closed, no route, the key not taken. None
/// where it said neither: it was let in, and what it ran answered
/// otherwise. Read here alone, where ssh's output is.
fn turned_away(complained: &str) -> Option<Outcome> {
    const REFUSALS: [&str; 7] = [
        "connection refused",
        "connection reset",
        "connection closed",
        "no route to host",
        "network is unreachable",
        "permission denied",
        "received disconnect",
    ];
    let lines: Vec<String> = complained.lines().map(str::to_ascii_lowercase).collect();
    if lines.iter().any(|line| line.contains("timed out")) {
        Some(Outcome::Silent)
    } else if lines
        .iter()
        .any(|line| REFUSALS.iter().any(|refusal| line.contains(refusal)))
    {
        Some(Outcome::Refused)
    } else {
        None
    }
}

/// Whether the login `argv` starts, by `start`, is greeted with `greeting`:
/// what it shows, `\r\n` read as `\n` as a terminal ends its lines, holds
/// the greeting whole within `patience`. It fails saying what was shown,
/// and what the login complained of.
fn greeted(argv: &[&str], greeting: &str, start: Start<'_>, patience: Duration) -> Answer {
    match shown(argv, greeting, start, patience) {
        Ok((shown, _)) if shown.contains(greeting) => Answer::Ok(value(greeting)),
        Ok((shown, complained)) => Answer::Failed(format!(
            "the login was not greeted with\n{greeting}--- it showed\n{shown}\n--- and \
             complained of\n{complained}"
        )),
        Err(why) => Answer::Failed(why),
    }
}

/// What the login `argv` starts shows, `\r\n` read as `\n`, and what it
/// complained of: read as it comes, by a thread of its own, until
/// `greeting` is there, its output ends or `patience` is spent -- and only
/// then is it told `exit`, so that nothing its terminal echoes comes before
/// the greeting -- and what it shows after, until it has ended: by itself
/// within [`ENDING`], or ended then.
fn shown(
    argv: &[&str],
    greeting: &str,
    start: Start<'_>,
    patience: Duration,
) -> Result<(String, String), String> {
    use std::io::{Read as _, Write as _};

    let until = Instant::now() + patience;
    let mut login = start(argv)?;
    let (Some(mut input), Some(mut output), Some(mut errors)) =
        (login.input(), login.output(), login.errors())
    else {
        return Err("a login started without its standard streams".to_owned());
    };
    let (sender, received) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut chunk = [0_u8; 4096];
        // Read to the end whoever waits: a login is ended within its
        // bounds, and its output closes with it.
        while let Ok(read @ 1..) = output.read(&mut chunk) {
            let _ = sender.send(chunk[..read].to_vec());
        }
    });
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).replace("\r\n", "\n");
    let mut bytes = Vec::new();
    while !text(&bytes).contains(greeting) {
        match received.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(chunk) => bytes.extend(chunk),
            Err(_) => break,
        }
    }
    let _ = input.write_all(b"exit\n");
    drop(input);
    let _ended = login.waited(ENDING);
    // Its output closed with its end: what the thread read is all there is.
    let _ = reader.join();
    bytes.extend(received.try_iter().flatten());
    let mut complained = String::new();
    let _ = errors.read_to_string(&mut complained);
    Ok((text(&bytes), complained))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io::Write as _;
    use std::net::Ipv4Addr;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
    use std::path::Path;
    use std::time::Duration;

    use atomos_test_answer::escape;
    use atomos_testkit::timeout::Timeout;

    use super::super::tests::{Done, beside_on_lab, on_lan, ran};
    use super::{
        ENDING, PATIENCE, READING, Start, client, greeted, keys, keys_in, let_in_as, logins,
        turned_away, unlogged,
    };
    use crate::answer::{Answer, Outcome, Running, Unran, talk_to, value};

    /// The greeting the stand-ins are asked for.
    const GREETING: &str = "Machine: gw\n System: atomos 1.0.0\n";

    /// A login that a shell stands for, running `script`: its terminal's
    /// lines ended by `\r\n`, as a terminal ends them.
    fn standing_in(script: &'static str) -> impl Fn(&[&str]) -> Result<Running, String> {
        move |_| talk_to(&["sh", "-c", script])
    }

    /// Requirement: roadmap M18.55, the greeting is asked as a person meets
    /// it: logged in from the network's namespace, with the account's key
    /// alone, on a terminal, running no command. Technique: the login a
    /// prober on `lan` starts, recorded, and a stand-in that greets.
    /// Oracle: ssh(1)'s options, and the stand-in's greeting read whole.
    #[test]
    fn a_person_s_login_is_made_on_a_terminal_and_read_for_its_greeting() {
        let started = RefCell::new(Vec::new());
        let greets = standing_in(
            "printf 'Machine: gw\\r\\n System: atomos 1.0.0\\r\\nnick@gw:~$ '; read line; \
             printf '%s\\r\\nlogout\\r\\n' \"$line\"",
        );
        let start = |argv: &[&str]| {
            started.borrow_mut().push(argv.join(" "));
            greets(argv)
        };
        let answer = on_lan().as_a_person(("lan", "nick"), GREETING, &start);
        assert_eq!(answer, Answer::Ok(value(GREETING)));
        assert_eq!(
            started.into_inner(),
            [
                "ip netns exec probe0 ssh -tt -i /run/atomos-probe/logins/nick -o BatchMode=yes -o \
              IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o \
              ConnectTimeout=10 -o LogLevel=ERROR nick@192.0.2.1"
            ]
        );
    }

    /// Requirement: roadmap M18.55, a login greeted otherwise fails, saying
    /// what it showed and what it complained of. Technique: error guessing
    /// -- Debian's text in its place, a login that shows nothing within its
    /// patience and is told `exit`, a program that cannot be started.
    /// Oracle: the answer, failed, with what was shown in it.
    #[test]
    fn a_login_greeted_with_another_text_or_none_fails_saying_what_it_showed() {
        let start = standing_in(
            "printf 'The programs included with the Debian GNU/Linux system\\r\\n$ '; \
             printf 'refused\\n' >&2",
        );
        let answer = greeted(&[], GREETING, &start, Timeout::Answer.duration());
        assert!(
            matches!(&answer, Answer::Failed(why) if why.contains(
                "it showed\nThe programs included with the Debian GNU/Linux system\n$ "
            ) && why.ends_with("complained of\nrefused\n")),
            "{answer:?}"
        );

        // Silent until told `exit`, which it reads and says back.
        let start = standing_in("read line; printf 'told %s\\r\\n' \"$line\"");
        let answer = greeted(&[], GREETING, &start, Duration::from_millis(200));
        assert!(
            matches!(&answer, Answer::Failed(why) if why.contains("it showed\ntold exit\n")),
            "{answer:?}"
        );

        let unstartable: Start<'_> = &|_| talk_to(&["/nonexistent/ssh"]);
        assert!(matches!(
            greeted(&[], GREETING, unstartable, Timeout::Answer.duration()),
            Answer::Failed(why) if why.contains("/nonexistent/ssh could not be started")
        ));
        // Started with nothing to talk to it by: no login to read.
        let unheard: Start<'_> = &|_| crate::answer::start(&["true"]);
        assert_eq!(
            greeted(&[], GREETING, unheard, Timeout::Answer.duration()),
            Answer::Failed("a login started without its standard streams".to_owned())
        );
    }

    /// Requirement: one probe takes at most [`PATIENCE`] (probe/mod.rs), a
    /// person's login among them: read for its greeting, then given its
    /// time to end. Technique: boundary value analysis of the two waits.
    /// Oracle: their sum, which is the probe's bound, and a read that is
    /// not cut to nothing.
    #[test]
    fn a_person_s_login_is_read_and_ended_within_one_probe_s_time() {
        assert_eq!(READING + ENDING, PATIENCE);
        assert!(READING >= ENDING, "{READING:?} to read, {ENDING:?} to end");
    }

    /// Requirement: Q-159, a login is asked only with what it needs. Technique:
    /// equivalence partitioning of what is missing. Oracle: not asked, saying
    /// why -- what no login started, the real one among them, answers.
    #[test]
    fn a_login_the_prober_cannot_make_is_not_asked_and_says_why() {
        let start: Start<'_> = &talk_to;
        let prober = on_lan();
        assert!(matches!(
            prober.as_a_person(("lan", "ada"), GREETING, start),
            Answer::Unasked(why) if why.starts_with("not asked: the test was handed no key of ada's")
        ));
        assert!(matches!(
            prober.as_a_person(("wan", "nick"), GREETING, start),
            Answer::Unasked(why) if why == "not asked: no wire is on wan"
        ));
        // The operator's login, asked the same way: nothing run.
        let ask = |argv: &[&str], _: Duration| -> Result<crate::answer::Ran, Unran> {
            panic!("{argv:?} is run for a login not asked")
        };
        assert!(matches!(
            prober.as_the_operator("lan", "ada", &ask),
            Answer::Unasked(why) if why.starts_with("not asked: the test was handed no key of ada's")
        ));
    }

    /// Verifies: M0.268, `logs-in` (Q-159). Requirement: the operator's
    /// login is made from the network's namespace with the account's one
    /// key, no other offered, running `id -un` with no input, within one
    /// probe's time, and its answer is the account the server let in.
    /// Technique: equivalence partitions of what the client did -- let the
    /// account in, was refused, could not be run -- each by an asker that
    /// records what it was asked. Oracle: ssh(1)'s options, [`PATIENCE`],
    /// and [`let_in_as`]'s answer.
    #[test]
    fn the_operator_s_login_is_run_whole_within_one_probe_s_time_and_answered_by_the_server() {
        let expected = [
            "ip",
            "netns",
            "exec",
            "probe0",
            "ssh",
            "-n",
            "-i",
            "/run/atomos-probe/logins/nick",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "LogLevel=ERROR",
            "nick@192.0.2.1",
            "id",
            "-un",
        ];
        for (answered, said) in [
            (Ok((true, "nick\n", "")), Answer::Ok(value("nick"))),
            (
                Ok((
                    false,
                    "",
                    "nick@192.0.2.1: Permission denied (publickey).\n",
                )),
                Answer::Failed(
                    "nick did not log in at 192.0.2.1 with the key the build made: \
                     nick@192.0.2.1: Permission denied (publickey)."
                        .to_owned(),
                ),
            ),
            (
                Err("ip could not be started"),
                Answer::Failed("ip could not be started".to_owned()),
            ),
        ] {
            let done = RefCell::new(Vec::new());
            let ask = |argv: &[&str], within: Duration| {
                done.borrow_mut().push(Done::Asked(
                    argv.iter().map(|word| (*word).to_owned()).collect(),
                    within,
                ));
                answered.map_or_else(
                    |why: &str| Err(Unran::Unstarted(why.to_owned())),
                    |(worked, printed, complained)| ran(worked, printed, complained),
                )
            };
            assert_eq!(on_lan().as_the_operator("lan", "nick", &ask), said);
            assert_eq!(
                done.into_inner(),
                [Done::Asked(
                    expected.iter().map(|word| (*word).to_owned()).collect(),
                    PATIENCE
                )]
            );
        }
    }

    /// Requirement: Q-159, the operator's login runs its command with no
    /// input, by the same client. Technique: the arguments built. Oracle:
    /// ssh(1)'s `-n` before the destination, and the command after it.
    #[test]
    fn the_operator_s_login_runs_its_command_by_the_same_client() {
        let argv = client(
            "probe0",
            Path::new("/k"),
            "-n",
            "root@192.0.2.1",
            &["id", "-un"],
        );
        assert_eq!(argv[..6], ["ip", "netns", "exec", "probe0", "ssh", "-n"]);
        assert_eq!(argv[argv.len() - 3..], ["root@192.0.2.1", "id", "-un"]);
    }

    /// Verifies: M0.268 (a passing claim keeps its evidence), `logs-in`
    /// (Q-159). Technique: equivalence partitions of what `ssh` did -- let
    /// the account in, let another in, refused, could not be run. Oracle:
    /// docs/boot/testd.md ("What it says") -- a held answer carries the
    /// account the server said it let in; a failed one what `ssh` said.
    #[test]
    fn an_account_logged_in_is_held_by_the_account_the_server_let_in() {
        let address = Ipv4Addr::new(192, 168, 10, 1);
        let at = |worked, printed, complained| {
            let ran = ran(worked, printed, complained).expect("the stand-in ran");
            let_in_as("admin", address, Ok(&ran))
        };
        assert_eq!(at(true, "admin\n", ""), Answer::Ok(value("admin")));
        assert_eq!(
            at(true, "root\n", ""),
            Answer::Failed(
                "admin did not log in at 192.168.10.1 with the key the build made: root".to_owned()
            )
        );
        assert_eq!(
            at(
                false,
                "",
                "admin@192.168.10.1: Permission denied (publickey).\n"
            ),
            Answer::Failed(
                "admin did not log in at 192.168.10.1 with the key the build made: \
                 admin@192.168.10.1: Permission denied (publickey)."
                    .to_owned()
            )
        );
        assert_eq!(
            at(false, "admin\n", "Connection closed\n"),
            Answer::Failed(
                "admin did not log in at 192.168.10.1 with the key the build made: admin\n\
                 Connection closed"
                    .to_owned()
            ),
            "a server that printed the account and failed did not let it in"
        );
        assert_eq!(
            let_in_as(
                "admin",
                address,
                Err(Answer::Failed(
                    "ssh could not be run: No such file".to_owned()
                ))
            ),
            Answer::Failed("ssh could not be run: No such file".to_owned())
        );
    }

    #[test]
    fn a_login_ssh_was_not_let_into_is_read_as_a_refusal_or_no_answer_as_ssh_says_it() {
        // Technique: partition by what OpenSSH says on its standard error
        // where it is not let in. Oracle: the outcome rules of M3.226
        // -- a connection refused, reset or closed, no route and a key not
        // taken are refusals; a connection or a greeting timed out, no
        // answer; anything else what ran said otherwise.
        for refused in [
            "ssh: connect to host 192.0.2.1 port 22: Connection refused\n",
            "kex_exchange_identification: read: Connection reset by peer\n\
             Connection reset by 192.0.2.1 port 22\n",
            "Connection closed by 192.0.2.1 port 22\n",
            "ssh: connect to host 192.0.2.1 port 22: No route to host\n",
            "alice@192.0.2.1: Permission denied (publickey).\n",
        ] {
            assert_eq!(turned_away(refused), Some(Outcome::Refused), "{refused}");
        }
        for silent in [
            "ssh: connect to host 192.0.2.1 port 22: Connection timed out\n",
            "Connection timed out during banner exchange\n\
             Connection to 192.0.2.1 port 22 timed out\n",
        ] {
            assert_eq!(turned_away(silent), Some(Outcome::Silent), "{silent}");
        }
        assert_eq!(turned_away("id: 'alice': no such user\n"), None);
        // Only ssh's own failure, its status 255, is ssh turned away: a
        // command that ran and complained so is another answer.
        let why = || "why".to_owned();
        let refused = "Permission denied (publickey).\n";
        let silent = "ssh: connect to host 192.168.10.1 port 22: Connection timed out\n";
        assert_eq!(unlogged(Some(255), refused, why()), Answer::Refused(why()));
        assert_eq!(unlogged(Some(255), silent, why()), Answer::Silent(why()));
        assert_eq!(unlogged(Some(1), refused, why()), Answer::Failed(why()));
        assert_eq!(unlogged(None, silent, why()), Answer::Failed(why()));
    }

    /// The mode of `path`'s permissions, its file type left out.
    fn mode(path: &std::path::Path) -> u32 {
        std::fs::metadata(path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
            .permissions()
            .mode()
            & 0o7777
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Q-159, an account is logged in to with the key the build made it, which `atomos test`
    /// hands the prober.
    ///
    /// The cases: of the approach and the keys handed (no wire, no key).
    ///
    /// Decided by: the claim is not asked, and says why -- for a missing key, where the key
    /// comes from.
    #[test]
    fn an_account_whose_key_was_not_handed_is_not_asked_and_says_where_the_key_comes_from() {
        let prober = beside_on_lab();
        // Nothing run: a login not asked.
        let ask = |argv: &[&str], _: Duration| -> Result<crate::answer::Ran, Unran> {
            panic!("{argv:?} is run for a login not asked")
        };
        assert_eq!(
            prober.as_the_operator("lab", "root", &ask),
            Answer::Unasked(
                "not asked: the test was handed no key of root's: `atomos test` hands the one \
                 the build kept in the keys directory, ssh-root, and an image's with --keys"
                    .to_owned()
            )
        );
        assert_eq!(
            prober.as_the_operator("wan", "root", &ask),
            Answer::Unasked("not asked: no wire is on wan".to_owned())
        );
    }

    /// Technique: state-transition. Oracle: observation.
    ///
    /// Q-159 and ssh(1)'s refusal of a private key others can read: each handed key is written
    /// by its account's name where only root reads it.
    ///
    /// The cases: a directory and a key file that were there with wider modes and longer
    /// contents, written over.
    ///
    /// Decided by: the escaping of atomos-test-world (`escape` undone), and the modes 0700 and
    /// 0600.
    #[test]
    fn each_handed_key_is_written_by_its_account_where_only_root_reads_it() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let directory = scratch.path().join("logins");
        // Made with the wider modes an earlier run left, as they are made.
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&directory)
            .expect("the directory as an earlier run left it");
        let earlier = directory.join("root");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&earlier)
            .and_then(|mut file| {
                file.write_all(b"an earlier key, longer than the one written now\n")
            })
            .expect("the key an earlier run left");
        let root = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbg==\n-----END OPENSSH PRIVATE \
                    KEY-----\n";
        let admin = "-----BEGIN OPENSSH PRIVATE KEY-----\nYWRtaW4=\n-----END OPENSSH PRIVATE \
                     KEY-----\n";
        let handed = format!("root\t{}\n\nadmin\t{}\n", escape(root), escape(admin));

        let written = keys_in(&handed, &directory).expect("the keys written");

        assert_eq!(
            written.keys().map(String::as_str).collect::<Vec<_>>(),
            ["admin", "root"]
        );
        for (account, key) in [("root", root), ("admin", admin)] {
            let file = &written[account];
            assert_eq!(file, &directory.join(account));
            assert_eq!(
                std::fs::read_to_string(file).expect("the key written"),
                key,
                "{account}"
            );
            assert_eq!(mode(file), 0o600, "{account}");
        }
        assert_eq!(mode(&directory), 0o700);
    }

    /// Technique: boundary. Oracle: specification.
    ///
    /// A prober handed no logins stands as before (Q-159: empty where the build made no keys).
    ///
    /// The cases: nothing, and only blank space, handed.
    ///
    /// Decided by: no key, and no directory made.
    #[test]
    fn no_key_handed_writes_nothing_and_logs_in_as_nobody() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let directory = scratch.path().join("logins");
        for handed in ["", " \n\n\t\n"] {
            assert!(
                keys_in(handed, &directory)
                    .expect("nothing handed")
                    .is_empty()
            );
            assert!(!directory.exists(), "{handed:?}");
        }
        // The prober's own place is not touched where nothing is handed.
        assert!(keys("").expect("nothing handed").is_empty());
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// §6, an error never says a secret -- a line of the logins may be a private key alone.
    ///
    /// The cases: a key without its account, after a blank line.
    ///
    /// Decided by: the line is named by its number, its text is not said, and nothing is
    /// written.
    #[test]
    fn a_line_that_is_no_account_and_key_is_named_by_its_number_and_nothing_is_written() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let directory = scratch.path().join("logins");
        let handed = "root\tb3Blbg==\n\n-----BEGIN OPENSSH PRIVATE KEY-----c2VjcmV0\n";
        let refused = keys_in(handed, &directory).expect_err("a line of a key alone");
        assert_eq!(
            refused,
            "logins: line 3 is no account and its key, apart by a tab"
        );
        assert!(!directory.exists());
    }

    /// Technique: partition. Oracle: invariant.
    ///
    /// The keys are held as secrets (decision 0156, §5d rule 48).
    ///
    /// Decided by: the key is withheld.
    #[test]
    fn a_handed_key_is_held_as_a_secret_and_never_printed() {
        let read = logins("root\tc2VjcmV0").expect("one account and its key");
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].0, "root");
        assert_eq!(read[0].1.expose_secret(), "c2VjcmV0");
        assert_eq!(
            format!("{read:?}"),
            "[(\"root\", SecretBox<str>(withheld))]"
        );
    }

    /// Technique: partition. Oracle: observation.
    ///
    /// A key the prober cannot write is said with its place, so that the claim that fails says
    /// where (§6).
    ///
    /// The cases: a directory under a file, and a key's file where a directory is.
    ///
    /// Decided by: the path, and the system's own refusal of the same call, said whole (§5d
    /// rule 39).
    #[test]
    fn a_place_that_cannot_be_made_is_said_with_its_path() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let file = scratch.path().join("a-file");
        std::fs::write(&file, "").expect("a file where a directory is to be");
        let under = file.join("logins");
        let not_a_directory = std::fs::create_dir_all(&under).expect_err("a file in the way");
        assert_eq!(
            keys_in("root\tkey", &under),
            Err(format!(
                "{}: {}",
                under.display(),
                atomos_error::said(&not_a_directory)
            ))
        );
        let logins = scratch.path().join("logins");
        let taken = logins.join("root");
        std::fs::create_dir_all(&taken).expect("a directory where the key's file is to be");
        let a_directory = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&taken)
            .expect_err("a directory in the way");
        assert_eq!(
            keys_in("root\tkey", &logins),
            Err(format!(
                "{}: {}",
                taken.display(),
                atomos_error::said(&a_directory)
            ))
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property. Oracle: relation.
        ///
        /// A key the test hands escaped is the key the prober writes: no escape the examples
        /// leave out corrupts it unseen -- read back, the logins are the accounts and keys
        /// handed, in their order, byte for byte.
        ///
        /// The cases: any accounts, each with any key, tabs, newlines, carriage returns and
        /// backslashes among its characters.
        #[test]
        fn any_key_handed_escaped_is_read_back_whole(
            handed in proptest::collection::vec(
                ("[a-z_][a-z0-9_-]{0,15}", proptest::arbitrary::any::<String>()),
                1..6,
            ),
        ) {
            let lines: Vec<String> = handed
                .iter()
                .map(|(account, key)| format!("{account}\t{}", escape(key)))
                .collect();
            let read = logins(&lines.join("\n")).expect("an account and its key a line");
            let read: Vec<(String, String)> = read
                .into_iter()
                .map(|(account, key)| (account, key.expose_secret().to_owned()))
                .collect();
            proptest::prop_assert_eq!(read, handed);
        }

        /// Technique: property. Oracle: specification.
        ///
        /// A line that is no account and key, which may be a key alone, is named by its number
        /// and never said: an error never says a secret.
        ///
        /// The cases: any line of key-like text without a tab, at any place among accounts and
        /// keys.
        ///
        /// Decided by: the refusal is the one fixed sentence with the line's number.
        #[test]
        fn a_line_without_its_account_is_named_by_its_number_alone(
            accounts in proptest::collection::vec("[a-z_][a-z0-9_-]{0,15}", 0..5),
            keyed in "[A-Za-z0-9+/=]{1,60}",
            place in proptest::num::usize::ANY,
        ) {
            let mut lines: Vec<String> =
                accounts.iter().map(|account| format!("{account}\tb3Blbg==")).collect();
            let at = place % (lines.len() + 1);
            lines.insert(at, keyed);
            proptest::prop_assert_eq!(
                logins(&lines.join("\n")).map(|read| read.len()),
                Err(format!(
                    "logins: line {} is no account and its key, apart by a tab",
                    at + 1
                ))
            );
        }
    }
}
