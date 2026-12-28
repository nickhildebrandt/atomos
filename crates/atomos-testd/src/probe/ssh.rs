// SPDX-License-Identifier: Apache-2.0

//! Logins: an account logged in to with the key the build made it, as the
//! operator logs in (Q-159).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use super::{PATIENCE, Prober, RUN, run};
use crate::answer::{Answer, Outcome, Unran, output_within, value};
use crate::claim::unescape;

impl Prober {
    /// Whether `account` logs in from `network`, with the key the build made
    /// it, as the operator does.
    pub(super) fn as_the_operator(&self, network: &str, account: &str) -> Answer {
        let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
        match (self.approach(network, network), self.logins.get(account)) {
            (Ok((from, address)), Some(key)) => logged_in(&from.namespace, address, account, key),
            (Err(why), _) => unasked(why),
            (_, None) => unasked(format!(
                "the test was handed no key of {account}'s: `atomos test` hands the one the build \
                 kept in the keys directory, ssh-{account}, and an image's with --keys"
            )),
        }
    }
}

/// The keys the accounts log in with, as the test hands them -- an account
/// and its private half a line, escaped -- each written where only root
/// reads it, as `ssh` takes no key others can: by the account's name.
pub(super) fn keys(handed: &str) -> Result<BTreeMap<String, PathBuf>, String> {
    let mut out = BTreeMap::new();
    if handed.trim().is_empty() {
        return Ok(out);
    }
    let directory = Path::new(RUN).join("logins");
    std::fs::create_dir_all(&directory).map_err(|error| atomos_error::said(&error))?;
    run(&["chmod", "0700", &directory.to_string_lossy()])?;
    for line in handed.lines().filter(|line| !line.is_empty()) {
        let Some((account, key)) = line.split_once('\t') else {
            return Err(format!("logins: {line:?} is no account and key"));
        };
        let file = directory.join(account);
        std::fs::write(&file, unescape(key)).map_err(|error| atomos_error::said(&error))?;
        run(&["chmod", "0600", &file.to_string_lossy()])?;
        out.insert(account.to_owned(), file);
    }
    Ok(out)
}

/// Whether `account` logs in to the SSH server at `address` with the key in
/// `key`, from inside `namespace`, as the operator does: the server is asked
/// who it let in, and says the account. Its host key is not asked about:
/// that is what the machine's own claims ask of it.
fn logged_in(namespace: &str, address: Ipv4Addr, account: &str, key: &Path) -> Answer {
    let (at, key) = (format!("{account}@{address}"), key.to_string_lossy());
    let mut argv = vec!["ip", "netns", "exec", namespace, "ssh", "-n", "-i", &key];
    argv.extend(SSH_OPTIONS);
    argv.extend([at.as_str(), "id", "-un"]);
    let ran = output_within(&argv, PATIENCE);
    let_in_as(
        account,
        address,
        ran.as_ref()
            .map(|ran| {
                (
                    (ran.worked, ran.code()),
                    (ran.printed.as_str(), ran.complained(), ran.said.as_str()),
                )
            })
            .map_err(Clone::clone),
    )
}

/// What `ssh ... id -un` did: whether it `worked` and the status it exited
/// with, where it exited; what it `printed`, what it complained of on its
/// standard error, and all it `said`.
type Login<'a> = ((bool, Option<i32>), (&'a str, &'a str, &'a str));

/// The answer to whether the SSH server at `address` let `account` in, by
/// what `ssh ... id -un` did ([`Login`]) -- the account the server let in,
/// which is the raw answer where it is `account` -- or why it could not be
/// run. A login that did not end in the account's name is a refusal or no
/// answer as ssh says it was turned away ([`unlogged`]), and another answer
/// else.
fn let_in_as(account: &str, address: Ipv4Addr, ran: Result<Login<'_>, Unran>) -> Answer {
    match ran {
        Ok(((true, _), (printed, _, _))) if printed.trim() == account => {
            Answer::Ok(value(printed.trim()))
        }
        Ok(((_, code), (_, complained, said))) => unlogged(
            code,
            complained,
            format!(
                "{account} did not log in at {address} with the key the build made: {}",
                said.trim()
            ),
        ),
        Err(why) => why.into(),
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

/// How the operator's `ssh` is asked to log in: with the key alone, asking
/// nobody, taking any host key -- the machine's own claims ask about that --
/// within ten seconds, saying only errors.
const SSH_OPTIONS: [&str; 12] = [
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
];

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

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{let_in_as, turned_away, unlogged};
    use crate::answer::{Answer, Outcome, Unran, value};

    /// Verifies: M0.268 (a passing claim keeps its evidence), `logs-in`
    /// (Q-159), and M3.226 (how a login failed). Technique: equivalence
    /// partitions of what `ssh` did -- let the account in, let another in,
    /// turned away by ssh, could not be run. Oracle: docs/boot/testd.md
    /// ("What it says") -- a held answer carries the account the server
    /// said it let in; a failed one what `ssh` said, a refusal where ssh
    /// itself was turned away.
    #[test]
    fn an_account_logged_in_is_held_by_the_account_the_server_let_in() {
        let address = Ipv4Addr::new(192, 168, 10, 1);
        assert_eq!(
            let_in_as(
                "admin",
                address,
                Ok(((true, Some(0)), ("admin\n", "", "admin\n")))
            ),
            Answer::Ok(value("admin"))
        );
        assert_eq!(
            let_in_as(
                "admin",
                address,
                Ok(((true, Some(0)), ("root\n", "", "root\n")))
            ),
            Answer::Failed(
                "admin did not log in at 192.168.10.1 with the key the build made: root".to_owned()
            )
        );
        let denied = "admin@192.168.10.1: Permission denied (publickey).\n";
        assert_eq!(
            let_in_as(
                "admin",
                address,
                Ok(((false, Some(255)), ("", denied, denied)))
            ),
            Answer::Refused(
                "admin did not log in at 192.168.10.1 with the key the build made: \
                 admin@192.168.10.1: Permission denied (publickey)."
                    .to_owned()
            )
        );
        assert_eq!(
            let_in_as(
                "admin",
                address,
                Ok((
                    (false, Some(1)),
                    (
                        "admin\n",
                        "Connection closed\n",
                        "admin\nConnection closed\n"
                    )
                ))
            ),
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
                Err(Unran::Unstarted(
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
}
