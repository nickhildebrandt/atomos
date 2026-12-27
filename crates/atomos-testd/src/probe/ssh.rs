// SPDX-License-Identifier: Apache-2.0

//! Logins: an account logged in to with the key the build made it, as the
//! operator logs in (Q-159).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use super::{PATIENCE, Prober, RUN, run};
use crate::answer::{Answer, output_within, value};
use crate::claim::unescape;

impl Prober {
    /// Whether `account` logs in from `network`, with the key the build made
    /// it, as the operator does.
    pub(super) fn as_the_operator(&self, network: &str, account: &str) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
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
    let at = format!("{account}@{address}");
    let argv = [
        "ip",
        "netns",
        "exec",
        namespace,
        "ssh",
        "-n",
        "-i",
        &key.to_string_lossy(),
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
        &at,
        "id",
        "-un",
    ];
    let ran = output_within(&argv, PATIENCE);
    let ran = ran
        .as_ref()
        .map(|ran| (ran.worked, ran.printed.as_str(), ran.said.as_str()))
        .map_err(String::as_str);
    let_in_as(account, address, ran)
}

/// The answer to whether the SSH server at `address` let `account` in, by
/// what `ssh ... id -un` did: whether it `worked`, what it `printed` -- the
/// account the server let in, which is the raw answer where it is `account`
/// -- and all it `said`; or why it could not be run.
fn let_in_as(account: &str, address: Ipv4Addr, ran: Result<(bool, &str, &str), &str>) -> Answer {
    match ran {
        Ok((true, printed, _)) if printed.trim() == account => Answer::Ok(value(printed.trim())),
        Ok((_, _, said)) => Answer::Failed(format!(
            "{account} did not log in at {address} with the key the build made: {}",
            said.trim()
        )),
        Err(why) => Answer::Failed(why.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::let_in_as;
    use crate::answer::{Answer, value};

    /// Verifies: M0.268.
    ///
    /// M0.268 (a passing claim keeps its evidence), `logs-in`
    /// (Q-159). Technique: equivalence partitions of what `ssh` did -- let
    /// the account in, let another in, refused, could not be run. Oracle:
    /// docs/boot/testd.md ("What it says") -- a held answer carries the
    /// account the server said it let in; a failed one what `ssh` said.
    #[test]
    fn an_account_logged_in_is_held_by_the_account_the_server_let_in() {
        let address = Ipv4Addr::new(192, 168, 10, 1);
        assert_eq!(
            let_in_as("admin", address, Ok((true, "admin\n", "admin\n"))),
            Answer::Ok(value("admin"))
        );
        assert_eq!(
            let_in_as("admin", address, Ok((true, "root\n", "root\n"))),
            Answer::Failed(
                "admin did not log in at 192.168.10.1 with the key the build made: root".to_owned()
            )
        );
        assert_eq!(
            let_in_as(
                "admin",
                address,
                Ok((
                    false,
                    "",
                    "admin@192.168.10.1: Permission denied (publickey).\n"
                ))
            ),
            Answer::Failed(
                "admin did not log in at 192.168.10.1 with the key the build made: \
                 admin@192.168.10.1: Permission denied (publickey)."
                    .to_owned()
            )
        );
        assert_eq!(
            let_in_as(
                "admin",
                address,
                Ok((false, "admin\n", "admin\nConnection closed\n"))
            ),
            Answer::Failed(
                "admin did not log in at 192.168.10.1 with the key the build made: admin\n\
                 Connection closed"
                    .to_owned()
            ),
            "a server that printed the account and failed did not let it in"
        );
        assert_eq!(
            let_in_as("admin", address, Err("ssh could not be run: No such file")),
            Answer::Failed("ssh could not be run: No such file".to_owned())
        );
    }
}
