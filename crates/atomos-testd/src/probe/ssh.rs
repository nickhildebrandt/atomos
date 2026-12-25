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
    match output_within(&argv, PATIENCE) {
        Ok(ran) if ran.worked && ran.printed.trim() == account => {
            Answer::Ok(value(ran.printed.trim()))
        }
        Ok(ran) => Answer::Failed(format!(
            "{account} did not log in at {address} with the key the build made: {}",
            ran.said.trim()
        )),
        Err(why) => Answer::Failed(why),
    }
}
