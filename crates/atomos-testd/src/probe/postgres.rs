// SPDX-License-Identifier: Apache-2.0

//! The machine's PostgreSQL, asked as its clients ask it (Q-264): refused
//! without a certificate, and each client in its database with its own.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use super::{PATIENCE, Prober, RUN, itself, run};
use crate::answer::{Answer, output_within};
use crate::claim::unescape;

impl Prober {
    /// Whether the client `role` reaches `database` of the machine's
    /// PostgreSQL on `port` at its address on `on`, from `network`, with the
    /// certificate the test issued it, checking the server's for `name`
    /// against the instance's root (Q-264).
    pub(super) fn as_a_client_of_postgres(
        &self,
        (network, on): (&str, &str),
        name: &str,
        port: &str,
        (role, database): (&str, &str),
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let Some((certificate, key)) = self.clients.get(role) else {
            return unasked(format!(
                "the test was handed no certificate of the client {role}: `atomos test` issues \
                 one from its copy of the vault"
            ));
        };
        match (self.approach(network, on), self.instance_root()) {
            (Ok((from, address)), Ok(root)) => postgres_connects(
                &from.namespace,
                (address, port),
                name,
                (role, database),
                (root, certificate, key),
            ),
            (Err(why), _) | (Ok(_), Err(why)) => unasked(why),
        }
    }
}

/// The certificates the clients of the machine's PostgreSQL connect with,
/// as the test hands them -- a client, its certificate and its key a line,
/// escaped -- each written where only root reads it: by the client's name.
pub(super) fn certificates(handed: &str) -> Result<BTreeMap<String, (PathBuf, PathBuf)>, String> {
    let mut out = BTreeMap::new();
    if handed.trim().is_empty() {
        return Ok(out);
    }
    let directory = Path::new(RUN).join("postgres");
    std::fs::create_dir_all(&directory).map_err(|error| atomos_journal::said(&error))?;
    run(&["chmod", "0700", &directory.to_string_lossy()])?;
    for line in handed.lines().filter(|line| !line.is_empty()) {
        let [role, certificate, key] = line.split('\t').collect::<Vec<_>>()[..] else {
            return Err(format!(
                "postgres: {line:?} is no client, certificate and key"
            ));
        };
        let (at, keyed) = (
            directory.join(format!("{role}.crt")),
            directory.join(format!("{role}.key")),
        );
        std::fs::write(&at, unescape(certificate)).map_err(|error| atomos_journal::said(&error))?;
        std::fs::write(&keyed, unescape(key)).map_err(|error| atomos_journal::said(&error))?;
        run(&["chmod", "0600", &keyed.to_string_lossy()])?;
        out.insert(role.to_owned(), (at, keyed));
    }
    Ok(out)
}

/// Whether the machine's PostgreSQL on `port` at `address`, asked from inside
/// `namespace` over its direct TLS for `name` -- for the database as the
/// role -- by a client that shows no certificate, refuses it (Q-264): asked
/// as this daemon again inside the namespace, with the TLS checker's
/// handshake.
pub(super) fn postgres_refused(
    namespace: &str,
    (address, port): (Ipv4Addr, &str),
    name: &str,
    (role, database): (&str, &str),
) -> Answer {
    let program = match itself() {
        Ok(program) => program,
        Err(why) => return Answer::Failed(why),
    };
    let at = address.to_string();
    let argv = [
        "ip",
        "netns",
        "exec",
        namespace,
        &program,
        "refused-postgres",
        &at,
        port,
        name,
        role,
        database,
    ];
    match output_within(&argv, PATIENCE) {
        Ok(ran) if ran.worked => Answer::Ok,
        Ok(ran) => Answer::Failed(ran.said.trim().to_owned()),
        Err(why) => Answer::Failed(why),
    }
}

/// Whether the client `role` of the machine's PostgreSQL on `port` at
/// `address`, asked from inside `namespace` over its direct TLS for `name`
/// with its certificate and key, trusting `root`, is let into `database` as
/// itself (Q-264): asked as this daemon again inside the namespace.
fn postgres_connects(
    namespace: &str,
    (address, port): (Ipv4Addr, &str),
    name: &str,
    (role, database): (&str, &str),
    (root, certificate, key): (&Path, &Path, &Path),
) -> Answer {
    let program = match itself() {
        Ok(program) => program,
        Err(why) => return Answer::Failed(why),
    };
    let at = address.to_string();
    let (root, certificate, key) = (
        root.to_string_lossy(),
        certificate.to_string_lossy(),
        key.to_string_lossy(),
    );
    let argv = [
        "ip",
        "netns",
        "exec",
        namespace,
        &program,
        "connects-postgres",
        &at,
        port,
        name,
        role,
        database,
        &root,
        &certificate,
        &key,
    ];
    match output_within(&argv, PATIENCE) {
        Ok(ran) if ran.worked => Answer::Ok,
        Ok(ran) => Answer::Failed(ran.said.trim().to_owned()),
        Err(why) => Answer::Failed(why),
    }
}
