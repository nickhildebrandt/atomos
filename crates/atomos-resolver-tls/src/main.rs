// SPDX-License-Identifier: Apache-2.0

//! `atomos-resolver-tls UNBOUND ACCOUNT CONNECTIONS NETWORK...`: the
//! router's resolver served over TLS on the sockets systemd binds for it on
//! port 853 ([`atomos_resolver_tls`]), each query handed to Unbound at
//! `UNBOUND` -- an address and port of the loopback where Unbound takes
//! connections that begin with PROXY v2's header -- over a connection whose
//! other end `ACCOUNT`, Unbound's, holds, read from the account database
//! ([`atomos_resolver_tls::peer`]) -- at most `CONNECTIONS` at once, as many
//! as Unbound takes there, shared among the served `NETWORK`s, each a
//! prefix its clients' addresses are in.
//!
//! Its unit waits for the keyring, which issues its certificate at every
//! start; Unbound waits for nothing, and answers on port 53 whatever the
//! vault does. What it says goes to the journal, each line with its
//! priority.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use atomos_ip_address::Prefix;
use atomos_journal::Priority;
use atomos_journal::message::resolver_tls::{DNS_OVER_TLS_SERVING, DNS_OVER_TLS_STOPPED};
use atomos_resolver_tls::serve::{self, Front, say};

/// How the program is called.
const USAGE: &str = "usage: atomos-resolver-tls ADDRESS:PORT ACCOUNT CONNECTIONS NETWORK... \
                     (where Unbound takes PROXY v2, the account it runs as, how many connections \
                     it takes at once, and the prefixes of the networks served, which share \
                     them)";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let [unbound, account, connections, networks @ ..] = arguments.as_slice() else {
        return usage();
    };
    let (Ok(unbound), Ok(connections), Ok(networks)) = (
        unbound.parse::<SocketAddr>(),
        connections.parse(),
        networks
            .iter()
            .map(|network| network.parse::<Prefix>())
            .collect::<Result<Vec<_>, _>>(),
    ) else {
        return usage();
    };
    if networks.is_empty() {
        return usage();
    }
    // systemd's sockets first, before the program opens any descriptor of
    // its own.
    let handed = serve::handed(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::process::id(),
    );
    let served = handed.and_then(|listeners| {
        let owner = serve::owned_by(account)?;
        let server = serve::credentialed(atomos_secret::credential::directory().as_deref())?;
        say(
            Priority::Info,
            &DNS_OVER_TLS_SERVING,
            &format!(
                "serving DNS over TLS on {} socket(s), each query asked of Unbound at {unbound} \
                 once its end is {account}'s (uid {owner}), {connections} connections at once \
                 shared among {}",
                listeners.len(),
                networks
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
        serve::serve(
            listeners,
            &Arc::new(Front::new(server, (unbound, owner), connections, &networks)),
        )
    });
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            say(
                Priority::Error,
                &DNS_OVER_TLS_STOPPED,
                &atomos_error::said(&error),
            );
            ExitCode::FAILURE
        }
    }
}

/// The usage, said, and the exit code of a call that is not one.
#[expect(
    clippy::print_stderr,
    reason = "the usage goes to standard error, which the unit that runs the program reads (CONTRIBUTING.md §6b)"
)]
fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}
