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
//! Its command line is read by its tree
//! ([`atomos_resolver_tls::command_line`]), which answers `--help` and
//! `--version` too, and refuses any other command line in GNU's words, in
//! the journal at its error level, with the usage status.
//!
//! Its unit waits for the keyring, which issues its certificate at every
//! start; Unbound waits for nothing, and answers on port 53 whatever the
//! vault does. Started with no certificate, or none valid by the clock, it
//! runs on and serves no connection until it holds one that is
//! ([`atomos_resolver_tls::serve`]). What it says goes to the journal, each
//! line with its priority. It tells systemd it is ready once it accepts,
//! and that it is alive at each half of its watchdog's time.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;
use std::sync::Arc;

use atomos_journal::Priority;
use atomos_journal::message::resolver_tls::{DNS_OVER_TLS_SERVING, DNS_OVER_TLS_STOPPED};
use atomos_journal::notify::Systemd;
use atomos_resolver_tls::command_line::{COMMAND_LINE, Told, told};
use atomos_resolver_tls::serve::{self, Front, say};

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_output::invoked_with_refusals(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::command_line_refusals(&mut atomos_journal::Process, Priority::Error),
    ) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    // Nothing told only where an operand is missing or does not read,
    // which the tree's reading never gives.
    let Some(run) = told(&invocation) else {
        return ExitCode::from(COMMAND_LINE.usage);
    };
    let Told {
        unbound,
        account,
        connections,
        networks,
    } = run;
    // systemd's sockets first, before the program opens any descriptor of
    // its own.
    let handed = serve::handed();
    let served = handed.and_then(|listeners| {
        let owner = serve::owned_by(&account)?;
        let front = Arc::new(Front::new((unbound, owner), connections, &networks));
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
        // Its certificate judged as it is given, and at each connection: an
        // absent one, or one not valid now, closes every connection before
        // its handshake and ends nothing (decision 0392).
        match serve::credentialed(atomos_secret::credential::directory().as_deref()) {
            Ok(server) => front.given(server),
            Err(why) => front.ungiven(&why),
        }
        serve::serve(listeners, &front, &mut Systemd::of_the_process())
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
