// SPDX-License-Identifier: Apache-2.0

//! What a machine of a project reaches of the others (round 15, the
//! project's test world, step 4): each site of another single machine,
//! served with a certificate of the internal CA and reachable from a network
//! this machine is on -- by its name, which the network's provider answers,
//! over a route the firewalls let through, with a certificate this machine
//! trusts, as it trusts the instance's root.
//!
//! Asked on this machine, as a desk asks: OpenSSL's client, which every
//! image has beside the authorities, connects to the site by its name and
//! verifies the chain against the bundle every client reads. Made only
//! where the root was there to trust: without it, no certificate of the
//! internal CA verifies, and that is the warning `instance-root-not-made`,
//! not a claim that fails.

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::schema::Config;

/// Where the name is pointed while the claim is broken: TEST-NET-1's, which
/// nothing answers.
pub(super) const NOWHERE: &str = "192.0.2.1";

pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let trusted = config
        .trust
        .as_ref()
        .is_some_and(|trust| trust.root.is_some());
    if !trusted {
        return Vec::new();
    }
    config
        .reaches
        .iter()
        .map(|reached| {
            // From the project's entry of the machine that serves it: a line
            // of the project file.
            let mut origin = Origin::declared("machines.name", reached.entered.line);
            origin.in_project = true;
            let host = &reached.site;
            Expectation {
                id: format!("sites:reaches/{host}"),
                level: Level::Four,
                origin,
                check: Check::CommandSucceeds {
                    argv: vec![
                        "sh".to_owned(),
                        "-c".to_owned(),
                        format!(
                            "echo | timeout 10 openssl s_client -connect {host}:443 \
                             -servername {host} -verify_return_error -verify_hostname {host} \
                             -CAfile /etc/ssl/certs/ca-certificates.crt 2>&1 | grep -q \
                             'Verify return code: 0 (ok)'"
                        ),
                    ],
                },
                breaker: pointed(host, NOWHERE),
            }
        })
        .collect()
}

/// A breaker that points `host` at `address` for a moment, in the hosts
/// file the C library reads before it asks a resolver.
pub(super) fn pointed(host: &str, address: &str) -> Breaker {
    Breaker::Commands {
        // First, as the first line of a name is the one that answers it --
        // whether the hosts file had it or not.
        breaks: format!(
            "{{ echo '{address} {host}'; cat /etc/hosts; }} > /run/atomos-hosts && \
             cat /run/atomos-hosts > /etc/hosts && rm /run/atomos-hosts"
        ),
        // Written in place rather than renamed over: the file stays the one
        // it is.
        mends: format!(
            "grep -vx '{address} {host}' /etc/hosts > /run/atomos-hosts; \
             cat /run/atomos-hosts > /etc/hosts && rm /run/atomos-hosts"
        ),
    }
}
