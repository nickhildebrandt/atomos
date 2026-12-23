// SPDX-License-Identifier: Apache-2.0

//! Debian's control program of Unbound, which no image carries: atomos's
//! own client speaks Unbound's control protocol (decision 0313), and a
//! machine that runs the resolver is asked that nothing of Debian's client
//! is there.

use atomos_test_world::claim::Argv;

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::schema::Config;
use crate::schema::dns::Resolution;

/// What of Unbound's package an image does not carry because atomos's own
/// client speaks Unbound's control protocol (decision 0313): Debian's
/// `unbound-control`, which read Unbound's whole configuration and listed
/// the machine's addresses over netlink for each command; the script that
/// makes it certificates for a control over TLS no machine opens; and
/// munin's plugin, a shell script that runs it for a munin no machine has
/// (no shell program ships, the owner, D-20261223-0745). Unbound's own
/// reload is `atomos-unbound-reload`, the feeds' loader and the lease names
/// tell it by the client, and a breaker that sets a view's zone asks the
/// test daemon. The manual pages stay, as every package's do.
pub const RESOLVER_CONTROL_NOT_UNPACKED: [&str; 3] = [
    "/usr/sbin/unbound-control",
    "/usr/sbin/unbound-control-setup",
    "/usr/share/munin/plugins/unbound_munin_",
];

/// That Debian's control program of Unbound is not on a machine that runs
/// the resolver, nor its certificates' script or munin's plugin that runs it
/// ([`RESOLVER_CONTROL_NOT_UNPACKED`], decision 0313) -- not shipped at all,
/// as the modules of [`super::module_tree`]'s categories are: atomos's own client
/// is the one that tells Unbound -- its reload, the feeds' loader, the
/// lease names -- and a program that read the resolver's configuration and
/// the machine's addresses to tell it anything is not there to run. Asked
/// of the running machine, so that a filter dpkg did not apply is found.
/// Broken by a program put where Debian's was, and taken away again.
///
/// Class P: each path of [`RESOLVER_CONTROL_NOT_UNPACKED`] absent.
pub(super) fn unbound_control_not_shipped(config: &Config) -> Option<Expectation> {
    if !matches!(config.resolution(), Resolution::Local(_)) {
        return None;
    }
    let [control, ..] = RESOLVER_CONTROL_NOT_UNPACKED;
    let gone: Vec<String> = RESOLVER_CONTROL_NOT_UNPACKED
        .iter()
        .map(|path| format!("test ! -e {path}"))
        .collect();
    Some(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("ln -s /usr/bin/true {control}"),
            mends: format!("rm {control}"),
            outcome: atomos_test_answer::Outcome::Otherwise,
        },
        id: "hardening:not_shipped/unbound_control".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: Argv::new("sh".to_owned(), vec!["-c".to_owned(), gone.join(" && ")]),
        },
    })
}
