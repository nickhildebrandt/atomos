// SPDX-License-Identifier: Apache-2.0

//! What NetworkManager reads and writes of the kernel under the drop-in
//! atomos lays over its unit (`networkmanager::HARDENED`: the baseline of
//! §12, `ProcSubset=pid` and `ProtectKernelTunables=yes` kept), on a booted
//! machine (the brief procsubset, item 2). `ProcSubset=pid` hides
//! `/proc/sys` from it, where upstream reads each interface's IPv6 settings,
//! `net.mptcp.enabled` and the boot's identifier; `ProtectKernelTunables=`
//! makes what it would write there read-only. The test restarts it under
//! the drop-in, then with both lifted, each round at its most verbose, and
//! holds what the machine is after each to the other: what the drop-in keeps
//! from NetworkManager changes nothing of the networks atomos configures --
//! IPv4 alone, IPv6 off on every machine (`kernel_settings`, `ipv6/all`),
//! no connectivity check (`networkmanager::SETTINGS`), no profile's
//! `stable-id` naming the boot -- but that unconfined it would turn IPv6
//! on for the loopback, which the drop-in keeps off.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::pooled::{ORDINARY, as_root, booted_on_its_pool};

/// Where a runtime drop-in over NetworkManager's unit goes.
const DROP_INS: &str = "/run/systemd/system/NetworkManager.service.d";

/// The runtime drop-in each round writes over the hardening, beside a
/// start at NetworkManager's most verbose, in [`DROP_INS`].
const MEASURED: &str = "zz-measured.conf";

/// What of NetworkManager's lines speaks of the kernel's settings and of
/// `/proc`, as `grep -E` reads it.
const OF_PROC: &str = "sysctl|boot.id|/proc|Read-only";

/// What the kernel holds of every interface's settings, IPv4's and
/// IPv6's, the defaults and `all` among them, one line each:
/// `ipv<n>/conf/<interface>/<setting>:<value>` (`stable_secret`, which
/// does not read where none is set, left out by its error).
const SETTINGS: &str = "grep -r . /proc/sys/net/ipv4/conf /proc/sys/net/ipv6/conf 2>/dev/null \
                        | sed 's#^/proc/sys/net/##' | sort";

/// What the machine's networks are, as the kernel and NetworkManager say
/// them, without what counts down: each interface's settings
/// ([`SETTINGS`]), its addresses, the routes, the multipath TCP endpoints
/// and limits, and the devices and connectivity as NetworkManager says
/// them.
const STATE: &str = "ip -br address | sort; ip -4 route | sort; ip -6 route | sort; \
                     ip mptcp endpoint show | sort; ip mptcp limits show; \
                     nmcli -t -f DEVICE,TYPE,STATE device | sort; \
                     nmcli networking connectivity check";

/// One round: NetworkManager restarted at its most verbose, its journal
/// unthrottled, with `beside` in the drop-in, every active connection
/// brought up again; whether it runs, its process and the two walls as
/// systemd holds them; what it said of `/proc` and the kernel's settings
/// ([`OF_PROC`]), counted, and what of it it said at warning or above;
/// then [`STATE`] and [`SETTINGS`], each after its marker's line.
fn round(beside: &str) -> String {
    let own = "_PID=$(systemctl show -P MainPID NetworkManager.service)";
    format!(
        "mkdir -p {DROP_INS}; \
         printf '[Service]\\nExecStart=\\nExecStart=/usr/sbin/NetworkManager --no-daemon \
         --log-level=TRACE --log-domains=ALL\\nLogRateLimitIntervalSec=0\\n{beside}' \
         > {DROP_INS}/{MEASURED}; \
         systemctl daemon-reload; systemctl restart NetworkManager.service; \
         nm-online -s -q -t 60; \
         for c in $(nmcli -g UUID connection show --active); do \
         timeout 90 nmcli connection up uuid \"$c\" >/dev/null; done; nm-online -q -t 60; \
         echo RAN; systemctl is-active NetworkManager.service; \
         for p in MainPID ProcSubset ProtectKernelTunables; do \
         systemctl show -P \"$p\" NetworkManager.service; done; \
         echo SAID; journalctl -q -o cat --no-pager -u NetworkManager.service {own} \
         | grep -E '{OF_PROC}' | sed -E 's/^<[a-z]+> +\\[[0-9.]+\\] //' \
         | sort | uniq -c | sort -rn; \
         echo WARNED; journalctl -q -o cat --no-pager -p warning -u NetworkManager.service \
         {own} | grep -E '{OF_PROC}'; \
         echo STATE; {STATE}; echo SETTINGS; {SETTINGS}; echo END"
    )
}

/// What `said` holds between the line `from` and the next of the
/// markers' lines.
fn between<'a>(said: &'a str, from: &str) -> Vec<&'a str> {
    said.lines()
        .skip_while(|line| *line != from)
        .skip(1)
        .take_while(|line| {
            !matches!(
                *line,
                "RAN" | "SAID" | "WARNED" | "STATE" | "SETTINGS" | "END"
            )
        })
        .collect()
}

/// Verifies: REQ-NET-843. Technique: differential
/// comparison -- NetworkManager under the drop-in against NetworkManager
/// with `ProcSubset=` and `ProtectKernelTunables=` lifted, on one machine.
/// Oracle: the unconfined daemon's own outcome, every interface but the
/// loopback the same under the drop-in, and the loopback's IPv6 off
/// (decision of `kernel_settings`, "IPv6 is not partially supported").
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn network_manager_under_its_drop_in_brings_up_what_it_brings_up_unconfined() {
    // The pooled machine, its image held to no floor, raised to what its
    // build's record says it needs.
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(image_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (machine, port, root, _said) = booted_on_its_pool(&at);
    let at_boot = as_root(
        port,
        &root,
        "systemctl show -P ProcSubset NetworkManager.service; \
         systemctl show -P ProtectKernelTunables NetworkManager.service; \
         journalctl -b -o cat --no-pager -p warning -u NetworkManager.service; \
         grep -ao '/proc/[[:alnum:]_/%.-]*' /usr/sbin/NetworkManager | sort -u",
    );
    eprintln!("at the boot:\n{at_boot}");
    assert!(
        at_boot.starts_with("pid\nyes\n"),
        "NetworkManager is not under the drop-in's ProcSubset=pid and \
         ProtectKernelTunables=yes:\n{at_boot}"
    );
    let confined = as_root(port, &root, &round(""));
    eprintln!("under the drop-in:\n{confined}");
    let unconfined = as_root(
        port,
        &root,
        &round("ProcSubset=all\\nProtectKernelTunables=no\\n"),
    );
    eprintln!("with ProcSubset= and ProtectKernelTunables= lifted:\n{unconfined}");
    // Each round ran NetworkManager, under the walls it was to run under.
    for (said, walls) in [(&confined, ["pid", "yes"]), (&unconfined, ["all", "no"])] {
        let ran = between(said, "RAN");
        assert!(
            matches!(ran.as_slice(), ["active", pid, subset, tunables]
                if pid.parse::<u32>().is_ok_and(|pid| pid > 1)
                    && [*subset, *tunables] == walls),
            "NetworkManager did not run under ProcSubset={} and ProtectKernelTunables={}: \
             {ran:?}",
            walls[0],
            walls[1]
        );
    }
    // Under the drop-in it did reach for what the walls hide, and was told
    // it is not there; unconfined, nothing it reached for was missing --
    // the walls' effect, not their setting.
    let missing = |said: &str| -> Vec<String> {
        between(said, "SAID")
            .into_iter()
            .filter(|line| line.contains("/proc/sys/") && line.contains("No such file"))
            .map(str::to_owned)
            .collect()
    };
    assert!(
        !missing(&confined).is_empty(),
        "NetworkManager found every file of /proc/sys it read under the drop-in"
    );
    assert_eq!(
        missing(&unconfined),
        Vec::<String>::new(),
        "NetworkManager unconfined missed a file of /proc/sys"
    );
    // What it cannot read under the drop-in it says at no priority a
    // journal keeps by default: the kernel's word "not there" is its
    // debug's.
    assert_eq!(
        between(&confined, "WARNED"),
        Vec::<&str>::new(),
        "NetworkManager warned under the drop-in"
    );
    // The networks themselves: the same addresses, routes, endpoints,
    // devices and connectivity -- but for the loopback's IPv6 address and
    // its route, which NetworkManager unconfined turns on.
    let without_loopback_ipv6 = |said: &str| -> Vec<String> {
        between(said, "STATE")
            .into_iter()
            .filter(|line| !line.starts_with("::1 "))
            .map(|line| line.replace(" ::1/128", ""))
            .collect()
    };
    assert_eq!(
        between(&confined, "STATE"),
        without_loopback_ipv6(&unconfined),
        "the networks differ but for the loopback's IPv6"
    );
    assert!(
        between(&confined, "STATE")
            .iter()
            .any(|line| line.ends_with(":connected")),
        "no device is connected under the drop-in"
    );
    // Every interface's settings but the loopback's the same; the
    // loopback's IPv6 kept off under the drop-in, as on every machine, and
    // turned on unconfined.
    let others = |said: &str| -> Vec<String> {
        between(said, "SETTINGS")
            .into_iter()
            .filter(|line| !line.contains("/conf/lo/"))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(others(&confined), others(&unconfined));
    assert!(
        between(&confined, "SETTINGS").contains(&"ipv6/conf/lo/disable_ipv6:1"),
        "the loopback's IPv6 is on under the drop-in"
    );
    assert!(
        between(&unconfined, "SETTINGS").contains(&"ipv6/conf/lo/disable_ipv6:0"),
        "NetworkManager unconfined left the loopback's IPv6 off"
    );
    drop(machine);
}
