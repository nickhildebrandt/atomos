// SPDX-License-Identifier: Apache-2.0

//! The forecast service of a booted desktop (decision 0206, roadmap
//! M22.61) under its enforced `AppArmor` profile (decision 0323, amended
//! 2026-12-30): asked for a forecast while MET's name points at a stand-in
//! on the loopback that takes each connection and closes it, it reaches
//! the stand-in -- the name looked up through the C library's resolver and
//! its files, the machine's trust store read for the handshake that
//! follows the connection -- answers that the network failed, and the
//! kernel refuses it nothing: neither at its start, which reads the
//! machine's accounts, nor on its way to MET. No authority of a test's is
//! laid in the guest's trust store: the handshake fails before any
//! certificate is judged, and what is held is what the service opened on
//! its way to it.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use crate::acceptance::desktop::as_ada;
use crate::acceptance::pooled::as_root;

/// The service's profile, named after its unit.
const PROFILE: &str = "atomos-forecasts";

/// The service's socket (`atomos_forecasts_interface::SOCKET`).
const SOCKET: &str = "/run/atomos-forecasts/de.ts13.atomos.Forecasts";

/// The host the service asks (`atomos_forecasts::fetch`'s MET address).
const MET: &str = "api.met.no";

/// The stand-in's unit, which root starts and stops.
const STAND_IN: &str = "atomos-test-refusing-met";

/// The loopback's port 443 as `/proc/net/tcp` writes a local address.
const LOOPBACK_443: &str = "0100007F:01BB";

/// How long the stand-in is waited for to listen, and the service's line
/// of the failed fetch for, in seconds.
const WITHIN: u32 = 30;

/// What the service says of a fetch whose connection the stand-in closed
/// inside the TLS handshake (`atomos_cryptography::tls`'s handshake
/// error): its client was made, the trust store read, and the handshake
/// begun with MET's name.
const HANDSHAKE: &str = "TLS with api.met.no: the connection failed inside the handshake";

/// Verifies: STD-SEC-77, M4.9, M22.61. Technique: scenario. Oracle:
/// observation -- the service's answer, its own line of the fetch, and the
/// boot's journal.
///
/// MET's name pointed at the loopback in the hosts file for the scene and
/// the stand-in (`atomos-testd listen`) started as a unit of its own, ada
/// asks the service for a forecast of a place nothing of the session asks
/// for -- so that no forecast held and no wait after an earlier failure
/// answers in its stead --: the answer is `Unavailable` for the network,
/// the service says the stand-in closed its connection inside the TLS
/// handshake ([`HANDSHAKE`]), the profile is the kernel's in enforce mode,
/// and no line of the boot's journal says `AppArmor` refused the profile
/// anything. The hosts file is as it was
/// and the stand-in stopped at the end.
pub(crate) fn a_forecast_asked_reaches_the_world_under_its_enforced_profile(
    port: u16,
    key: &Path,
    root: &Path,
) {
    let listed = as_root(
        port,
        root,
        &format!("grep -F '{PROFILE} (' /sys/kernel/security/apparmor/profiles"),
    );
    assert_eq!(
        listed.trim_end(),
        format!("{PROFILE} (enforce)"),
        "the forecast service's profile is not enforced"
    );
    as_root(
        port,
        root,
        &format!(
            "set -e
{{ echo '127.0.0.1 {MET}'; cat /etc/hosts; }} > /run/atomos-hosts
cat /run/atomos-hosts > /etc/hosts && rm /run/atomos-hosts
systemd-run -q --unit={STAND_IN} --collect /usr/lib/atomos/atomos-testd listen 127.0.0.1 tcp/443
ends=$(($(date +%s) + {WITHIN}))
until awk '$2 == \"{LOOPBACK_443}\" && $4 == \"0A\"' /proc/net/tcp | grep -q .; do
  if [ $(date +%s) -ge $ends ]; then
    echo the stand-in did not listen within {WITHIN} s
    systemctl show -p ActiveState -p Result {STAND_IN}.service
    exit 1
  fi
  sleep 0.2
done"
        ),
    );
    let since = as_root(port, root, "date +%s");
    let since = since.trim();
    let answered = as_ada(
        port,
        key,
        &format!(
            "varlinkctl call {SOCKET} de.ts13.atomos.Forecasts.Forecast \
             '{{\"latitude\": 78.22, \"longitude\": 15.65}}' 2>&1; echo \"forecast $?\""
        ),
        "the forecast service was not asked",
    );
    let fetched = as_root(
        port,
        root,
        &format!(
            "said() {{ journalctl --no-pager --output=cat --unit={PROFILE}.service --since=@{since}; }}
ends=$(($(date +%s) + {WITHIN}))
until said | grep -qF '{HANDSHAKE}' || [ $(date +%s) -ge $ends ]; do sleep 0.2; done
said"
        ),
    );
    let denied = as_root(
        port,
        root,
        &format!(
            "journalctl --boot --no-pager --output=cat | grep -F 'apparmor=\"DENIED\"' \
             | grep -F 'profile=\"{PROFILE}\"' || true"
        ),
    );
    let mended = as_root(
        port,
        root,
        &format!(
            "systemctl stop {STAND_IN}.service; \
             grep -vx '127.0.0.1 {MET}' /etc/hosts > /run/atomos-hosts; \
             cat /run/atomos-hosts > /etc/hosts && rm /run/atomos-hosts; \
             grep -c ' {MET}$' /etc/hosts || true"
        ),
    );
    println!(
        "forecasts: answered {}\nforecasts: the service said:\n{}",
        answered.trim(),
        fetched.trim()
    );
    assert!(
        answered.contains("de.ts13.atomos.Forecasts.Unavailable")
            && answered.contains("\"network\""),
        "not answered that the network failed: {answered}"
    );
    assert!(
        fetched.contains(HANDSHAKE),
        "the service did not say its handshake with the stand-in failed:\n{fetched}"
    );
    assert!(
        denied.trim().is_empty(),
        "AppArmor refused the forecast service something:\n{denied}"
    );
    assert_eq!(mended.trim(), "0", "the hosts file still names {MET}");
}
