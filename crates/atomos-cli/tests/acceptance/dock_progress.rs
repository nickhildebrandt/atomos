// SPDX-License-Identifier: Apache-2.0

//! The dock's progress on a booted desktop (roadmap M22.385; REQ-PERM-97;
//! decision 0227, amended 2026-12-26): the shell, a system unit of `ada`'s
//! session slice, tells who sent a `LauncherEntry` update by the pidfd her
//! session bus hands and the unit the kernel says that process runs in --
//! on the image as it is built, its apps in the apps' slice of her own
//! service manager, the shell reading their processes' files. The Archive
//! Manager's batch that adds a file to a new archive -- work whose size it
//! knows, so that it shows its progress as every app of the kit does --
//! is run twice: from a unit of her session's, the host, whose progress the
//! dock lets set nothing; and in an app's own unit, where the shell tells
//! the app -- and neither leaves a sender the shell could not tell.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_journal::message::shell::{
    SHELL_LAUNCHER_SENDER_KNOWN, SHELL_LAUNCHER_SENDER_UNTOLD, SHELL_LAUNCHER_UPDATE_REFUSED,
};
use atomos_testkit::timeout::Timeout;

use super::desktop::as_ada;
use super::entries;
use super::pooled::as_root;

/// The Archive Manager's identifier, the app the batch runs as in its unit.
const ARCHIVES: &str = "de.ts13.atomos.ArchiveManager";

/// What the batch works through: large enough that it runs for seconds,
/// sending its progress while the shell asks who it is.
const PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// What the shell says of a sender it told as an app.
fn told_as_app(app: &str) -> String {
    format!("runs as the app {app}")
}

/// The batch `options` of the Archive Manager, run by `ada` as the unit
/// `unit` of her service manager in `slice`, waited for to its end.
fn batch(port: u16, key: &Path, slice: &str, unit: &str, options: &str) -> String {
    as_ada(
        port,
        key,
        &format!(
            "systemd-run --user --wait --collect --quiet --slice={slice} --unit={unit} \
             atomos-archive-manager {options}"
        ),
        &format!("the batch {options} did not run in {slice}"),
    )
}

/// The boot's entries as [`entries::command`] writes them, read as root:
/// what the shell said of launcher entries is found among them by message.
fn the_shell_s_entries(port: u16, root: &Path) -> String {
    as_root(port, root, &entries::command("-b", &[]))
}

/// The step: the host's progress sets nothing, the app's own unit's is
/// told as the app, and no sender is left untold.
pub(crate) fn an_app_s_progress_is_told_as_its_own_and_the_host_s_sets_nothing(
    port: u16,
    key: &Path,
    root: &Path,
) {
    as_ada(
        port,
        key,
        &format!("mkdir -p ~/Dock && head -c {PAYLOAD_BYTES} /dev/urandom > ~/Dock/payload"),
        "the payload could not be written",
    );
    // The host: a unit of her session's, outside every app's own.
    batch(
        port,
        key,
        "session.slice",
        "dock-host",
        "--add-to=/home/ada/Dock/host.tar.gz /home/ada/Dock/payload",
    );
    // The app: the Archive Manager's own unit, an instance of it.
    batch(
        port,
        key,
        "app.slice",
        &format!("app-{ARCHIVES}@dock"),
        "--add-to=/home/ada/Dock/app.tar.gz /home/ada/Dock/payload",
    );
    // The shell's word on the app's sender, waited for as journald gets it.
    let told = as_root(
        port,
        root,
        &format!(
            "timeout {} journalctl -b -q --no-pager -o cat --no-tail -f \
             | grep -m 1 -F '{}' || true",
            Timeout::Answer.duration().as_secs(),
            told_as_app(ARCHIVES)
        ),
    );
    let written = the_shell_s_entries(port, root);
    let known = entries::texts(&written, &[&SHELL_LAUNCHER_SENDER_KNOWN]);
    let refused = entries::texts(&written, &[&SHELL_LAUNCHER_UPDATE_REFUSED]);
    let untold = entries::texts(&written, &[&SHELL_LAUNCHER_SENDER_UNTOLD]);
    println!(
        "the shell's entries of launcher entries' senders:\n{known:#?}\n{refused:#?}\n{untold:#?}"
    );
    assert!(
        told.contains(&told_as_app(ARCHIVES))
            && known
                .iter()
                .any(|text| text.contains(&told_as_app(ARCHIVES))),
        "the shell told no sender as the Archive Manager:\n{known:#?}"
    );
    // The host's updates were heard, and set nothing.
    assert!(
        refused.iter().any(|text| text.contains("runs as no app")),
        "no update of the host's was refused as no app's:\n{refused:#?}"
    );
    // Every sender was told: its process read by its pidfd, its unit by
    // its files -- nothing the shell could not read, nor another user's.
    assert!(
        untold.is_empty(),
        "a sender the shell could not tell:\n{untold:#?}"
    );
    // The app's updates were its own entry's: none refused as another's.
    assert!(
        !refused
            .iter()
            .any(|text| text.contains(&format!("runs as {ARCHIVES}, and"))),
        "an update of the Archive Manager's was taken as another app's:\n{refused:#?}"
    );
}
