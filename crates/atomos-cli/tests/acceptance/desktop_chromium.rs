// SPDX-License-Identifier: Apache-2.0

//! Chromium on the desktop: started as an app, it keeps that app's identity
//! where it moves itself (R22.35, decision 0227 amended 2026-12-23).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use super::desktop::{as_ada, as_ada_until};

/// The app ID Chromium names the scope it moves itself into by
/// (`app-org.chromium.Chromium-<pid>.scope`, Chromium's
/// `components/dbus/xdg/systemd.cc`).
pub(crate) const CHROMIUM_APP: &str = "org.chromium.Chromium";

/// Every process of Chromium's where it runs, as `ada`'s manager places
/// them: a line per process -- the unit, the process and its group file's
/// unified line -- of Chromium's unit and of every scope of Chromium's own,
/// the groups a delegated scope makes below it included.
pub(crate) const CHROMIUM_PLACES: &str = "for name in $(systemctl --user list-units --all --plain \
     --no-legend 'app-org.chromium.Chromium*' | cut -d' ' -f1); do \
     group=$(systemctl --user show -P ControlGroup \"$name\"); \
     for pid in $(cat \"/sys/fs/cgroup$group/cgroup.procs\" \"/sys/fs/cgroup$group\"/*/cgroup.procs \
     2>/dev/null); do \
     printf '%s %s %s\\n' \"$name\" \"$pid\" \"$(grep '^0::' /proc/$pid/cgroup)\"; \
     done; done";

/// The lines of [`CHROMIUM_PLACES`]'s readout that name a process and its
/// group: a process that ended between the two reads names none.
fn chromium_s_processes(readout: &str) -> Vec<(&str, &str)> {
    readout
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, ' ');
            let unit = parts.next()?;
            let group = parts.nth(1).filter(|group| group.starts_with("0::/"))?;
            Some((unit, group))
        })
        .collect()
}

/// Whether [`CHROMIUM_PLACES`]' readout `said` shows Chromium settled:
/// moved into a scope of its own, its zygote and a renderer beside it.
pub(crate) fn chromium_settled(said: &str) -> bool {
    let processes = chromium_s_processes(said);
    processes.len() >= 3
        && processes.iter().any(|(unit, _)| {
            unit.rsplit_once('.')
                .is_some_and(|(_, kind)| kind == "scope")
        })
}

/// Verifies: R22.35. Technique: scenario. Oracle: observation -- the
/// kernel's `/proc/<pid>/cgroup` of each of Chromium's processes, read
/// back through `atomos_peer::unit`.
///
/// Chromium started as an app in the apps' slice, by the unit the one
/// writer names for its app ID, keeps that app's identity where it moves
/// itself: where a person's manager answers on the bus, Chromium asks it
/// for a scope of its own and moves its browser process there (the
/// initstudy's finding, read in Chromium's `components/dbus/xdg/systemd.cc`),
/// which the step waits for; and every process of it, read from the
/// kernel's group file, is the app `org.chromium.Chromium` to the reader
/// every service tells an app by (decision 0227 amended 2026-12-23). What
/// it found is printed: each unit, process and group.
pub(crate) fn chromium_keeps_its_app_identity(port: u16, key: &Path) {
    let unit = atomos_app_id::app_unit(CHROMIUM_APP);
    as_ada(
        port,
        key,
        &format!(
            "rm -rf /tmp/chromium-identity && systemd-run --user --quiet --unit='{unit}' \
             --slice=app.slice /usr/lib/chromium/chromium --headless=new --no-first-run \
             --user-data-dir=/tmp/chromium-identity about:blank"
        ),
        "Chromium could not be started",
    );
    // Moved into its scope, its zygote and a renderer beside it: settled.
    let placed = as_ada_until(
        port,
        key,
        &format!("id -u && {CHROMIUM_PLACES}"),
        "Chromium in a scope of its own, with its zygote and a renderer",
        chromium_settled,
    );
    println!("Chromium's processes, where they run:\n{placed}");
    let (uid, readout) = placed
        .split_once('\n')
        .unwrap_or_else(|| panic!("no processes:\n{placed}"));
    let uid: u32 = uid
        .trim()
        .parse()
        .unwrap_or_else(|error| panic!("{uid}: {}", atomos_error::said(&error)));
    let app: Option<atomos_app_id::AppId> = CHROMIUM_APP.parse().ok();
    for (unit, group) in chromium_s_processes(readout) {
        let placement = atomos_peer::unit::read(&format!("{group}\n"), uid);
        assert!(
            matches!(&placement, Ok(Some(placed)) if app.is_some() && placed.app() == Ok(app.clone())),
            "{unit} {group}: {placement:?}"
        );
    }
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user stop '{unit}' 'app-org.chromium.Chromium-*.scope' && \
             rm -rf /tmp/chromium-identity"
        ),
        "Chromium could not be stopped",
    );
}
