// SPDX-License-Identifier: Apache-2.0

//! The central search on a booted desktop session (decision 0205, roadmap
//! M22.48): the person's search service started by its name, its
//! home -- no home dataset on this image -- refused the privileged feed
//! and followed by the service's own marks, and a file made in the home
//! after the walk found by the shell's search, asked on the person's
//! session bus as the shell asks it once the service says its index caught
//! up with the home; and what any person sends the feed's socket answered,
//! each instance it started ending successfully (roadmap M22.627). And the
//! apps that answer the shell's search -- the Calculator, the Clocks and the
//! Settings -- each started by its activation and answering (roadmap
//! M22.52).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::alarms::Desktop;
use crate::acceptance::desktop::{
    Setting, as_ada, every_app_stopped, her_setting, setting_changed,
};

/// The journal of the person's search service.
const SERVICE: &str = "_SYSTEMD_USER_UNIT=atomos-search.service";

/// The shell's call of the provider, for the terms after it.
const SEARCHED: &str = "busctl --user call de.ts13.atomos.Search /de/ts13/atomos/Search \
                        org.gnome.Shell.SearchProvider2 GetInitialResultSet as 1";

/// The service's own call that answers once its index has taken in every
/// change of the home made before it (`atomos_search::interface::CATCH_UP`),
/// for `busctl` after its options.
pub(crate) const CAUGHT_UP: &str = "call de.ts13.atomos.Search /de/ts13/atomos/Search \
                         de.ts13.atomos.Search.Index1 CatchUp";

/// What the feed's service answers a home that is no home dataset atomos
/// made, by the image's layout: a directory of a file system that holds
/// more than the home (`NoMountRoot`), or a mount of another kind
/// (`NotAHome`).
const NO_HOME_DATASET: [&str; 2] = [
    "the directory is no mount's root",
    "no home dataset atomos made",
];

/// The breaker: a home that is no home dataset atomos made is never
/// granted the feed of a whole file system -- the feed's service refuses
/// it, the person's service says the refusal and follows the home by its
/// own marks, which the kernel checks against the person's permissions
/// (decision 0205, point 6) -- and the home was walked.
pub(crate) fn the_home_is_refused_the_feed_and_followed_by_its_own_marks(desktop: &Desktop) {
    // Started by its name, as the shell's first search starts it: the
    // compositor finds no screen to draw on here, so the session's
    // graphical target, which starts it too, is never reached.
    let first = desktop.as_ada(&format!("{SEARCHED} first"));
    assert!(first.starts_with("as "), "answered: {first}");
    let refused = desktop.line_of(
        SERVICE,
        |line| line.contains("the home is followed by the service's own marks"),
        Timeout::Answer.duration(),
    );
    assert!(
        refused.contains("the feed was refused")
            && NO_HOME_DATASET.iter().any(|said| refused.contains(said)),
        "refused as no home dataset: {refused}"
    );
    let walked = desktop.line_of(
        SERVICE,
        |line| line.contains("[search-home-walked] walked: "),
        Timeout::Answer.duration(),
    );
    // What the home lies on, read beside the walk's line, for whoever
    // reads the run.
    let mounted =
        desktop.as_ada("stat -f -c 'home: %T' ~; grep ' /home' /proc/self/mountinfo; true");
    println!("search: {refused}\nsearch: {walked}\nsearch: {mounted}");
}

/// The claim: a file `ada` makes in the home after the walk is found by
/// the shell's search, by its name folded (`Caf\u{e9}` typed `cafe`), its
/// identifier its file's URI. The service says no name of the home: in one
/// login, after the file is made, the service is asked to catch up -- it
/// answers once it has read the home's changes after the call and taken
/// in every one that waited, which the kernel queued as the file was made
/// -- and then the search is asked once.
pub(crate) fn a_file_made_in_the_home_is_found_by_the_shell_s_search(desktop: &Desktop) {
    let wanted = "file:///home/ada/Documents/Caf%C3%A9-claim-24.odt";
    let found = desktop.as_ada(&format!(
        "mkdir -p ~/Documents && : > ~/Documents/Caf\u{e9}-claim-24.odt && \
         busctl --user --timeout={}s {CAUGHT_UP} && {SEARCHED} cafe-claim",
        Timeout::Answer.duration().as_secs()
    ));
    println!("search: {found}");
    assert!(
        found.contains(wanted),
        "not found once the index caught up: {found}\n{}",
        desktop.journal(SERVICE)
    );
}

/// The feed's socket, which every account may connect to.
const FEED: &str = "/run/atomos-search-feed/de.ts13.atomos.SearchFeed";

/// The claim: what any person may send the feed's socket -- a grant with
/// no home, a method it does not serve, a question of what it is with the
/// connection ended after it -- is answered, said to the journal at debug
/// with its reason, and each instance it started ends successfully: an
/// instance fails only for a fault of its own (CONTRIBUTING §6, "A peer's
/// fault never fails the instance of its connection"; roadmap M22.627), so
/// that no person can fail `systemd-boot-check-no-failures`, and with it a
/// version's trial. Until 2026-12-27 each of these failed its instance,
/// and a desktop's trial fell back (QA's effect run of W,
/// `clocked::a_desktop_on_trial_offline_is_marked_good_without_waiting_for_the_clock`).
/// Each instance is found by its line and held to systemd's own word on
/// its end, which comes after its process has ended.
pub(crate) fn what_anybody_sends_the_feed_ends_each_of_its_instances_successfully(
    desktop: &Desktop,
) {
    let since = desktop.as_root("date +%s");
    let since = since.trim();
    let sent = desktop.as_ada(&format!(
        "varlinkctl call {FEED} de.ts13.atomos.SearchFeed.Grant '{{}}' 2>&1; echo \"grant $?\"; \
         varlinkctl call {FEED} de.ts13.atomos.SearchFeed.Watch '{{}}' 2>&1; echo \"watch $?\"; \
         varlinkctl info {FEED} >/dev/null 2>&1; echo \"info $?\""
    ));
    println!("search: what ada sent the feed:\n{sent}");
    assert!(
        sent.contains("de.ts13.atomos.SearchFeed.NoHome")
            && sent.contains("org.varlink.service.MethodNotFound")
            && sent.contains("info 0"),
        "not answered as a peer is: {sent}"
    );
    for said in [
        "the feed was refused: the call passed 0 descriptors",
        "the peer called de.ts13.atomos.SearchFeed.Watch",
        "the Varlink exchange failed: the peer ended the connection",
    ] {
        // The instance's line, with its unit's name in place of the
        // program's (`with-unit`).
        let line = desktop.line_of(
            &format!("-t atomos-search-feed -p debug..debug --since @{since} -o with-unit"),
            |line| line.contains(said),
            Timeout::Answer.duration(),
        );
        let unit = line
            .split_whitespace()
            .find_map(|word| {
                let at = word.find("atomos-search-feed@")?;
                let rest = &word[at..];
                Some(&rest[..rest.find(".service")? + ".service".len()])
            })
            .unwrap_or_else(|| panic!("no instance named in {line:?}"));
        let ended = desktop.line_of(
            &format!("_PID=1 UNIT={unit}"),
            |line| line.contains("Deactivated successfully") || line.contains("Failed with result"),
            Timeout::Answer.duration(),
        );
        println!("search: {line}\nsearch: {ended}");
        assert!(
            ended.contains(&format!("{unit}: Deactivated successfully.")),
            "an instance of the feed did not end successfully for what its peer sent: {ended}\n{}",
            desktop.journal(&format!(
                "-o with-unit _PID=1 UNIT={unit} + _SYSTEMD_UNIT={unit}"
            ))
        );
    }
}

/// Verifies: R21.6, R22.52. Technique: scenario. Oracle: observation --
/// each app's answers over the session bus, the Clocks' world clocks
/// through their date-menu entries, and the kernel's `/proc/<pid>/status`
/// of the answers helper.
///
/// The apps' search providers in ada's session (decision 0262, roadmap
/// M22.52), every app stopped first so that each call starts its app by
/// D-Bus activation, as the shell's search does: the Calculator answers a
/// calculation through its confined answers helper -- no new privileges
/// and its system call filter on, a child of the Calculator's unit -- the
/// Clocks a place asked in words, the Settings a page by its name; each
/// result activated over the bus, the app's unit active after it, and the
/// Clocks' place among her world clocks then, as its activation adds it.
/// The Clocks are started first by the reading of her world clocks, which
/// the activation's effect is read against. What the Calculator's and the
/// Settings' windows show of an activation -- the expression's tab, the
/// page -- is their window tests'; the screen is read by no words here (no
/// OCR). The apps are stopped again at the end, as the next steps find
/// them.
pub(crate) fn the_apps_answer_the_search(machine: &Machine, port: u16, key: &Path) {
    const INTERFACE: &str = "org.gnome.Shell.SearchProvider2";
    let _ = every_app_stopped(machine, port, key);
    let call = |name: &str, method: &str, arguments: &str| {
        format!(
            "busctl --user --timeout={} call {name} {} {INTERFACE} {method} {arguments}",
            Timeout::Start.duration().as_secs(),
            atomos_activation::object_path(name)
        )
    };
    let world_clocks = || {
        as_ada(
            port,
            key,
            &format!(
                "busctl --user --timeout={} call de.ts13.atomos.Clocks {} \
                 de.ts13.atomos.DesktopShell.DateMenu1 GetItems",
                Timeout::Start.duration().as_secs(),
                atomos_activation::object_path("de.ts13.atomos.Clocks")
            ),
            "the Clocks' world clocks could not be read",
        )
    };
    let before = world_clocks();
    assert!(
        !before.contains("Honolulu"),
        "Honolulu among ada's world clocks before its search: {before}"
    );
    for (name, terms, result) in [
        ("de.ts13.atomos.Calculator", "3 2 '+' 3", "\"2 + 3\""),
        (
            "de.ts13.atomos.Clocks",
            "3 time in honolulu",
            "\"US/Hawaii/Honolulu\"",
        ),
        ("de.ts13.atomos.SystemSettings", "1 sound", "\"sound\""),
    ] {
        let found = as_ada(
            port,
            key,
            &call(name, "GetInitialResultSet", &format!("as {terms}")),
            &format!("{name} answered no search"),
        );
        println!("{name} found: {}", found.trim());
        assert!(
            found.trim().starts_with("as ") && found.contains(result),
            "{name} did not find {result}: {found}"
        );
        let unit = format!("app-{name}.service");
        let activated = call(name, "ActivateResult", &format!("sasu {result} {terms} 0"));
        // The Clocks add the place to the world clocks once their window
        // has read its places, which may be after the call's answer: the
        // date menu's own word of the change is waited for, listened to
        // before the call; where it came before the listener, the wait
        // ends at its bound and the reading below decides all the same.
        let activated = if name == "de.ts13.atomos.Clocks" {
            format!(
                "busctl --user --timeout={} wait {name} {} de.ts13.atomos.DesktopShell.DateMenu1 \
                 ItemsChanged >/dev/null & listener=$!; {activated} && \
                 {{ wait $listener || true; }}",
                Timeout::Start.duration().as_secs(),
                atomos_activation::object_path(name)
            )
        } else {
            activated
        };
        as_ada(
            port,
            key,
            &activated,
            &format!("{name}'s result was not activated"),
        );
        let state = as_ada(
            port,
            key,
            &format!("systemctl --user is-active '{unit}' || true"),
            &format!("{unit}'s state could not be read"),
        );
        assert_eq!(state.trim(), "active", "{unit} after its result");
    }
    let after = world_clocks();
    println!(
        "ada's world clocks after the Clocks' result: {}",
        after.trim()
    );
    assert!(
        after.contains("Honolulu"),
        "the Clocks' result did not add Honolulu to ada's world clocks: {after}"
    );
    let helper = as_ada(
        port,
        key,
        "group=$(systemctl --user show -p ControlGroup --value 'app-de.ts13.atomos.Calculator.service') && \
         for process in $(cat \"/sys/fs/cgroup$group/cgroup.procs\"); do \
           if [ \"$(tr '\\0' ' ' < /proc/$process/cmdline)\" = '/usr/libexec/atomos/atomos-calculator-answers ' ]; then \
             grep -E '^(NoNewPrivs|Seccomp):' /proc/$process/status; \
           fi; \
         done",
        "the answers helper could not be read",
    );
    println!("the Calculator's answers helper:\n{}", helper.trim());
    assert!(
        helper.contains("NoNewPrivs:\t1") && helper.contains("Seccomp:\t2"),
        "the answers helper runs unconfined, or not at all: {helper}"
    );
    let _ = every_app_stopped(machine, port, key);
}

/// The names of the places `name`'s search provider finds for `terms` in
/// ada's session, as its result metas give them, and the identifiers it
/// found, in its order: each call's reply read as JSON, so that a name is
/// read as the bus carried it.
fn places_found(port: u16, key: &Path, name: &str, terms: &str) -> (Vec<String>, Vec<String>) {
    const INTERFACE: &str = "org.gnome.Shell.SearchProvider2";
    let call = |method: &str, arguments: &str| {
        let said = as_ada(
            port,
            key,
            &format!(
                "busctl --user --json=short --timeout={} call {name} {} {INTERFACE} {method} \
                 {arguments}",
                Timeout::Start.duration().as_secs(),
                atomos_activation::object_path(name)
            ),
            &format!("{name} answered no {method}"),
        );
        atomos_json::from_str::<atomos_json::Value>(said.trim()).unwrap_or_else(|error| {
            panic!(
                "{name}'s {method} is no JSON: {}: {said}",
                atomos_error::said(&error)
            )
        })
    };
    let found = call("GetInitialResultSet", &format!("as 1 '{terms}'"));
    let identifiers: Vec<String> = found["data"][0]
        .as_array()
        .unwrap_or_else(|| panic!("{name} found no list for {terms}: {found}"))
        .iter()
        .filter_map(|identifier| identifier.as_str().map(str::to_owned))
        .collect();
    assert!(!identifiers.is_empty(), "{name} found nothing for {terms}");
    let quoted: Vec<String> = identifiers
        .iter()
        .map(|identifier| format!("'{identifier}'"))
        .collect();
    let metas = call(
        "GetResultMetas",
        &format!("as {} {}", identifiers.len(), quoted.join(" ")),
    );
    let names = metas["data"][0]
        .as_array()
        .unwrap_or_else(|| panic!("{name} gave no metas: {metas}"))
        .iter()
        .filter_map(|meta| meta["name"]["data"].as_str().map(str::to_owned))
        .collect();
    (names, identifiers)
}

/// The Clocks' name on the session bus.
const CLOCKS: &str = "de.ts13.atomos.Clocks";

/// The Clocks' world clocks, by their dconf path: each one's identifier.
const WORLD_CLOCKS: &str = "/de/ts13/atomos/Clocks/world-clocks";

/// The place a search result names: its name before the region the result
/// adds after a comma, as GNOME's providers write it ("M\u{fc}nchen, Bayern").
fn place_of(named: &str) -> &str {
    named.split(", ").next().unwrap_or(named)
}

/// Verifies: R9.4, R9.5, R21.6. Technique: scenario, in a German session.
/// Oracle: specification -- libgweather's German catalogue of its places'
/// names, `libgweather-4.0-locations`: "Munich" is "M\u{fc}nchen" and
/// "Tokyo" "Tokio" (decisions 0105 and 0108).
///
/// The Clocks and the Weather name a place as the person's language names
/// it, both through the one table of places (`atomos-places`, decision
/// 0206): asked "m\u{fc}nchen", each search provider finds a place named
/// "M\u{fc}nchen" -- its name, before the region a result adds after a
/// comma ("M\u{fc}nchen, Bayern") -- the Clocks' of every place of the table, the
/// Weather's of the places she keeps, as upstream's does, Munich among
/// them by its identifier -- and Tokyo, found by "tokio" and activated, is
/// among ada's world clocks as "Tokio", as the Clocks' date menu reads
/// them. The add dialog of the Clocks and the Weather's search field run
/// the same search of the same table, which their window tests hold; the
/// screen is read by no words here (no OCR). The apps are stopped again at
/// the end, her world clocks are as they were before, and the Weather
/// keeps no place again.
pub(crate) fn the_places_are_named_in_the_person_s_language(
    machine: &Machine,
    port: u16,
    key: &Path,
) {
    const MUNICH: &str = "M\u{fc}nchen";
    const KEPT: &str = "/de/ts13/atomos/Weather/places";
    let _ = every_app_stopped(machine, port, key);
    her_setting(port, key, KEPT, Setting::Strings(&["DE/Bavaria/Munich"]));
    let mut found = Vec::new();
    for name in [CLOCKS, "de.ts13.atomos.Weather"] {
        let (names, identifiers) = places_found(port, key, name, "m\u{fc}nchen");
        println!("{name} named what it found: {names:?} ({identifiers:?})");
        assert!(
            names.iter().any(|named| place_of(named) == MUNICH),
            "{name} named no place {MUNICH}: {names:?}"
        );
        found = identifiers;
    }
    assert!(
        found.iter().any(|place| place == "place:DE/Bavaria/Munich"),
        "the Weather found not the place she keeps: {found:?}"
    );
    let (names, identifiers) = places_found(port, key, CLOCKS, "tokio");
    assert_eq!(
        names.first().map(|named| place_of(named)),
        Some("Tokio"),
        "{names:?}"
    );
    let path = atomos_activation::object_path(CLOCKS);
    let (before, _) = world_clocks(port, key);
    // The date menu's own word of the change listened to before the
    // activation, as `the_apps_answer_the_search` waits for it.
    as_ada(
        port,
        key,
        &format!(
            "busctl --user --timeout={seconds} wait {CLOCKS} {path} \
             de.ts13.atomos.DesktopShell.DateMenu1 ItemsChanged >/dev/null & listener=$!; \
             busctl --user --timeout={seconds} call {CLOCKS} {path} \
             org.gnome.Shell.SearchProvider2 ActivateResult sasu '{}' 1 tokio 0 && \
             {{ wait $listener || true; }}",
            identifiers[0],
            seconds = Timeout::Start.duration().as_secs(),
        ),
        "the Clocks' result was not activated",
    );
    let (_, world) = world_clocks(port, key);
    println!("ada's world clocks: {}", world.trim());
    assert!(
        world.contains("Tokio"),
        "Tokyo is not among ada's world clocks as Tokio: {world}"
    );
    // Her world clocks as they were before, set as the Clocks keep them,
    // and the date menu's word of it waited for: no later scene meets
    // Tokyo.
    let kept: Vec<&str> = before.iter().map(String::as_str).collect();
    as_ada(
        port,
        key,
        &format!(
            "busctl --user --timeout={seconds} wait {CLOCKS} {path} \
             de.ts13.atomos.DesktopShell.DateMenu1 ItemsChanged >/dev/null & listener=$!; \
             {} >/dev/null && {{ wait $listener || true; }}",
            setting_changed(WORLD_CLOCKS, Setting::Strings(&kept)),
            seconds = Timeout::Start.duration().as_secs(),
        ),
        "ada's world clocks could not be set back",
    );
    assert_eq!(
        world_clocks(port, key).0,
        before,
        "ada's world clocks are not as they were"
    );
    let _ = every_app_stopped(machine, port, key);
    her_setting(port, key, KEPT, Setting::Strings(&[]));
}

/// `ada`'s world clocks as the Clocks' date menu reads them: each one's
/// identifier in their order, and the reply whole.
fn world_clocks(port: u16, key: &Path) -> (Vec<String>, String) {
    let path = atomos_activation::object_path(CLOCKS);
    let said = as_ada(
        port,
        key,
        &format!(
            "busctl --user --json=short --timeout={} call {CLOCKS} {path} \
             de.ts13.atomos.DesktopShell.DateMenu1 GetItems",
            Timeout::Start.duration().as_secs(),
        ),
        "the Clocks' world clocks could not be read",
    );
    let read = atomos_json::from_str::<atomos_json::Value>(said.trim()).unwrap_or_else(|error| {
        panic!(
            "the date menu's items are no JSON: {}: {said}",
            atomos_error::said(&error)
        )
    });
    let identifiers = read["data"][0]
        .as_array()
        .unwrap_or_else(|| panic!("the date menu gave no list: {said}"))
        .iter()
        .filter_map(|item| item["id"]["data"].as_str().map(str::to_owned))
        .collect();
    (identifiers, said)
}
