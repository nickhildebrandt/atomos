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

use atomos_test_world::refusal::Borne;
use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::alarms::Desktop;
use crate::acceptance::desktop::{as_ada, every_app_stopped};

/// The journal of the person's search service.
const SERVICE: &str = "_SYSTEMD_USER_UNIT=atomos-search.service";

/// The shell's call of the provider, for the terms after it.
const SEARCHED: &str = "busctl --user call de.ts13.atomos.Search /de/ts13/atomos/Search \
                        org.gnome.Shell.SearchProvider2 GetInitialResultSet as 1";

/// The service's own call that answers once its index has taken in every
/// change of the home made before it (`atomos_search_interface::CATCH_UP`),
/// for `busctl` after its options.
pub(crate) const CAUGHT_UP: &str = "call de.ts13.atomos.Search /de/ts13/atomos/Search \
                         de.ts13.atomos.Search.Index1 CatchUp";

/// Files' question of the index (`atomos_search_interface::find`), for
/// `busctl` after its options, and the folder, the text and whether hidden
/// names are wanted after it.
const FIND: &str = "call de.ts13.atomos.Search /de/ts13/atomos/Search \
                    de.ts13.atomos.Search.Index1 Find ssb";

/// What the feed's service answers a home that is no home dataset atomos
/// made, by the image's layout: a directory of a file system that holds
/// more than the home (`NoMountRoot`), or a mount of another kind
/// (`NotAHome`).
const NO_HOME_DATASET: [&str; 2] = [
    "the directory is no mount's root",
    "no home dataset atomos made",
];

/// The claim: the search service walks the home under its unit's whole
/// unprivileged baseline -- `RestrictSUIDSGID=yes` among it, whose seccomp
/// filter answers `openat2(2)` `ENOSYS` as a whole (systemd.exec(5)) --
/// as the walk opens each directory name by name with `openat(2)` (roadmap
/// M22.741, confinedwalk): a file laid three folders deep while the service
/// is stopped, which only its walk at its start can find, is found by the
/// shell's search once the service, started again, said its walk; and the
/// running service's unit holds the directive and its process a seccomp
/// filter (`Seccomp: 2`, proc(5)), read from systemd and the kernel, not
/// from the unit's file. The session starts the service at login, so it is
/// stopped first.
pub(crate) fn the_home_is_walked_under_the_search_unit_s_whole_baseline(desktop: &Desktop) {
    let wanted = "file:///home/ada/Walked/Deeper/Deepest/walked-claim-741.txt";
    let since = desktop.as_root("date +%s");
    let since = since.trim();
    let laid = desktop.as_ada(
        "systemctl --user stop atomos-search.service && \
         mkdir -p ~/Walked/Deeper/Deepest && : > ~/Walked/Deeper/Deepest/walked-claim-741.txt && \
         systemctl --user start atomos-search.service && \
         systemctl --user show -p ActiveState --value atomos-search.service",
    );
    assert_eq!(
        laid.trim(),
        "active",
        "started again after the file was laid"
    );
    let walked = desktop.line_of(
        &format!("{SERVICE} --since=@{since}"),
        |line| line.contains("[search-home-walked] walked: "),
        Timeout::Answer.duration(),
    );
    let found = desktop.as_ada(&format!(
        "busctl --user --timeout={}s {CAUGHT_UP} && {SEARCHED} walked-claim-741",
        Timeout::Answer.duration().as_secs()
    ));
    let confined = desktop.as_ada(
        "systemctl --user show -p RestrictSUIDSGID --value atomos-search.service; \
         main=$(systemctl --user show -p MainPID --value atomos-search.service); \
         test \"$main\" -gt 0 && grep -E '^Seccomp:' /proc/$main/status",
    );
    println!("search: {walked}\nsearch: {found}\nsearch: {confined}");
    assert!(
        found.contains(wanted),
        "not found by the walk: {found}\n{}",
        desktop.journal(SERVICE)
    );
    assert_eq!(
        confined.lines().map(str::trim).collect::<Vec<_>>(),
        ["yes", "Seccomp:\t2"],
        "the unit's directive and its process's filter"
    );
}

/// The confinement of the search unit that bears on a process's system
/// calls, as `systemctl show` names it: every directive of its baseline but
/// `UnsetEnvironment=`, which filters no call.
const CONFINEMENT: &str = "-p NoNewPrivileges -p LockPersonality -p RestrictRealtime \
                           -p RestrictSUIDSGID -p SystemCallArchitectures \
                           -p RestrictAddressFamilies";

/// The refusal the breaker of
/// [`the_search_unit_s_filter_refuses_openat2_and_lets_the_walk_s_way_through`]
/// provokes, which the kernel records as every filter's of a unit -- and so
/// do [`the_feed_s_unit_refuses_openat2_and_lets_its_way_through`] and the
/// Archive Manager's breaker, with the same probe: the test daemon's
/// `openat2(2)` answered `ENOSYS`, its program's alone, declared to the
/// machine's judge and wanted at its end.
pub(crate) fn openat2_refused_to_the_test_daemon() -> Borne {
    Borne::of(atomos_programs::TESTD.path, "seccomp", "errno", "openat2")
        .expect("a declaration of an enforcer's")
}

/// The breaker of [`the_home_is_walked_under_the_search_unit_s_whole_baseline`],
/// after it: the search unit's confinement, as systemd holds it for the
/// running unit, laid on a transient unit of `ada`'s service manager that
/// runs `atomos-testd opened-beneath` over the folder the claim laid -- its
/// `openat2(2)` answered `ENOSYS`, its `openat(2)` name by name opened --
/// and the same confinement but `RestrictSUIDSGID=no` on another, where
/// `openat2` opens it: so the refusal is `RestrictSUIDSGID=`'s filter's,
/// laid in the person's manager and refusing what the walk once called,
/// and the walk's way is let through it
/// ([`openat2_refused_to_the_test_daemon`]).
pub(crate) fn the_search_unit_s_filter_refuses_openat2_and_lets_the_walk_s_way_through(
    desktop: &Desktop,
) {
    let held = desktop.as_ada(&format!(
        "systemctl --user show {CONFINEMENT} atomos-search.service"
    ));
    let properties: Vec<String> = held
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| format!("--property={line}"))
        .collect();
    assert!(
        properties
            .iter()
            .any(|property| property == "--property=RestrictSUIDSGID=yes"),
        "the search unit's confinement: {held}"
    );
    let opened_under = |also: &str| {
        desktop.as_ada(&format!(
            "systemd-run --user --wait --pipe --collect --quiet {} {also} \
             /usr/lib/atomos/atomos-testd opened-beneath \"$HOME\" Walked",
            properties.join(" ")
        ))
    };
    let confined = opened_under("");
    let unrestricted = opened_under("--property=RestrictSUIDSGID=no");
    println!("search: {held}\nsearch: {confined}\nsearch: {unrestricted}");
    assert_eq!(
        confined.trim(),
        format!(
            "openat2: errno {}\nopenat: opened",
            atomos_syscall_process::Errno::NOSYS.raw_os_error()
        ),
        "under the search unit's confinement"
    );
    assert_eq!(
        unrestricted.trim(),
        "openat2: opened\nopenat: opened",
        "under it but RestrictSUIDSGID="
    );
}

/// The feed's confinement that bears on a process's system calls, as
/// `systemctl show` names it: its filter's directives, `RestrictSUIDSGID=`
/// among them.
const FEED_CONFINEMENT: &str = "-p NoNewPrivileges -p LockPersonality -p RestrictRealtime \
                                -p RestrictSUIDSGID -p SystemCallArchitectures";

/// The claim: the feed of a home's changes runs under `RestrictSUIDSGID=`
/// as every unit does (roadmap M22.845): an instance of its unit, as
/// systemd loads it from the template, holds the directive; and that
/// confinement, laid on a transient unit of the system's manager that runs
/// `atomos-testd opened-beneath` over the homes, answers its `openat2(2)`
/// `ENOSYS` and opens by `openat(2)` name by name, the feed's way to a
/// home's mount point and its datasets. This image has no home dataset,
/// so the feed itself opens no home here (the claim after this one): the
/// filter is shown by the probe's trace in its place.
pub(crate) fn the_feed_s_unit_refuses_openat2_and_lets_its_way_through(desktop: &Desktop) {
    let held = desktop.as_root(&format!(
        "systemctl show {FEED_CONFINEMENT} atomos-search-feed@claim-845.service"
    ));
    let properties: Vec<String> = held
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| format!("--property={line}"))
        .collect();
    assert!(
        properties
            .iter()
            .any(|property| property == "--property=RestrictSUIDSGID=yes"),
        "the feed unit's confinement: {held}"
    );
    let confined = desktop.as_root(&format!(
        "systemd-run --wait --pipe --collect --quiet {} \
         /usr/lib/atomos/atomos-testd opened-beneath / home",
        properties.join(" ")
    ));
    println!("feed: {held}\nfeed: {confined}");
    assert_eq!(
        confined.trim(),
        format!(
            "openat2: errno {}\nopenat: opened",
            atomos_syscall_process::Errno::NOSYS.raw_os_error()
        ),
        "under the feed unit's confinement"
    );
}

/// The breaker: a home that is no home dataset atomos made is never
/// granted the feed of a whole file system -- the feed's service refuses
/// it, the person's service says the refusal and follows the home by its
/// own marks, which the kernel checks against the person's permissions
/// (decision 0205, point 6) -- and the home was walked.
pub(crate) fn the_home_is_refused_the_feed_and_followed_by_its_own_marks(desktop: &Desktop) {
    // Asked by its name, as the shell's first search asks it (and starts
    // it, where the session has not).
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

/// The claim: Files' search asks the index by Files' own question, and
/// the index answers it as Files lists it (decision 0205 amended
/// 2026-12-29, roadmap M22.54): beneath a folder of the home, the names
/// that match, a hidden folder's only where Show Hidden Files asks for
/// them, the one not hidden first; and a folder outside the home not held,
/// which Files then walks itself. Asked by `busctl` as Files asks it, in
/// one login after the files are made and the index caught up: the
/// compositor finds no screen to draw Files' window on here.
pub(crate) fn files_search_asks_the_index_its_own_question(desktop: &Desktop) {
    let documents = "file:///home/ada/Documents";
    let asked = desktop.as_ada(&format!(
        "mkdir -p ~/Documents/.drafts && : > ~/Documents/files-claim-54.txt && \
         : > ~/Documents/.drafts/files-claim-54.odt && \
         busctl --user --timeout={seconds}s {CAUGHT_UP} && \
         busctl --user --timeout={seconds}s {FIND} {documents} files-claim false && \
         busctl --user --timeout={seconds}s {FIND} {documents} files-claim true && \
         busctl --user --timeout={seconds}s {FIND} file:///tmp files-claim false",
        seconds = Timeout::Answer.duration().as_secs()
    ));
    println!("search: Files asked:\n{asked}");
    let answers: Vec<&str> = asked
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("basbas "))
        .collect();
    assert_eq!(
        answers,
        [
            format!("basbas true 1 \"{documents}/files-claim-54.txt\" true 0"),
            format!(
                "basbas true 2 \"{documents}/files-claim-54.txt\" \
                 \"{documents}/.drafts/files-claim-54.odt\" true 0"
            ),
            "basbas false 0 true 0".to_owned(),
        ],
        "not answered as Files lists it: {asked}\n{}",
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
