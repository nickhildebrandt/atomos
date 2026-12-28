// SPDX-License-Identifier: Apache-2.0

//! The central search on a booted desktop session (decision 0205, roadmap
//! M22.48): the person's search service started by its name, its
//! home -- no home dataset on this image -- refused the privileged feed
//! and followed by the service's own marks, and a file made in the home
//! after the walk found by the shell's search, asked on the person's
//! session bus as the shell asks it once the service says its index caught
//! up with the home; and what any person sends the feed's socket answered,
//! each instance it started ending successfully (roadmap M22.627).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use atomos_testkit::timeout::Timeout;

use crate::acceptance::alarms::Desktop;

/// The journal of the person's search service.
const SERVICE: &str = "_SYSTEMD_USER_UNIT=atomos-search.service";

/// The shell's call of the provider, for the terms after it.
const SEARCHED: &str = "busctl --user call de.ts13.atomos.Search /de/ts13/atomos/Search \
                        org.gnome.Shell.SearchProvider2 GetInitialResultSet as 1";

/// The provider's interface at the service, for `busctl` after its
/// options, a method and its arguments after it: as the shell calls it.
pub(crate) const PROVIDER: &str = "call de.ts13.atomos.Search /de/ts13/atomos/Search \
                                   org.gnome.Shell.SearchProvider2";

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
        |line| line.contains("atomos-search: walked: "),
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
/// connection ended after it -- is answered, said to the journal at notice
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
            &format!("-t atomos-search-feed -p notice..notice --since @{since} -o with-unit"),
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
