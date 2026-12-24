// SPDX-License-Identifier: Apache-2.0

//! The central search on a booted desktop session (decision 0205, roadmap
//! M22.48): the person's search service started by its name, its
//! home -- no home dataset on this image -- refused the privileged feed
//! and followed by the service's own marks, and a file made in the home
//! after the walk found by the shell's search, asked on the person's
//! session bus as the shell asks it once the service says its index caught
//! up with the home.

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

/// The service's own call that answers once its index has taken in every
/// change of the home made before it (`atomos_search::interface::CATCH_UP`),
/// for `busctl` after its options.
const CAUGHT_UP: &str = "call de.ts13.atomos.Search /de/ts13/atomos/Search \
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
