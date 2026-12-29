// SPDX-License-Identifier: Apache-2.0

//! A person's numbers are their entry's alone (Q-125, amended 2026-12-24;
//! roadmap M4.190): a person added whose name leads to another's id is
//! refused until written apart, and the files the first one keeps on what
//! outlives the image -- her home, a dataset of the machine's pool
//! (D-20261229-1348) -- stay theirs, and not the newcomer's, through
//! the version that adds him, pushed the atomos way (decision 0098).

use atomos_qemu::machine;
use atomos_testkit::qemu::{self, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::login::BOUNDED_CONFIGURATION;
use crate::acceptance::pooled::ORDINARY;
use crate::acceptance::slots::{
    Started, Update, held_with_the_updater, of_the_start, until_said, updated_on_a_pool,
};
use crate::acceptance::slotted::{HOME_KEPT, HOME_WRITTEN};
use crate::acceptance::versions::HER_HOME_CLAIMS;
use crate::acceptance::vm::changed_in_its_project;
use crate::common::fixtures::edited;

/// A person whose name leads to ada's id, 36398, and comes before hers by
/// name: given the next free id in the order of the names, as ids were
/// until 2026-12-24, aabdo took 36398 and ada's files with it.
const NEWCOMER: &str = "  - name: aabdo\n    shell: /bin/bash\n    service: false\n";

/// Requirement M4.190 (Q-125, amended 2026-12-24): a person added whose
/// name leads to another's id is refused, naming both and a free id; and,
/// written apart, the first one's file on the pool stays hers, not his and
/// closed to him through the update that adds him. Technique: state
/// transition (the version before, the update, the version after). Oracle:
/// specification -- the refusal's words; the project's own tests in each
/// version, `ada` writing her file as herself, then owning it (`test -O`),
/// `aabdo` not its owner (`test ! -O`) and not let read it (`test ! -r`),
/// as the machine's daemon reports them -- the first two fail where the
/// newcomer took her id and her file with it, the third where her file is
/// open to others.
#[test]
fn a_person_added_whose_name_leads_to_another_s_id_leaves_the_first_one_s_files_theirs() {
    // One machine on its pool, restarted into the update pushed onto it.
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    // The newcomer, as anybody would add them: refused, naming both and a
    // free id, before anything is built.
    let refused_at = at.join("refused");
    changed_in_its_project(&refused_at, BOUNDED_CONFIGURATION, |fixture| {
        edited(
            &fixture,
            "    service: false\n",
            &format!("    service: false\n{NEWCOMER}"),
        )
    });
    let refused = crate::common::atomos()
        .args(["validate".as_ref(), refused_at.as_os_str()])
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success()
            && said.contains("\"ada\" and \"aabdo\" would both have the id 36398")
            && said.contains("`uid: 36399` is free"),
        "{said}"
    );

    // Written apart, pushed as the version after onto the machine whose
    // pool holds her home and the file she wrote there.
    let update = updated_on_a_pool(&at, Update::AsBuilt, [&HOME_WRITTEN, &HOME_KEPT]);
    let Started { machine, port } = update.started(&at);
    let line = |version: &str| format!("atomos-init: the version is {version}");
    let (before, started) = (line(&update.before), line(&update.after));
    let first = until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    // Her home's claims ([`HER_HOME_CLAIMS`]): hers, her group's, `0700`,
    // given to her at every start.
    let [owner, group, mode] = HER_HOME_CLAIMS;
    held_with_the_updater(&first, &[owner, group, mode, "tests:written-by-ada"]);
    // Taken before the update that restarts it is pushed: what its daemon
    // says from here on is the update's start's.
    let from = machine.transcript().len();
    let publishing = update.publishing(port);
    let said = plain(&machine.waiting_for(
        &format!("{started:?} or {before:?} again"),
        Timeout::Scenario.duration(),
        |said| {
            let said = plain(said);
            said.contains(&started) || said.matches(&before).count() > 1
        },
    ));
    assert!(
        said.contains(&started),
        "restarted into {} again, not {}:\n{}",
        update.before,
        update.after,
        tail(&said)
    );
    let said = machine
        .waiting_for(
            &format!("TESTD summary after {started:?}"),
            Timeout::Boot.duration(),
            |said| said.transcript()[from..].contains("TESTD summary"),
        )
        .plain();
    let booted = of_the_start(&said, &started, from);
    held_with_the_updater(
        &booted,
        &[
            owner,
            group,
            mode,
            "tests:kept-by-ada",
            "tests:not-aabdo-s",
            "tests:closed-to-aabdo",
        ],
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    drop(machine);
}
