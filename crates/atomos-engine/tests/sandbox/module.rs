// SPDX-License-Identifier: Apache-2.0

//! A module's step and the sandbox behind it: what the build facility asks
//! and what the dpkg step runs, under its grant, run as the sandbox itself
//! runs them, a refusal heard as a module's, and the holder named in the log.

use std::path::Path;

use atomos_modulekit::rootfs::Entry;

use super::{ROOM, sandbox_in, with_a_shell};

/// What a module's step holds is the sandbox behind the trait, which runs
/// it as the sandbox itself does -- what the facility runs, under its
/// grant, which the build's log names: its question of the ids an
/// environment maps -- and says a failure as a module's refusal.
#[expect(
    clippy::disallowed_methods,
    reason = "the test asks the facility's question and runs the dpkg step through the sandbox behind the trait (§7a rule 17)"
)]
pub(super) fn as_a_module_runs_it(work: &Path) {
    let sandbox = sandbox_in(work);
    let given = atomos_engine::run::Supplied {
        sandbox: &sandbox,
        supplies: None,
        room: Some(ROOM),
    };
    let asked: &dyn atomos_modulekit::facility::Facility = &given;
    let question = atomos_modulekit::recipes::Question::UserIds;
    let mut environment = atomos_modulekit::facility::Environment::new();
    *environment.tree_mut() = with_a_shell();
    (environment.tree_mut())
        .link("/usr/bin/cat", "/usr/bin/busybox")
        .expect("linked");
    let log = atomos_testkit::heard::listen();
    let said = question
        .asked(asked, &mut environment)
        .unwrap_or_else(|refusal| panic!("{}", refusal.0));
    let heard = log.heard();
    drop(log);
    // The kernel's map of the namespace's ids: lines of three numbers.
    let map = String::from_utf8(said).expect("the kernel's words");
    assert!(
        map.lines().next().is_some_and(|line| {
            line.split_whitespace()
                .filter(|number| number.parse::<u32>().is_ok())
                .count()
                == 3
        }),
        "{map:?}"
    );
    // And the build's log names the holder of the command it ran (CONTRIBUTING
    // §15.11; oracle: the log's lines, as this test's own capture hears them).
    let holder = "asked in the sandbox, under the build facility's grant (CONTRIBUTING ";
    assert!(
        heard.iter().any(|(_, line)| line.starts_with(holder)
            && line.ends_with(": /usr/bin/cat /proc/self/uid_map")),
        "the question's holder is named: {heard:?}"
    );
    // A program that cannot be started is refused, named.
    let tree = environment.tree_mut();
    tree.remove("/usr/bin/cat").expect("taken away");
    tree.put("/usr/bin/cat", Entry::file("no program", 0o644))
        .expect("written");
    let Err(atomos_modulekit::sandbox::Refusal(said)) = question.asked(asked, &mut environment)
    else {
        panic!("a program that could not be started was a success");
    };
    assert!(
        said.starts_with("/usr/bin/cat in the sandbox: ")
            && said.contains("could not be started: Permission denied"),
        "{said}"
    );
    // What the dpkg step runs goes through the same door, under the package
    // module's grant: in a tree with no dpkg, it is refused, named.
    let mut image = with_a_shell();
    let Err(atomos_modulekit::sandbox::Refusal(said)) =
        atomos_modulekit::packages::Installation::default().installed(&given, &mut image)
    else {
        panic!("a dpkg that is not there ran");
    };
    assert!(said.starts_with("/usr/bin/dpkg in the sandbox: "), "{said}");
}
