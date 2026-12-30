// SPDX-License-Identifier: Apache-2.0

//! A module's step and the sandbox behind it: what the build facility
//! builds and what the dpkg step runs, under its grant, run as the sandbox
//! itself runs them, a refusal heard as a module's, and the holder named in
//! the log.

use std::path::Path;

use atomos_modulekit::rootfs::Entry;

use super::{ROOM, sandbox_in, with_a_shell};

/// What a module's step holds is the sandbox behind the trait, which runs
/// it as the sandbox itself does -- what the dpkg step runs, under the
/// package module's grant -- and says a failure as a module's refusal.
#[expect(
    clippy::disallowed_methods,
    reason = "the test runs the dpkg step through the sandbox behind the trait (§7a rule 17)"
)]
pub(super) fn as_a_module_runs_it(work: &Path) {
    let sandbox = sandbox_in(work);
    let given = atomos_engine::run::Supplied {
        sandbox: &sandbox,
        supplies: None,
        room: Some(ROOM),
    };
    // In a tree with no dpkg, what the dpkg step runs is refused, named.
    let mut image = with_a_shell();
    let Err(atomos_modulekit::sandbox::Refusal(said)) =
        atomos_modulekit::packages::Installation::default().installed(&given, &mut image)
    else {
        panic!("a dpkg that is not there ran");
    };
    assert!(said.starts_with("/usr/bin/dpkg in the sandbox: "), "{said}");
}

/// A recipe a module builds goes through the facility's door into the
/// sandbox behind the trait, which hands on everything it was given -- the
/// recipe's root and sources, the grant's commands and its variables -- and
/// says, under the grant, what it ran and what came back
/// (CONTRIBUTING §15.11). The smallest recipe there is: one source the test
/// lays, and one step that copies it into the output, by a compiler in name
/// only and an `env` that changes directory, both in the test's root.
#[expect(
    clippy::disallowed_methods,
    reason = "the test builds the XDP program's recipe through the facility's door into the sandbox behind the trait (§7a rule 17)"
)]
pub(super) fn a_recipe_is_built_behind_the_trait(work: &Path) {
    let sandbox = sandbox_in(work);
    let given = atomos_engine::run::Supplied {
        sandbox: &sandbox,
        supplies: None,
        room: Some(ROOM),
    };
    let facility: &dyn atomos_modulekit::facility::Facility = &given;
    let mut root = with_a_shell();
    // `env -C <directory> <program> <arguments>`, as the recipe's one
    // command starts the compiler in the build directory.
    root.put(
        "/usr/bin/env",
        Entry::file("#!/bin/sh\ncd \"$2\" && shift 2 && exec \"$@\"\n", 0o755),
    )
    .expect("written");
    // The compiler: its last argument the object it writes, which is the
    // source it is given, and beside it the locale its variables say.
    root.put(
        "/usr/bin/clang-19",
        Entry::file(
            "#!/bin/sh\nfor object; do :; done\n\
             busybox cp source.c \"$object\" && echo \"$LC_ALL\" > /destination/locale\n",
            0o755,
        ),
    )
    .expect("written");
    let source = atomos_modulekit::facility::Source {
        name: "source.c",
        contents: b"int program;\n",
    };
    let over = atomos_modulekit::facility::Recipe {
        root: &root,
        sources: &[source],
        declared: &std::collections::BTreeMap::new(),
    };
    let recipe = atomos_modulekit::recipes::XdpIngress {
        compiler: "clang-19",
        source: "source.c",
        object: "object.o",
    };
    let log = atomos_testkit::heard::listen();
    let built = recipe
        .build(facility, &over)
        .unwrap_or_else(|refusal| panic!("{}", refusal.0));
    let heard: Vec<String> = log
        .debug(atomos_engine::sandbox::RECIPE_SAID)
        .into_iter()
        .flat_map(|fields| {
            fields
                .into_iter()
                .filter(|(name, _)| name == atomos_engine::sandbox::RECIPE_LINE.word())
                .map(|(_, line)| line)
        })
        .collect();
    drop(log);
    assert_eq!(built.read("/object.o"), Some(&b"int program;\n"[..]));
    assert_eq!(built.read("/locale"), Some(&b"C.UTF-8\n"[..]));
    // Its record: each command under the grant, and what came back.
    let under = "in the recipe's sandbox, under the build facility's grant (CONTRIBUTING ";
    assert!(
        heard.iter().any(|line| line.starts_with(under)
            && line.contains(": env -C /source clang-19 ")
            && line.ends_with(" source.c -o /destination/object.o")),
        "the command is said under its grant: {heard:?}"
    );
    assert!(
        heard
            .iter()
            .any(|line| line
                .starts_with("the recipe's sandbox handed back its output, 2 paths, in ")),
        "what came back is said: {heard:?}"
    );
}
