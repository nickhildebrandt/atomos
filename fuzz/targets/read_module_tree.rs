// SPDX-License-Identifier: Apache-2.0

//! A kernel's module tree as `depmod` describes it, read by the one reader
//! the build and PID 1 share (§7: every parser boundary; roadmap M15.71):
//! the input's parts, split at zero bytes, read as `modules.dep`,
//! `modules.softdep` with `modules.weakdep`, `modules.alias` and
//! `modules.builtin`. Each is read or refused, never a panic -- in PID 1 a
//! machine that stops before it can say why --; what is read is written
//! back and read as itself; and over a tree read whole, every module's load
//! order holds each file once and the module itself, and -- where each
//! module's line names what its needs need too, as `depmod` writes it -- a
//! tree restricted to what roots carry loads each of them as the whole
//! does. Not asserted here: that each module loads after every module it
//! needs, which a soft dependency leading back into a module's own needs
//! breaks in kmod's order as in this one (A needs B, B places C before it,
//! C needs A: A, C, B); the property test holds it on trees without such a
//! cycle. Among its seeds are Linux 7.3.10's own files, from a
//! build of its defconfig with the boot storage, dm-verity, ext4, FAT and
//! firmware-loading cards as modules.

use std::collections::{BTreeMap, BTreeSet};

use atomos_kernel_modules::tree::Tree;
use atomos_kernel_modules::{Name, aliases, builtin, dependencies, soft};

/// One run: the input's parts read, and the tree they make walked.
fn exercise(data: &[u8]) {
    let mut parts = data.split(|byte| *byte == 0);
    let mut next = || String::from_utf8_lossy(parts.next().unwrap_or_default()).into_owned();
    let (listed, softdeps, answered, built) = (next(), next(), next(), next());

    let read_dependencies = dependencies::read(&listed);
    if let Ok(read) = &read_dependencies {
        assert_eq!(
            dependencies::read(&read.written()).as_ref(),
            Ok(read),
            "modules.dep read back"
        );
    }
    let read_soft = soft::read(&softdeps);
    if let Ok(read) = &read_soft {
        let again = soft::read(&format!(
            "{}{}",
            read.softdeps_written(),
            read.weakdeps_written()
        ))
        .expect("modules.softdep read back");
        assert_eq!(again.softdep_lines().count(), read.softdep_lines().count());
        assert_eq!(again.weakdep_lines().count(), read.weakdep_lines().count());
    }
    let read_aliases = aliases::read(&answered);
    if let Ok(read) = &read_aliases {
        assert_eq!(
            aliases::read(&read.written()).as_ref(),
            Ok(read),
            "modules.alias read back"
        );
        // A modalias, or any name, matched against every pattern.
        let _ = read.modules(&softdeps);
    }
    let read_builtin = builtin::read(&built);

    if let (Ok(dependencies), Ok(soft), Ok(aliases), Ok(builtin)) =
        (read_dependencies, read_soft, read_aliases, read_builtin)
    {
        let tree = Tree::new(dependencies, soft, aliases, builtin);
        for module in tree.dependencies().modules() {
            let order = tree.load_order(&module.name());
            let at: BTreeMap<&str, usize> = order
                .iter()
                .enumerate()
                .map(|(at, loaded)| (loaded.path.as_str(), at))
                .collect();
            assert_eq!(at.len(), order.len(), "each file once");
            assert!(at.contains_key(module.path.as_str()), "the module itself");
        }
        let roots: Vec<Name> = tree
            .dependencies()
            .modules()
            .step_by(2)
            .map(|module| module.name())
            .collect();
        let carried: BTreeSet<Name> = tree.carried(roots);
        let restricted = tree.restricted(&carried);
        if closed(&tree) {
            for name in &carried {
                assert_eq!(restricted.load_order(name), tree.load_order(name), "{name}");
            }
        }
    }
}

/// Whether each module's line names what its needs need as well, as
/// `depmod` writes every line: what the reader does not ask of a text, and
/// what a restricted tree loading as the whole does rests on.
fn closed(tree: &Tree) -> bool {
    tree.dependencies().modules().all(|module| {
        module.needs.iter().all(|need| {
            tree.dependencies().at(need).is_none_or(|needed| {
                needed
                    .needs
                    .iter()
                    .all(|further| module.needs.contains(further))
            })
        })
    })
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_module_tree: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
