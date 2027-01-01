// SPDX-License-Identifier: Apache-2.0

//! The recipe list (roadmap M24.8), as atomos-recipe reads it and holds it
//! to the line's recipes: a file of atomos's configuration language that a
//! person writes as the base's sources are planned and built
//! (CONTRIBUTING.md 7: every parser boundary). What is checked, and
//! nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - a list read answers for every library its entries name the source
//!   that names it; the source that provides it where a plan or a
//!   module's recipe names it -- unbuilt for a plan, never for a module --,
//!   and none for a replacement, whose library is awaited, unbuilt and not
//!   lacking; and no development package is named by two entries;
//! - a module's library is laid by the module its recipe is registered
//!   with, and lacking on an image exactly where that module is not on
//!   it; a plan's and a replacement's are laid by no module and lack on no
//!   image;
//! - a source the base keeps for its linkers is read only where each of
//!   them is kept; `asked` stands only beside an entry that takes its
//!   source away, and an example's ask is unoffered exactly where the
//!   entry takes the source away without naming the example;
//! - every source it has an entry for is listed, and a name no entry can
//!   have is not, so that an image's source is named unlisted exactly
//!   where the list has no entry for it.
//!
//! Checksums: none.

use atomos_recipe::list::{self, Disposition, ModuleRecipe};

/// One run.
fn exercise(data: &[u8], (recipes, modules): &(Vec<atomos_recipe::Recipe>, Vec<ModuleRecipe>)) {
    let text = String::from_utf8_lossy(data);
    let first = list::read(&text, recipes, modules, &atomos_recipe::BASE.layout);
    let again = list::read(&text, recipes, modules, &atomos_recipe::BASE.layout);
    assert_eq!(
        first.as_ref().map_err(|error| atomos_error::said(error)),
        again.as_ref().map_err(|error| atomos_error::said(error)),
        "read, or refused, the same each time"
    );
    let Ok(read) = first else {
        return;
    };
    // No name Debian Policy allows, so no entry's: an upper-case letter.
    assert_eq!(read.unlisted(["Unlisted"]), ["Unlisted"]);
    let mut developers = std::collections::BTreeSet::new();
    for (source, entry) in read.entries() {
        assert!(read.unlisted([source.as_str()]).is_empty());
        let takes_away = matches!(
            entry.disposition,
            Disposition::LeftOut(_) | Disposition::Replaced { .. }
        );
        match &entry.disposition {
            Disposition::Planned {
                libraries,
                linked_by,
                ..
            } => {
                for library in libraries {
                    assert_eq!(read.provider(library.as_str()), Some(source));
                    assert_eq!(read.unbuilt([library.as_str()]), [library.as_str()]);
                    assert_eq!(read.laid_by(library.as_str()), None);
                    assert!(read.unprovided([library.as_str()], |_| false).is_empty());
                }
                for linker in linked_by {
                    assert!(read.entries().get(linker).is_some_and(|linked| matches!(
                        linked.disposition,
                        Disposition::Recipe(_)
                            | Disposition::Planned { .. }
                            | Disposition::Module { .. }
                    )));
                }
            }
            Disposition::Replaced { libraries, .. } => {
                for library in libraries {
                    assert_eq!(read.source_of(library.as_str()), Some(source));
                    assert_eq!(read.provider(library.as_str()), None);
                    assert_eq!(read.unbuilt([library.as_str()]), [library.as_str()]);
                    assert_eq!(read.laid_by(library.as_str()), None);
                    assert!(read.unprovided([library.as_str()], |_| false).is_empty());
                }
            }
            Disposition::Module { recipe, libraries } => {
                let module = modules
                    .iter()
                    .find(|registered| registered.name == *recipe)
                    .map(|registered| registered.module);
                assert!(module.is_some(), "a module entry's recipe is registered");
                for library in libraries {
                    let library = library.as_str();
                    assert_eq!(read.provider(library), Some(source));
                    assert!(read.unbuilt([library]).is_empty());
                    assert_eq!(read.laid_by(library), module);
                    assert!(
                        read.unprovided([library], |laid| Some(laid) == module)
                            .is_empty()
                    );
                    assert_eq!(
                        read.unprovided([library], |laid| Some(laid) != module),
                        [library]
                    );
                }
            }
            Disposition::Recipe(_)
            | Disposition::Finished(_)
            | Disposition::Host(_)
            | Disposition::LeftOut(_) => {}
        }
        let asking = entry.asked.as_ref();
        assert!(asking.is_none() || takes_away);
        // An example by a name no example can have: an upper-case letter.
        assert_eq!(
            read.unoffered("Example", [source.as_str()]).len(),
            usize::from(takes_away)
        );
        for example in asking.iter().flat_map(|asked| &asked.examples) {
            assert!(
                read.unoffered(example.as_str(), [source.as_str()])
                    .is_empty()
            );
            assert!(read.no_longer_asked(example.as_str(), []).contains(&source));
        }
        for package in &entry.development {
            assert!(developers.insert(package), "one source's: {package:?}");
        }
    }
}

/// The line's recipes every input is read against -- an image's and the
/// toolchain's -- and its modules' recipes, or the end of the run.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn recipes() -> (Vec<atomos_recipe::Recipe>, Vec<ModuleRecipe>) {
    let read = || -> Result<Vec<atomos_recipe::Recipe>, atomos_recipe::Refused> {
        let mut recipes = atomos_base_line::recipes()?;
        recipes.extend(atomos_base_line::toolchain_recipes()?);
        Ok(recipes)
    };
    let recipes = read().unwrap_or_else(|error| {
        eprintln!("read_recipe_list: the line's recipes are refused: {error}");
        std::process::exit(3);
    });
    let modules = atomos_base_line::module_recipes().unwrap_or_else(|error| {
        eprintln!("read_recipe_list: the line's modules' recipes are refused: {error}");
        std::process::exit(3);
    });
    (recipes, modules)
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run_with(recipes, |line, data| exercise(data, line));
}
