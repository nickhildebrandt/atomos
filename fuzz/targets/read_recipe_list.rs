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
//!   that provides it, unbuilt where a plan or a replacement names it and
//!   never where a module's recipe ships it, and for every development
//!   package its entry's source.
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
    for (source, entry) in read.entries() {
        match &entry.disposition {
            Disposition::Planned { libraries, .. } | Disposition::Replaced { libraries, .. } => {
                for library in libraries {
                    assert_eq!(read.provider(library.as_str()), Some(source));
                    assert_eq!(read.unbuilt([library.as_str()]), [library.as_str()]);
                }
            }
            Disposition::Module { libraries, .. } => {
                for library in libraries {
                    assert_eq!(read.provider(library.as_str()), Some(source));
                    assert!(read.unbuilt([library.as_str()]).is_empty());
                }
            }
            Disposition::Recipe(_) | Disposition::Finished(_) | Disposition::Host(_) => {}
        }
        for package in &entry.development {
            assert_eq!(read.developed_by(package.as_str()), Some(source));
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
