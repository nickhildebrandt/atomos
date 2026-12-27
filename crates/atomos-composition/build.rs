// SPDX-License-Identifier: Apache-2.0

//! Each kind's realiser's epoch, worked out rather than typed (decision
//! 0275 point 7, §13): a resource's content key is its realiser's epoch,
//! never the declaring module's, so each realiser's epoch is made of the
//! code its own module reaches -- `realiser_<kind>`, a top-level module of
//! this crate, `atomos-epoch`'s unit -- and nothing else. A realiser that
//! reaches another kind's realiser stops the build, naming both: a comment
//! in the unit realiser moves the unit realiser's epoch, and no other.

use std::fmt::Write as _;
use std::path::Path;

/// What every realiser's module is named after its kind: `realiser_` and
/// the kind's word, its hyphens written as underscores.
const REALISER: &str = "realiser_";

fn main() {
    let whose = "The realisers' epochs";
    let mut epochs = atomos_epoch::Epochs::read(
        atomos_epoch::workspace_directory(),
        (Path::new(""), env!("CARGO_PKG_NAME")),
        env!("CARGO_PKG_VERSION"),
        None,
    )
    .unwrap_or_else(|error| atomos_epoch::stop(&error, whose));
    let apart = epochs
        .apart(REALISER)
        .unwrap_or_else(|error| atomos_epoch::stop(&error, whose));
    let mut generated = String::new();
    let mut rows = String::new();
    for (module, derived) in &apart {
        let kind = module
            .strip_prefix(REALISER)
            .unwrap_or(module)
            .replace('_', "-");
        generated.push_str(&derived.comments(&kind));
        let _ = writeln!(
            rows,
            "    ({kind:?}, {}),",
            atomos_epoch::literal(&derived.with_name(&kind))
        );
    }
    let _ = write!(
        generated,
        "/// Each kind's realiser's epoch, by the kind's word.\n\
         pub(crate) const EPOCHS: &[(&str, [u8; 32])] = &[\n{rows}];\n"
    );
    print!("{}", epochs.instructions());
    atomos_epoch::generate(
        std::env::var_os("OUT_DIR").as_deref(),
        "realisers.rs",
        &generated,
    )
    .unwrap_or_else(|error| atomos_epoch::stop(&error, whose));
}
