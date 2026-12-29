// SPDX-License-Identifier: Apache-2.0

//! What the manifest's tests share: the manifest every partition starts
//! from.

use atomos_program_manifest::ProgramManifest;

/// A program that asks for nothing.
pub(crate) fn plain() -> ProgramManifest {
    ProgramManifest::new("thing", "A thing that runs")
}
