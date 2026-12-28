// SPDX-License-Identifier: Apache-2.0

//! The ways out's kernel parameters (roadmap M3.138): typed in the networks
//! module's step, each key the kernel's own, or the step refused.

use atomos_modulekit::build::Build;
use atomos_modulekit::module::Legacy as _;
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::Step;

use super::common::sandboxes::Nothing;

/// Verifies: REQ-RESOURCE-51. Technique: partition -- a way out whose name
/// is no part of a key, in the step's own input. Oracle: sysctl.d(5) (a
/// key is its components, none holding `:`): refused in the networks
/// module's name, naming the key, and none of the ways written.
#[test]
fn a_way_out_whose_name_is_no_key_s_part_is_refused_and_nothing_written() {
    // A network's name is a word the configuration keeps to; the step's own
    // input is not. A name with a `:` -- an alias's, which the kernel has no
    // key of its own for -- would be a line systemd-sysctl cannot set: refused,
    // naming it, and none of the ways written.
    let mut image = super::common::image();
    let Err(error) = atomos_modules::networks::Networks.run(
        &Step::new(
            atomos_modules::networks::ID,
            "order the ways out",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("ways_out", "external lte:1"),
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a way out with no key of its own is refused");
    };
    let why = atomos_error::said(&error);
    assert!(
        why.contains("a kernel parameter's key") && why.contains("lte:1"),
        "{why}"
    );
    assert!(
        !image.exists("/etc/sysctl.d/70-atomos-ways-out.conf"),
        "{why}"
    );
}
