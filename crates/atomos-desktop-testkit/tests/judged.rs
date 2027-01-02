// SPDX-License-Identifier: Apache-2.0

//! A record of the look's references held to the views the window tests
//! reach (measurement 0425): every golden of every crate that tests with
//! the harness, recorded by the run named in each variant the record was
//! made in, and no view besides, none an earlier run left.

use std::path::Path;

use atomos_desktop_testkit::reference::{self, Variant};
use atomos_testkit::golden::record;

#[test]
#[ignore = "a measurement: run it with --ignored when ATOMOS_REFERENCES names a record and ATOMOS_REFERENCE_RUN the run of every window target that made it"]
fn a_record_holds_every_view_the_window_tests_reach_in_each_of_its_variants() {
    let record = std::env::var_os(record::DIRECTORY)
        .unwrap_or_else(|| panic!("{} names no record", record::DIRECTORY));
    let record = Path::new(&record);
    let run = std::env::var(record::RUN)
        .unwrap_or_else(|_| panic!("{} names no run whose views to judge", record::RUN));
    let variants: Vec<Variant> = Variant::ALL
        .into_iter()
        .filter(|variant| record.join(variant.name()).is_dir())
        .collect();
    assert!(
        !variants.is_empty(),
        "{} holds no variant's views",
        record.display()
    );
    // Every crate's goldens are what the window tests reach.
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
    let judged = reference::judged(record, &crates, &variants, &run)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for judgement in &judged {
        println!(
            "{}: {} views reached, {} recorded, {} lacking, {} no golden names, {} of an earlier run",
            judgement.variant.name(),
            judgement.reached,
            judgement.recorded,
            judgement.lacking.len(),
            judgement.unreached.len(),
            judgement.earlier.len()
        );
        for view in &judgement.lacking {
            println!("  lacking {}", view.display());
        }
        for view in &judgement.unreached {
            println!("  no golden names {}", view.display());
        }
        for view in &judgement.earlier {
            println!("  of an earlier run {}", view.display());
        }
    }
    assert!(
        judged.iter().all(reference::Judgement::whole),
        "a variant's record is not whole: see above"
    );
}
