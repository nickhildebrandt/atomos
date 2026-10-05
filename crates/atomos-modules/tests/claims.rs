// SPDX-License-Identifier: Apache-2.0

//! Every claim that reads back a file atomos writes holds for the file the
//! modules write.
//!
//! A claim's needle and the line it looks for live in two crates, and they
//! drift apart without a word: dnsmasq's range line gained a tag, its claim
//! went on looking for the old line, and only a booted machine would have
//! said so. So the examples are built here, in process, and every file claim
//! is asked of that image -- the files a module writes, that is: what a
//! package brings is not in an image built without a sandbox, and is asked of
//! the booted one.

mod base;

use std::path::Path;

use atomos_config::expectations::{self, Check};
use atomos_engine::plan;
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::{Rootfs, Sources};

fn built(example: &str) -> (atomos_config::Config, Rootfs) {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let source = std::fs::read_to_string(examples.join(example)).expect("the example");
    let config = atomos_config::parse(example, &source).expect("the example parses");
    let registry = atomos_modules::registry().expect("it registers");
    let sources = Sources::new(&examples);
    let auxiliary = plan::gather(
        &config,
        &registry,
        &sources,
        &atomos_modulekit::Generated::default(),
    )
    .expect("what the steps read");
    let plan = plan::derive(&config, &registry, &auxiliary).expect("a plan");
    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &sources,
        &base::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{example}: {}", atomos_modulekit::said(&error)));
    (config, image)
}

#[test]
fn every_file_claim_holds_for_the_files_the_modules_write() {
    let mut asked = 0;
    let mut wrong = Vec::new();
    for example in [
        "office-gateway.atomos.yaml",
        "runner.atomos.yaml",
        "kiosk.atomos.yaml",
    ] {
        let (config, image) = built(example);
        let text = |path: &str| {
            image
                .read(path)
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        };
        for claim in expectations::derive(&config) {
            let holds = match &claim.check {
                Check::FileContains { path, needle } => {
                    text(path).map(|found| found.contains(needle))
                }
                Check::FileEquals { path, content } => {
                    text(path).map(|found| found.trim() == content)
                }
                _ => None,
            };
            match holds {
                // Not written by a module: a package brings it, and the booted
                // machine is asked.
                None => {}
                Some(true) => asked += 1,
                Some(false) => wrong.push(format!("{example}: {} does not hold", claim.id)),
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(
        asked >= 20,
        "only {asked} file claims were asked: the examples stopped reaching the modules"
    );
}
