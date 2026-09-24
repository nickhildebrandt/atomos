// SPDX-License-Identifier: Apache-2.0

//! What an image says it is, to somebody who has only the image.

mod base;

use atomos_config::{expectations, parse};
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Entry;
use atomos_modulekit::{Rootfs, Sources};

/// What the base image says before anything of ours is in it.
const DEBIAN: &str = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n\
                      NAME=\"Debian GNU/Linux\"\n\
                      VERSION_ID=\"13\"\n\
                      ID=debian\n\
                      HOME_URL=\"https://www.debian.org/\"\n";

const OS_RELEASE: &str = "/usr/lib/os-release";

fn build(source: &str) -> Rootfs {
    let config = parse("gw.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut image = base::image();
    image
        .write(OS_RELEASE, DEBIAN.as_bytes(), 0o644)
        .expect("the base image has one");
    image
        .put(
            "/etc/os-release",
            Entry {
                content: atomos_modulekit::rootfs::Content::Symlink(
                    "../usr/lib/os-release".to_owned(),
                ),
                mode: 0o777,
                owner: atomos_modulekit::rootfs::Owner::ROOT,
                xattrs: std::collections::BTreeMap::new(),
            },
        )
        .expect("and a link to it");

    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &base::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

fn text(image: &Rootfs, path: &str) -> String {
    String::from_utf8(image.read(path).expect("a file").to_vec()).expect("a text file")
}

#[test]
fn an_image_says_which_build_it_is() {
    let written = text(&build("schema: 2\nname: gw\n"), OS_RELEASE);
    assert!(written.contains("IMAGE_ID=gw\n"), "{written}");
}

#[test]
fn a_description_becomes_the_name_a_person_sees() {
    let written = text(
        &build("schema: 2\nname: gw\ndescription: The one in the cupboard\n"),
        OS_RELEASE,
    );
    assert!(
        written.contains("PRETTY_NAME=\"The one in the cupboard\"\n"),
        "{written}"
    );
    assert!(
        !written.contains("Debian GNU/Linux 13 (trixie)"),
        "and the distribution's is gone rather than there twice:\n{written}"
    );
}

#[test]
fn what_the_distribution_said_about_itself_is_kept() {
    // Still true, and still the answer to "whose packages am I holding".
    let written = text(&build("schema: 2\nname: gw\n"), OS_RELEASE);
    for line in [
        "ID=debian",
        "VERSION_ID=\"13\"",
        "HOME_URL=\"https://www.debian.org/\"",
        // Nothing replaced it, so it stays.
        "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"",
    ] {
        assert!(written.contains(line), "{line} is missing:\n{written}");
    }
}

#[test]
fn every_claim_about_identity_is_a_line_something_writes() {
    // The rule this file exists for: a claim nothing makes true is a sentence
    // in a document.
    use atomos_config::expectations::Check;

    let source = "schema: 2\nname: gw\ndescription: The one in the cupboard\n";
    let config = parse("gw.yaml", source).expect("it parses");
    let written = text(&build(source), OS_RELEASE);

    let mut seen = 0;
    for claim in expectations::derive(&config) {
        if !claim.id.starts_with("identity:") {
            continue;
        }
        let Check::FileContains { path, needle } = &claim.check else {
            panic!("{} is not a file claim any more", claim.id);
        };
        assert_eq!(path, OS_RELEASE, "{}", claim.id);
        assert!(written.contains(needle), "{} claims {needle:?}", claim.id);
        seen += 1;
    }
    assert_eq!(seen, 2, "both halves were checked");
}

#[test]
fn a_base_image_that_says_nothing_still_produces_a_file() {
    // Nothing to keep is not a failure: what matters is what comes out.
    use atomos_modulekit::{Build, Module as _, Step};

    let mut image = base::image();
    atomos_modules::identity::Identity
        .run(
            &Step::new("identity", "say what this is").with("name", "gw"),
            &mut Build {
                image: &mut image,
                sources: &base::nothing_to_read(),
                sandbox: &base::Nothing,
            },
        )
        .expect("a file of its own");
    assert!(text(&image, OS_RELEASE).contains("IMAGE_ID=gw"));
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::{Build, Module as _, Step};

    let mut image = base::image();
    let Err(error) = atomos_modules::identity::Identity.run(
        &Step::new("identity", "say what this is"),
        &mut Build {
            image: &mut image,
            sources: &base::nothing_to_read(),
            sandbox: &base::Nothing,
        },
    ) else {
        panic!("a step with no name should be refused");
    };
    assert!(error.to_string().contains("no name"), "{error}");
}
