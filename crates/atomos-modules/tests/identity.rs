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
                      VERSION_CODENAME=trixie\n\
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
    let written = text(&build("name: gw\n"), OS_RELEASE);
    assert!(written.contains("IMAGE_ID=gw\n"), "{written}");
}

#[test]
fn a_description_becomes_the_name_a_person_sees() {
    let written = text(
        &build("name: gw\ndescription: The one in the cupboard\n"),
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
fn a_description_a_shell_would_read_differently_is_written_as_it_was_meant() {
    // os-release is read by shells as well as by systemd: an unescaped quote
    // would end the value early, and a `$` would be expanded.
    let written = text(
        &build("name: gw\ndescription: 'Ben''s \"lab\", $5 a `month` \\o/'\n"),
        OS_RELEASE,
    );
    assert!(
        written.contains(r#"PRETTY_NAME="Ben's \"lab\", \$5 a \`month\` \\o/""#),
        "{written}"
    );
}

#[test]
fn what_the_distribution_said_about_itself_is_kept() {
    // Still true, and still the answer to "whose packages am I holding".
    let written = text(&build("name: gw\n"), OS_RELEASE);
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

    // With a quote in it, so that the claim has to spell it the way the
    // module writes it.
    let source = "name: gw\ndescription: The \"one\" in the cupboard\n";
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
            &Step::new(
                "identity",
                "say what this is",
                atomos_modulekit::Limit::minutes(1),
            )
            .with("name", "gw")
            .with("target", "installation"),
            &mut Build {
                image: &mut image,
                sources: &base::nothing_to_read(),
                sandbox: &base::Nothing,
                written: &atomos_modulekit::Written::default(),
                images: &atomos_modulekit::images::NoImages,
                builds: &atomos_modulekit::builds::NoBuilds,
            },
        )
        .expect("a file of its own");
    assert!(text(&image, OS_RELEASE).contains("IMAGE_ID=gw"));
}

#[test]
fn the_image_carries_no_machine_identity_of_its_own() {
    // The base image ships one, and it is the same one in every copy: every
    // machine built from one configuration would answer to the same name on a
    // DHCP lease and in a journal. Empty is systemd's own way of saying "make
    // one on the first boot".
    let mut image = base::image();
    image
        .write(
            "/etc/machine-id",
            b"490263ea89ff4cd4abeeb912c01cd79d\n",
            0o444,
        )
        .expect("the one the base image ships");

    let config = parse("gw.yaml", "name: gw\n").expect("it parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &base::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));

    let entry = image.entry("/etc/machine-id").expect("still there");
    assert_eq!(
        image.read("/etc/machine-id"),
        Some(&b""[..]),
        "empty, not absent: an absent one is a machine that may decide the identity is transient"
    );
    assert_eq!(entry.mode, 0o444, "the mode systemd ships");
}

#[test]
fn a_package_that_made_one_in_the_sandbox_does_not_get_to_keep_it() {
    // A maintainer script that runs systemd-machine-id-setup makes an identity
    // for the sandbox, which is not a machine. This is why emptying it is also
    // apt's business and not only this module's.
    use atomos_modulekit::Build;
    use std::collections::BTreeMap;

    struct Generating;
    impl atomos_modulekit::sandbox::Sandbox for Generating {
        fn run(
            &self,
            image: &mut Rootfs,
            _: &[Vec<String>],
            _: &BTreeMap<String, String>,
        ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
            let mut entries = image.entries().clone();
            entries.insert(
                "etc/machine-id".to_owned(),
                atomos_modulekit::rootfs::Entry::file("0123456789abcdef0123456789abcdef", 0o444),
            );
            image
                .undergo(&[], entries.into_iter().collect())
                .expect("a tree the image can hold");
            Ok(())
        }
    }

    let mut image = base::image();
    atomos_modules::apt::install(
        &mut Build {
            image: &mut image,
            sources: &base::nothing_to_read(),
            sandbox: &Generating,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &atomos_modulekit::builds::NoBuilds,
        },
        &atomos_modules::apt::Request {
            packages: vec!["anything".to_owned()],
        },
    )
    .expect("an install");
    assert_eq!(image.read("/etc/machine-id"), Some(&b""[..]));
}

#[test]
fn a_machine_id_a_package_rewrote_is_not_a_package_taking_the_file() {
    // When a module wrote the machine id before an install -- this one, if a
    // step that installs ever came after it -- a maintainer script that makes
    // one is not taking a file of ours: apt empties it again after every run,
    // and that is apt's own correction rather than a package's decision.
    use atomos_modulekit::Build;
    use std::collections::{BTreeMap, BTreeSet};

    struct Generating;
    impl atomos_modulekit::sandbox::Sandbox for Generating {
        fn run(
            &self,
            image: &mut Rootfs,
            _: &[Vec<String>],
            _: &BTreeMap<String, String>,
        ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
            let mut entries = image.entries().clone();
            entries.insert(
                "etc/machine-id".to_owned(),
                atomos_modulekit::rootfs::Entry::file("fedcba9876543210fedcba9876543210", 0o444),
            );
            image
                .undergo(&[], entries.into_iter().collect())
                .expect("a tree the image can hold");
            Ok(())
        }
    }

    let mut image = base::image();
    atomos_modules::identity::forget_the_machine(&mut image).expect("forgotten");
    let mut written = atomos_modulekit::Written::default();
    written.wrote(
        atomos_modules::identity::ID,
        &BTreeSet::from(["etc/machine-id".to_owned()]),
    );
    atomos_modules::apt::install(
        &mut Build {
            image: &mut image,
            sources: &base::nothing_to_read(),
            sandbox: &Generating,
            written: &written,
            images: &atomos_modulekit::images::NoImages,
            builds: &atomos_modulekit::builds::NoBuilds,
        },
        &atomos_modules::apt::Request {
            packages: vec!["anything".to_owned()],
        },
    )
    .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(image.read("/etc/machine-id"), Some(&b""[..]));
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::{Build, Module as _, Step};

    let mut image = base::image();
    let Err(error) = atomos_modules::identity::Identity.run(
        &Step::new(
            "identity",
            "say what this is",
            atomos_modulekit::Limit::minutes(1),
        ),
        &mut Build {
            image: &mut image,
            sources: &base::nothing_to_read(),
            sandbox: &base::Nothing,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &atomos_modulekit::builds::NoBuilds,
        },
    ) else {
        panic!("a step with no name should be refused");
    };
    assert!(error.to_string().contains("no name"), "{error}");
}

// --- how the image reaches its machine ---------------------------------

#[test]
fn the_image_says_how_it_reaches_its_machine() {
    // The one thing about an image that changes what the first boot may assume:
    // an installation has somewhere to record that first-boot work happened, and
    // a network-booted machine has nowhere, so it happens again every time.
    for (source, expected) in [
        ("name: gw\n", "installation\n"),
        ("name: gw\ntarget: installation\n", "installation\n"),
        ("name: gw\ntarget: network_boot\n", "network_boot\n"),
        ("name: gw\ntarget: vm\n", "vm\n"),
    ] {
        let image = build(source);
        assert_eq!(
            String::from_utf8(
                image
                    .read("/etc/atomos/target")
                    .expect("the image says so")
                    .to_vec()
            )
            .expect("text"),
            expected,
            "for {source:?}"
        );
    }
}

#[test]
fn changing_how_it_reaches_its_machine_is_a_different_step() {
    // §13: a step served from the cache with the previous answer would tell the
    // first boot the wrong thing about the machine it is on.
    use atomos_engine::plan::{self, Auxiliary};

    let key = |source: &str| {
        let config = atomos_config::parse("gw.yaml", source).expect("the fixture parses");
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, "identity")
            .first()
            .expect("the step")
            .key
    };
    assert_ne!(
        key("name: gw\ntarget: installation\n"),
        key("name: gw\ntarget: network_boot\n")
    );
}
