// SPDX-License-Identifier: Apache-2.0

//! What an image says it is, to somebody who has only the image.

mod common;

use atomos_config::expectations;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::{Entry, Rootfs};
use atomos_modulekit::sources::Sources;

use common::files::text;

/// What the root says before anything of ours is in it.
const DEBIAN: &str = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n\
                      NAME=\"Debian GNU/Linux\"\n\
                      VERSION_ID=\"13\"\n\
                      VERSION_CODENAME=trixie\n\
                      ID=debian\n\
                      HOME_URL=\"https://www.debian.org/\"\n";

const OS_RELEASE: &str = "/usr/lib/os-release";

/// `source` built on the stand-in image with Debian's os-release in it, as
/// the root has it: a file, and a link to it.
fn build_on_debian(source: &str) -> Rootfs {
    let mut image = common::image();
    image
        .write(OS_RELEASE, DEBIAN.as_bytes(), 0o644)
        .expect("the root has one");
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

    let config = common::alone(source);
    common::build_into(&mut image, &config, &common::sandboxes::Nothing);
    image
}

#[test]
fn an_image_says_which_build_it_is() {
    let written = text(&build_on_debian(""), OS_RELEASE);
    assert!(written.contains("IMAGE_ID=gw\n"), "{written}");
}

#[test]
fn a_description_becomes_the_name_a_person_sees() {
    let written = text(
        &build_on_debian("description: The one in the cupboard\n"),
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
        &build_on_debian("description: 'Ben''s \"lab\", $5 a `month` \\o/'\n"),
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
    let written = text(&build_on_debian(""), OS_RELEASE);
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
    let source = "description: The \"one\" in the cupboard\n";
    let config = common::alone(source);
    let image = build_on_debian(source);
    let written = text(&image, OS_RELEASE);

    let mut seen = 0;
    for claim in expectations::derive(&config) {
        if !claim.id.starts_with("identity:") {
            continue;
        }
        match &claim.check {
            Check::FileContains { path, needle } => {
                assert_eq!(path, OS_RELEASE, "{}", claim.id);
                assert!(written.contains(needle), "{} claims {needle:?}", claim.id);
            }
            // The link the root carries, which the module writes through.
            Check::SymlinkTargetEndsWith { path, suffix } => {
                let entry = image.entry(path).expect("the link is there");
                let atomos_modulekit::rootfs::Content::Symlink(target) = &entry.content else {
                    panic!("{path} is not a link: {:?}", entry.content);
                };
                assert!(
                    target.ends_with(suffix.as_str()),
                    "{} claims {suffix:?}",
                    claim.id
                );
            }
            other => panic!("{} is neither a file nor a link claim: {other:?}", claim.id),
        }
        seen += 1;
    }
    assert_eq!(
        seen, 3,
        "the name, the description and the link were checked"
    );
}

#[test]
fn a_base_image_that_says_nothing_still_produces_a_file() {
    // Nothing to keep is not a failure: what matters is what comes out.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    atomos_modules::identity::Identity
        .run(
            &Step::new(
                "identity",
                "say what this is",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .with("name", "gw")
            .with("target", "installation"),
            &mut Build {
                image: &mut image,
                sources: &common::nothing_to_read(),
                sandbox: &common::sandboxes::Nothing,
                written: &atomos_modulekit::written::Written::default(),
            },
        )
        .expect("a file of its own");
    assert!(text(&image, OS_RELEASE).contains("IMAGE_ID=gw"));
}

#[test]
fn the_image_carries_no_machine_identity_of_its_own() {
    // A root can hold one, and it is the same one in every copy: every
    // machine built from one configuration would answer to the same name on a
    // DHCP lease and in a journal. Empty is systemd's own way of saying "make
    // one on the first boot".
    let mut image = common::image();
    image
        .write(
            "/etc/machine-id",
            b"490263ea89ff4cd4abeeb912c01cd79d\n",
            0o444,
        )
        .expect("the one the root holds");

    let config = common::alone("");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &common::sandboxes::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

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
    use std::collections::BTreeMap;

    use atomos_modulekit::build::Build;

    struct Generating;
    impl atomos_modulekit::sandbox::Sandbox for Generating {
        fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
            Some(&common::sandboxes::Chooses)
        }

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

    let mut image = common::image();
    atomos_modules::apt::install(
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &Generating,
            written: &atomos_modulekit::written::Written::default(),
        },
        &atomos_modules::apt::Request::of(["anything"]).expect("packages by name"),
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
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_modulekit::build::Build;

    struct Generating;
    impl atomos_modulekit::sandbox::Sandbox for Generating {
        fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
            Some(&common::sandboxes::Chooses)
        }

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

    let mut image = common::image();
    atomos_modules::identity::forget_the_machine(&mut image).expect("forgotten");
    let mut written = atomos_modulekit::written::Written::default();
    written.wrote(
        atomos_modules::identity::ID,
        &BTreeSet::from(["etc/machine-id".to_owned()]),
    );
    atomos_modules::apt::install(
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &Generating,
            written: &written,
        },
        &atomos_modules::apt::Request::of(["anything"]).expect("packages by name"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(image.read("/etc/machine-id"), Some(&b""[..]));
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let Err(error) = atomos_modules::identity::Identity.run(
        &Step::new(
            "identity",
            "say what this is",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a step with no name should be refused");
    };
    assert!(
        error.to_string().contains("no name"),
        "{}",
        atomos_error::said(&error)
    );
}

// --- how the image reaches its machine ---------------------------------

#[test]
fn the_image_says_how_it_reaches_its_machine() {
    // The one thing about an image that changes what an installer or an
    // update may assume of the machine: installed on its disks, or a
    // virtual machine's disk.
    for (source, expected) in [
        ("", "installation\n"),
        ("target: installation\n", "installation\n"),
        ("target: vm\n", "vm\n"),
    ] {
        let image = build_on_debian(source);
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
        let config = common::alone(source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, "identity")
            .first()
            .expect("the step")
            .key
    };
    assert_ne!(key("target: installation\n"), key("target: vm\n"));
}
