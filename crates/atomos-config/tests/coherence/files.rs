// SPDX-License-Identifier: Apache-2.0

//! Files copied against each other, the mount points, and what the image
//! generates.

use indoc::indoc;

use super::accepts;
use crate::common::refusals::{expect_contradiction, expect_contradiction_on, expect_invalid};

#[test]
fn two_copies_to_one_destination_are_rejected() {
    let c = expect_contradiction(indoc! {"
        files:
          - from: ./a
            to: /etc/motd.d/office
          - from: ./b
            to: /etc/motd.d/office
    "});
    assert_eq!(c.primary.field, "files.to");
    assert_eq!(c.related.len(), 1);
}

#[test]
fn a_file_written_under_a_mount_point_is_rejected() {
    // The copy succeeds, the mount covers it, and the running system never
    // sees the file. Nothing fails; the file is simply not there.
    let c = expect_contradiction(indoc! {"
        files:
          - from: ./config
            to: /srv/app/config
        pools:
          - name: data
            disks: 2
            datasets:
              - name: srv
                path: /srv
    "});
    assert!(
        c.problem
            .contains("takes effect over the copy to /srv/app/config at path:/srv/app/config"),
        "{}",
        c.problem
    );
    assert_eq!(c.related[0].field, "pools.datasets.path");
}

#[test]
fn a_copy_that_fights_a_generated_file_is_rejected() {
    // The clock is the site's, in the project's file: its line is pointed at
    // there.
    let c = expect_contradiction_on(
        "sites:\n  - name: office\n    timezone: Europe/Berlin\n",
        "files:\n  - from: ./localtime\n    to: /etc/localtime\n",
    );
    assert!(c.problem.contains("timezone"), "{}", c.problem);
    assert_eq!(c.path, "gw.atomos.yaml");
    assert_eq!(c.related[0].location.line, 3, "the timezone's own line");
    assert!(c.related[0].field.ends_with("timezone"), "{c:?}");
    assert!(
        c.remedy.contains("order the builder runs them in"),
        "{}",
        c.remedy
    );
}

#[test]
fn a_copy_fighting_a_file_every_image_has_is_still_rejected() {
    // /etc/nftables.conf is written whatever the file says, so there is no
    // line to point at -- and the report says so rather than inventing one.
    let c = expect_contradiction(indoc! {"
        files:
          - from: ./rules
            to: /etc/nftables.conf
    "});
    assert!(c.related.is_empty(), "nothing was written to point at: {c}");
}

#[test]
fn a_copy_into_a_filesystem_replaced_at_boot_is_rejected() {
    for to in ["/run/app.conf", "/tmp/seed", "/proc/x", "/sys/y", "/dev/z"] {
        let c = expect_contradiction(&format!("files:\n  - from: ./f\n    to: {to}\n"));
        assert!(
            c.problem.contains(&format!(
                ", mounted fresh at every boot takes effect over the copy to {to}"
            )),
            "for {to}: {}",
            c.problem
        );
        assert!(c.remedy.contains("tmpfiles rule"), "for {to}: {}", c.remedy);
    }
}

/// Verifies: REQ-RESOURCE-50. Technique: equivalence partitioning, one copy
/// under each kind of filesystem mounted over it at boot -- one mounted by
/// its identity, a pool's dataset, one the kernel mounts fresh -- and one
/// beside each. Oracle: specification (decision 0276 point 6: a mount's
/// claim on everything below its path takes effect at every boot over the
/// copy's; the addendum of archreview-r19: one relation, one text, a
/// remedy per cause).
#[test]
fn a_copy_covered_at_boot_is_one_finding_whatever_covers_it() {
    let identity = expect_contradiction(indoc! {"
        files:
          - from: ./x
            to: /srv/media/x
        mounts:
          - path: /srv/media
            uuid: 0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b
    "});
    let dataset = expect_contradiction(indoc! {"
        files:
          - from: ./x
            to: /srv/media/x
        pools:
          - name: data
            disks: 2
            datasets:
              - name: media
                path: /srv/media
    "});
    let kernel = expect_contradiction("files:\n  - from: ./x\n    to: /run/x\n");
    for (refused, to, field, remedy) in [
        (
            &identity,
            "/srv/media/x",
            Some("mounts.path"),
            "onto the filesystem that is mounted there",
        ),
        (
            &dataset,
            "/srv/media/x",
            Some("pools.datasets.path"),
            "create it at first boot",
        ),
        (&kernel, "/run/x", None, "tmpfiles rule"),
    ] {
        // One relation, one text: the conflict's, the copy displaced.
        assert!(
            refused.problem.contains(&format!(
                " takes effect over the copy to {to} at path:{to}, which is displaced -- why: the \
                 copy to {to} (files.to, line 3) claims path:{to}, and "
            )),
            "{refused:?}"
        );
        assert!(
            refused
                .remedy
                .contains("the running system would never see it"),
            "{refused:?}"
        );
        assert_eq!(refused.primary.field, "files.to");
        assert_eq!(
            refused.related.first().map(|anchor| anchor.field.as_str()),
            field
        );
        assert!(refused.remedy.contains(remedy), "{refused:?}");
    }
    // Beside a mount, not under it: nothing covers the copy.
    accepts("files:\n  - from: ./x\n    to: /runx\n");
    accepts(indoc! {"
        files:
          - from: ./x
            to: /srv/mediax
        mounts:
          - path: /srv/media
            uuid: 0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b
    "});
}

/// Verifies: REQ-RESOURCE-1. Technique: metamorphic, two spellings of one
/// file through a link of the merged /usr. Oracle: specification (one
/// spelling of every object: `/bin/x` is `/usr/bin/x`, so two copies to
/// them are two claims on one path, a contradiction).
#[test]
fn two_copies_to_one_file_by_two_spellings_are_two_copies_to_it() {
    let c = expect_contradiction(indoc! {"
        files:
          - from: ./a
            to: /bin/tool
            mode: '0755'
          - from: ./b
            to: /usr/bin/tool
            mode: '0755'
    "});
    assert!(
        c.problem.contains(" both claim path:/usr/bin/tool"),
        "{c:?}"
    );
    assert_eq!(c.related.len(), 1);
}

/// Verifies: REQ-RESOURCE-45. Technique: equivalence partitioning over the
/// files of the locked core a copy can name. Oracle: specification
/// (decision 0276 point 9: a claim on the locked core is a contradiction,
/// never a displacement, even where the copy says it replaces atomos's).
#[test]
fn a_copy_that_replaces_atomos_s_file_of_the_locked_core_is_refused() {
    for (to, owner) in [
        ("/etc/nftables.conf", "firewall"),
        ("/etc/atomos/time.yaml", "time"),
    ] {
        let c = expect_contradiction(&format!(
            "files:\n  - from: ./x\n    to: {to}\n    replaces_atomos: true\n"
        ));
        assert!(c.problem.contains(to), "{c:?}");
        assert!(c.problem.contains(owner), "{to}: {c:?}");
    }
}

#[test]
fn an_ordinary_file_copy_is_accepted() {
    accepts(indoc! {"
        files:
          - from: ./motd
            to: /etc/motd.d/office
          - from: ./notice.issue
            to: /etc/issue.d/notice.issue
            mode: \"0644\"
            owner: root
            group: root
    "});
}

#[test]
fn every_generated_path_is_recognised() {
    // Each entry in the generated-path table is a separate contradiction, and
    // a table with an untested row is a table with a typo in it.
    for (to, field) in [
        ("/etc/hostname", "hostname"),
        ("/etc/localtime", "timezone"),
        ("/etc/default/keyboard", "keyboard"),
        ("/etc/locale.conf", "locale"),
        ("/usr/lib/os-release", "name"),
        ("/etc/os-release", "name"),
    ] {
        let c = expect_contradiction(&format!("files:\n  - from: ./f\n    to: {to}\n"));
        assert!(c.problem.contains(field), "for {to}: {}", c.problem);
    }
}

#[test]
fn the_machine_s_name_for_a_person_is_the_description_s_where_there_is_one() {
    // M24.56: `description` writes /etc/machine-info, and a copy there is a
    // second answer; without one, nothing writes it and a copy is the only.
    let c = expect_contradiction(
        "description: The office's gateway\nfiles:\n  - from: ./f\n    to: /etc/machine-info\n",
    );
    assert!(c.problem.contains("description"), "{}", c.problem);
    accepts("files:\n  - from: ./f\n    to: /etc/machine-info\n");
}

#[test]
fn a_file_outside_every_mount_point_is_accepted() {
    // The mount check has to let the ordinary case through: a file in /etc
    // alongside a pool mounted at /srv.
    accepts(indoc! {"
        files:
          - from: ./motd
            to: /etc/motd.d/office
        pools:
          - name: data
            disks: 2
            datasets:
              - name: srv
                path: /srv
    "});
}

#[test]
fn an_ordinary_mode_is_not_mistaken_for_a_privilege_grant() {
    for mode in ["0644", "0755", "0600", "1777"] {
        accepts(&format!(
            "files:\n  - from: ./f\n    to: /etc/thing\n    mode: {mode:?}\n"
        ));
    }
}

/// Verifies: C-HARDENING-15.
#[test]
fn a_copy_replaces_only_what_atomos_writes_of_its_own_accord() {
    // Q-099: `replaces_atomos` lets a copy replace a file atomos writes -- not
    // one another block of the configuration describes, which would be two
    // answers in one file.
    let c = expect_contradiction(
        "files:\n  - from: ./hosts\n    to: /etc/hosts\n    replaces_atomos: true\n",
    );
    assert!(c.remedy.contains("of its own accord"), "{}", c.remedy);

    // Described by a block through its claim rather than a known path: the
    // target the image was built for, which every image's claims check.
    let c = expect_contradiction(
        "files:\n  - from: ./target\n    to: /etc/atomos/target\n    \
         replaces_atomos: true\n",
    );
    assert!(c.problem.contains("/etc/atomos/target"), "{}", c.problem);
    assert!(c.remedy.contains("of its own accord"), "{}", c.remedy);
    // With the target written out, its line is pointed at as well.
    let c = expect_contradiction(
        "target: installation\nfiles:\n  - from: ./target\n    \
         to: /etc/atomos/target\n    replaces_atomos: true\n",
    );
    assert_eq!(c.related.len(), 1, "{c:?}");
    assert_eq!(c.related[0].location.line, 1);

    // What no block describes: accepted, and said with the build's decisions.
    let config = accepts(
        "files:\n  - from: ./sources.list\n    \
         to: /etc/apt/sources.list\n    replaces_atomos: true\n",
    );
    let replaced: Vec<_> = atomos_config::decisions::derive(&config)
        .into_iter()
        .filter(|decision| decision.about == "replaced")
        .collect();
    assert_eq!(replaced.len(), 1, "{replaced:?}");
    assert_eq!(
        replaced[0].decided,
        "/etc/apt/sources.list by ./sources.list"
    );
    assert!(
        replaced[0].because.contains("line 4"),
        "{}",
        replaced[0].because
    );
    // And claimed once, by the content's claim, which names that line
    // beside its source's: the file is the copy's.
    let claim = atomos_config::expectations::derive(&config)
        .into_iter()
        .find(|claim| claim.id == "files:content/etc/apt/sources.list")
        .expect("the replacement is claimed");
    assert_eq!(claim.origin.field(), "files.from");
    let also: Vec<(&str, u64)> = claim
        .origin
        .also()
        .iter()
        .map(|(field, at)| (field.as_str(), at.line))
        .collect();
    assert_eq!(also, [("files.replaces_atomos", 4)]);
}

/// Q-099 and roadmap M18.55, an operator's test is no second
/// answer in a file: it checks the machine as built, so a copy that
/// replaces atomos's greeting may be tested to be there. Technique: the
/// reference project's pair, a greeting of its own and its test. Oracle:
/// accepted, and the test's claim checks the copy's file.
#[test]
fn an_operator_s_test_may_check_a_copy_that_replaces_what_atomos_writes() {
    let config = accepts(
        "files:\n  - from: ./motd\n    to: /etc/motd\n    replaces_atomos: true\ntests:\n  - \
         name: motd-greets\n    file: /etc/motd\n    contains: Berlin\n",
    );
    let claim = atomos_config::expectations::derive(&config)
        .into_iter()
        .find(|claim| claim.origin.field() == "tests.file")
        .expect("the operator's test is claimed");
    assert_eq!(claim.check.file(), Some("/etc/motd"));
}

#[test]
fn a_copy_onto_what_every_image_generates_is_refused_before_the_build() {
    for (to, owner) in [
        ("/etc/nftables.conf", "firewall"),
        ("/etc/hosts", "hostname"),
        ("/usr/lib/os-release", "name"),
        ("/etc/vconsole.conf", "keyboard"),
    ] {
        let c = expect_contradiction(&format!("files:\n  - from: ./x\n    to: {to}\n"));
        assert!(c.problem.contains(to), "{}", c.problem);
        assert!(c.problem.contains(owner), "{to}: {}", c.problem);
    }
}

/// Verifies: REQ-RESOURCE-50. Technique: boundary, a destination of one
/// control character that level one's form of a path lets through. Oracle:
/// specification (REQ-RESOURCE-1: an object is a path in its one
/// spelling, which holds no control character) -- such a copy names no
/// file the judgement could weigh, and is refused at its line.
#[test]
fn a_copy_to_a_path_with_a_control_character_names_no_file() {
    let refused = expect_invalid("files:\n  - from: ./x\n    to: \"/etc/a\\x07b\"\n");
    assert_eq!(refused.field, "files.to");
    assert_eq!(refused.problem, "a path that names no file of the system");
    assert!(refused.remedy.contains("control character"), "{refused:?}");
}
