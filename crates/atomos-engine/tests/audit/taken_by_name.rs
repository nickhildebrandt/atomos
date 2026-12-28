// SPDX-License-Identifier: Apache-2.0

//! The audit's rule on a credential taken by its name (decision 0337,
//! roadmap M5.244): a unit loads each credential from an absolute path, and
//! the keyring's `atomos.vault` alone is imported by its name; and the
//! copy of the renewal's unit the claim `updates:quorum_uncredentialed`
//! reads the etcd credentials in, which no release image carries.

use atomos_engine::audit;
use atomos_modulekit::rootfs::{Entry, Rootfs};

use super::{SHIPPED, WRITTEN, unit_files};

/// Requirement: no unit takes a credential by its name but the keyring's
/// `atomos.vault` (decision 0337, roadmap M5.244): systemd looks a name
/// up first in what the machine was handed at its start, so a credential
/// of that name from outside the image would stand in for the image's
/// own. Technique: partition -- by the setting (`ImportCredential=`,
/// `LoadCredential=`, `LoadCredentialEncrypted=`), by the source (none, a
/// name, a relative path, an absolute path), by a pattern (`*`, `?`,
/// `[`), by the unit (a machine's, a template, a package's), by where it
/// is said (the unit, a drop-in) and by a drop-in's empty assignment
/// after it, which resets the list. Oracle: systemd.exec(5) -- a
/// `LoadCredential=` whose path is not absolute, and every
/// `ImportCredential=`, is looked up among the machine's own credentials
/// first -- and a list an empty assignment resets.
#[test]
fn a_unit_that_loads_each_credential_by_its_path_or_imports_the_vault_is_let_through() {
    let taken =
        |files: &[(&str, &str)]| audit::no_credential_by_name_but_the_vault(&unit_files(files));
    let keyring = format!("{WRITTEN}/atomos-keyring.service");
    let renewal = format!("{WRITTEN}/atomos-update-renewal.service");
    let packaged = format!("{SHIPPED}/systemd-sysctl.service");
    let reset = format!("{WRITTEN}/systemd-sysctl.service.d/15-atomos-credentials.conf");
    let renewal_reset = format!("{WRITTEN}/atomos-update-renewal.service.d/50-path.conf");
    for files in [
        // The vault, by its name.
        vec![(
            keyring.as_str(),
            "[Service]\nImportCredential=atomos.vault\n",
        )],
        // Each from an absolute path, a default beside one.
        vec![(
            renewal.as_str(),
            "[Service]\nLoadCredential=a.key:/var/lib/k/client.key\n\
             LoadCredentialEncrypted=b.key:/run/atomos-keyring/give\n\
             SetCredential=a.key:not made yet\n",
        )],
        // A package's import reset by the image's drop-in.
        vec![
            (
                packaged.as_str(),
                "[Service]\nImportCredential=sysctl.*\nExecStart=/usr/lib/systemd/systemd-sysctl\n",
            ),
            (reset.as_str(), "[Service]\nImportCredential=\n"),
        ],
        // A name reset, and loaded again by its path.
        vec![
            (renewal.as_str(), "[Service]\nLoadCredential=a.key\n"),
            (
                renewal_reset.as_str(),
                "[Service]\nLoadCredential=\nLoadCredential=a.key:/var/lib/k/client.key\n",
            ),
        ],
    ] {
        assert!(taken(&files).is_ok(), "{files:?}");
    }
}

/// Requirement: as the test above, each way a credential is taken by its
/// name refused. Technique: partition, as above. Oracle: systemd.exec(5)
/// as above, and the refusal naming the unit, the setting and the
/// credential.
#[test]
fn a_unit_that_takes_a_credential_by_its_name_is_refused_but_the_vault() {
    let taken =
        |files: &[(&str, &str)]| audit::no_credential_by_name_but_the_vault(&unit_files(files));
    let keyring = format!("{WRITTEN}/atomos-keyring.service");
    let template = format!("{WRITTEN}/site-receive@.service");
    let renewal = format!("{WRITTEN}/atomos-update-renewal.service");
    let packaged = format!("{SHIPPED}/systemd-sysctl.service");
    let reset = format!("{WRITTEN}/systemd-sysctl.service.d/15-atomos-credentials.conf");
    let added = format!("{SHIPPED}/systemd-sysctl.service.d/50-more.conf");
    for (files, unit, setting, credential) in [
        (
            vec![(keyring.as_str(), "[Service]\nImportCredential=atomos.*\n")],
            &keyring,
            "ImportCredential",
            "atomos.*",
        ),
        (
            vec![(template.as_str(), "[Service]\nImportCredential=site.ke?\n")],
            &template,
            "ImportCredential",
            "site.ke?",
        ),
        (
            vec![(
                template.as_str(),
                "[Service]\nImportCredential=atomos.vault\nImportCredential=site.[ab]:b\n",
            )],
            &template,
            "ImportCredential",
            "site.[ab]",
        ),
        // By a name alone, which an import takes, patterned or not.
        (
            vec![(renewal.as_str(), "[Service]\nImportCredential=a.key\n")],
            &renewal,
            "ImportCredential",
            "a.key",
        ),
        // A load with no path, one whose path is a name, one relative.
        (
            vec![(renewal.as_str(), "[Service]\nLoadCredential=a.key\n")],
            &renewal,
            "LoadCredential",
            "a.key",
        ),
        (
            vec![(
                renewal.as_str(),
                "[Service]\nLoadCredential=a.key:/var/lib/k/client.key\n\
                 LoadCredentialEncrypted=b.key:b.key\n",
            )],
            &renewal,
            "LoadCredentialEncrypted",
            "b.key",
        ),
        (
            vec![(
                renewal.as_str(),
                "[Service]\nLoadCredential=a.key:k/client.key\n",
            )],
            &renewal,
            "LoadCredential",
            "a.key",
        ),
        // A package's, never reset.
        (
            vec![(packaged.as_str(), "[Service]\nImportCredential=sysctl.*\n")],
            &packaged,
            "ImportCredential",
            "sysctl.*",
        ),
        // Reset, and an import laid again by a drop-in read after it.
        (
            vec![
                (packaged.as_str(), "[Service]\nImportCredential=sysctl.*\n"),
                (reset.as_str(), "[Service]\nImportCredential=\n"),
                (added.as_str(), "[Service]\nImportCredential=network.dns\n"),
            ],
            &packaged,
            "ImportCredential",
            "network.dns",
        ),
    ] {
        let Err(audit::Carries::TakenByName {
            unit: refused,
            setting: said_setting,
            credential: said,
        }) = taken(&files)
        else {
            panic!("{files:?}: let through");
        };
        assert_eq!(
            (refused.as_str(), said_setting, said.as_str()),
            (unit.as_str(), setting, credential)
        );
    }
}

/// Technique: one case through the whole audit, the breaker of the rule
/// above: a unit that loads k3s's client of etcd by the credential's name
/// alone, and the same from k3s's file with a default beside it, as the
/// updates module writes it. Oracle: the refusal's own sentence names the
/// line that ends it.
#[test]
fn a_build_refuses_a_unit_that_takes_a_credential_by_its_name_and_says_what_it_takes_instead() {
    let unit = format!("{WRITTEN}/site.service");
    let by_name = unit_files(&[(
        unit.as_str(),
        "[Service]\nUser=site\nLoadCredential=atomos.etcd-client.key\n",
    )]);
    let said = audit::no_credential_by_name_but_the_vault(&by_name)
        .expect_err("refused")
        .to_string();
    assert!(said.contains("LoadCredential=<name>:<path>"), "{said}");
    assert!(said.contains("decision 0337"), "{said}");
    assert!(matches!(
        audit::fit_to_ship(&by_name),
        Err(audit::Carries::TakenByName { .. })
    ));
    let by_path = unit_files(&[(
        unit.as_str(),
        "[Service]\nUser=site\n\
         LoadCredential=atomos.etcd-client.key:/var/lib/rancher/k3s/server/tls/etcd/client.key\n\
         SetCredential=atomos.etcd-client.key:the file this credential is loaded from is not \
         made yet\n",
    )]);
    assert!(audit::no_credential_by_name_but_the_vault(&by_path).is_ok());
}

/// Requirement: the copy of the renewal that `updates:quorum_uncredentialed`
/// reads the etcd credentials in, by the test daemon's `read-credentials`,
/// exists on a test image alone, for the length of the check (the
/// coordinator, 2026-12-27): no release image carries it. Technique: the
/// copy as the claim lays it -- the renewal's unit under its own name,
/// and its drop-in that runs the verb -- in a finished tree, as the build
/// audits every image before the test image's layer lays the test daemon
/// (`atomos_test_image`); and its twin with the test daemon there.
/// Oracle: the sixth rule -- a service whose program the image does not
/// have is refused -- naming the test daemon, and only where it is not
/// there.
#[test]
fn no_release_image_carries_the_unit_the_etcd_credentials_are_read_in() {
    let asked = atomos_config::schema::update::CREDENTIALS_ASKED;
    let testd = atomos_programs::TESTD.path;
    let drop_in = format!("{WRITTEN}/{asked}.d/atomos-asked.conf");
    // The finished tree with the copy, and with the test daemon where
    // `tested`, as its parents' directories are made by every put.
    let refused = |tested: bool| {
        let mut tree = Rootfs::new();
        tree.put(
            &format!("{WRITTEN}/{asked}"),
            Entry::file(
                "[Unit]\nAfter=k3s.service\n[Service]\nType=oneshot\n",
                0o644,
            ),
        )
        .expect("written");
        tree.put(
            &drop_in,
            Entry::file(
                format!(
                    "[Service]\nExecStart=\nExecStart={testd} read-credentials \
                     \"not made yet\" atomos.etcd-client.key\n"
                ),
                0o644,
            ),
        )
        .expect("written");
        if tested {
            tree.put(testd, Entry::file(vec![0x7f, b'E', b'L', b'F'], 0o755))
                .expect("written");
        }
        match audit::fit_to_ship(&tree) {
            Err(audit::Carries::Unstartable { unit, program, .. }) => Some((unit, program)),
            _ => None,
        }
    };
    assert_eq!(refused(false), Some((drop_in.clone(), testd.to_owned())));
    assert_eq!(refused(true), None);
}
