// SPDX-License-Identifier: Apache-2.0

//! The builds of the tests of the velocity brake (decision 0097), on the
//! machines of [`super::slots`]: a project that admits more administrators,
//! a co-signer whose key the test holds, a recovery key, and entries a
//! version takes out; two builds of it, the first on a disk and the second
//! to push, and the publications the brake holds back, approved by a
//! second person or put in place past the command line.

use std::path::{Path, PathBuf};

use atomos_image::sector::Size;
use atomos_syscall_process::replacement::{Existing, Name, moved};

use super::building::the_keys_of;
use super::slots::{
    AFTER, Laying, Publishing, Updated, as_published, laid_by, one_project, project_handed,
    publishable, version_built_braked, versions,
};
use super::slotted::{Fitted, Slotted};
use super::vaulted::{ADMINISTRATOR_KEY, PASSPHRASE, atomos_typed};
use crate::common::administrator::atomos_typed_as;

/// What a project of a test of the velocity brake (decision 0097) says
/// beside the fixture's: the administrators it admits more than the
/// acceptance tests' own, its `brake` block, and the entries the version
/// pushed takes out.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Braking<'a> {
    /// How many administrators more, each of a key nobody holds: what a
    /// publish of the version built grants.
    pub(crate) granted: usize,
    /// A second administrator whose key the test holds ([`co_signer`]),
    /// there from the version installed on: four eyes on the machine.
    pub(crate) co_signer: Option<&'a Path>,
    /// The project's `brake` block, where it sets one.
    pub(crate) brake: &'a str,
    /// Where the project's recovery key is written, made by `atomos key
    /// create recovery` before the version installed is built, where it has
    /// one: a second person to a project of one administrator.
    pub(crate) recovery: Option<&'a Path>,
    /// How many of the entries [`super::slotted::MEMBER`]'s version
    /// installed keeps its workloads' data in -- its buckets, the first of
    /// them -- the version pushed takes out
    /// ([`crate::common::fixtures::member_taking_out`]): each a deletion a
    /// publish of it makes. None of another machine's.
    pub(crate) taken_out: usize,
}

/// The administrators `braking` names admitted to the project in `at` by
/// the acceptance tests' administrator as owners: the
/// co-signer, whose key the test holds, and `granted` more, each of a key
/// of its own nobody keeps -- what a publish of the version built grants
/// (decision 0097).
pub(crate) fn admitting(at: &Path, braking: &Braking<'_>) {
    let mut admitted: Vec<(String, atomos_vault::administrator::PublicKey)> = Vec::new();
    if let Some(workspace) = braking.co_signer {
        admitted.push((
            CO_SIGNER.to_owned(),
            co_signer(workspace).public().expect("public"),
        ));
    }
    for number in 0..braking.granted {
        admitted.push((
            format!("granted-{number}"),
            atomos_vault::administrator::PrivateKey::generate()
                .expect("a key")
                .public()
                .expect("public"),
        ));
    }
    // Each an owner, holding `full` -- a machine verifies an approval of
    // theirs, and counts them among the administrators its image lists --
    // admitted by `atomos admin add`, which writes the vault's record of who
    // the administrators are with the file (decision 0096).
    for (name, public) in admitted {
        atomos_typed(
            &[
                "--yes".as_ref(),
                "admin".as_ref(),
                "add".as_ref(),
                at.as_os_str(),
                name.as_ref(),
                "--key".as_ref(),
                public.to_string().as_ref(),
                "--mail".as_ref(),
                format!("{name}@example.org").as_ref(),
                "--right".as_ref(),
                "full".as_ref(),
            ],
            &[PASSPHRASE],
        );
    }
}

/// Which of the two systems of [`updated_braked`] is built again as a later
/// version ([`Updated::published_again`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SystemBuilt {
    /// The first, laid on the disk.
    First,
    /// The second, pushed.
    Second,
}

/// The name the second administrator of a test of four eyes goes by.
pub(crate) const CO_SIGNER: &str = "co-signer";

/// The key of the second administrator of a test of four eyes, in
/// `workspace`: made the first time it is asked for, kept under
/// [`PASSPHRASE`] where `atomos approve` reads it ([`co_signer_key`]).
fn co_signer(workspace: &Path) -> atomos_vault::administrator::PrivateKey {
    let file = co_signer_key(workspace);
    let passphrase = atomos_secret::SecretBox::new(Box::from(PASSPHRASE));
    if let Ok(written) = std::fs::read_to_string(&file) {
        return atomos_vault::administrator::PrivateKey::read(&written, &passphrase)
            .expect("opened");
    }
    let key = atomos_vault::administrator::PrivateKey::generate().expect("a key");
    std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
    std::fs::write(
        &file,
        key.written(&passphrase).expect("written").expose_secret(),
    )
    .expect("kept");
    key
}

/// Where the co-signer's key of the test in `workspace` is kept.
pub(crate) fn co_signer_key(workspace: &Path) -> PathBuf {
    workspace.join("co-signer/id_atomos")
}

/// Two builds of `slotted` in `at`, as [`super::slots::updated`] makes
/// them, the first on a disk laid out as `laying` says, each of a project
/// that says what `braking` says -- the co-signer admitted from the version
/// installed on -- the second admitting its `granted` administrators more
/// and taking out its `taken_out` entries: acts the machine's velocity
/// brake counts (decision 0097) as the second is pushed.
pub(crate) fn updated_braked(
    at: &Path,
    (slotted, laying): (&Slotted, Laying),
    braking: &Braking<'_>,
) -> Updated {
    updated_braked_with(at, (slotted, laying), braking, "")
}

/// [`updated_braked`], the machine's file of the version installed ending
/// in `added` as well: the operator's own tests it asks, say.
pub(crate) fn updated_braked_with(
    at: &Path,
    (slotted, laying): (&Slotted, Laying),
    braking: &Braking<'_>,
    added: &str,
) -> Updated {
    let (first, second) = (at.join("first"), at.join("second"));
    let [_, earlier, later] = versions();
    let quiet = Fitted {
        pushed: true,
        breaking: false,
        sealed: false,
        laid_over: &[],
    };
    let installed = Braking {
        granted: 0,
        taken_out: 0,
        ..*braking
    };
    let (fitted, before) =
        version_built_braked((slotted, &first), added, (quiet, &earlier), &installed);
    one_project(&first, &second);
    let (tested, after) = version_built_braked((slotted, &second), AFTER, (quiet, &later), braking);
    let disk = laid_by(
        laying,
        (at, (slotted, &first)),
        (&fitted, &before),
        Size::Bytes512,
    );
    let image = publishable(&second, &tested, false);
    Updated {
        disk,
        second,
        image,
        before,
        after,
        sector: Size::Bytes512,
        installed: fitted,
        slotted: *slotted,
    }
}

impl Updated {
    /// `atomos publish --planned` of [`Updated::image`] to the machine
    /// behind `port`: its manifest held back until approved (decision
    /// 0097).
    pub(crate) fn publishing_planned(&self, port: u16) -> Publishing {
        Publishing::of_asking(
            &self.second.join(self.slotted.file_name()),
            &self.image,
            (port, &["--planned"]),
        )
    }

    /// Where `atomos publish` keeps the versions of the machine, and what
    /// the velocity brake asks of a publication beside them.
    pub(crate) fn kept(&self) -> PathBuf {
        self.second.join("keys/published")
    }

    /// The publication `atomos publish` held back put in place past it, as
    /// a program that holds nothing back would: the machine's brake is not
    /// the command line's to keep (decision 0097).
    pub(crate) fn put_in_place_past_the_command_line(&self) {
        let kept = self.kept();
        assert!(
            !kept.join("manifest").exists(),
            "held back by the command line"
        );
        moved(
            Name::path(&kept.join("manifest.planned")),
            Name::path(&kept.join("manifest")),
            Existing::Refused,
        )
        .expect("put in place past the command line");
    }

    /// The publication of the machine held -- held back, or the one the
    /// machine blocked -- approved with `atomos approve` by the
    /// administrator whose key is `key`: each act shown, counted against
    /// the version the first build laid on the disk, as the machine counts
    /// it -- a manifest of it as `atomos publish` would have signed one
    /// ([`as_published`]). What it said.
    pub(crate) fn approved(&self, at: &Path, key: &Path) -> String {
        self.approving(at, key, &[])
    }

    /// [`Updated::approved`] with the project's recovery key, read from
    /// `file`: the second person of a project of one administrator.
    pub(crate) fn approved_by_the_recovery_key(&self, at: &Path, file: &Path) -> String {
        self.approving(
            at,
            ADMINISTRATOR_KEY.as_ref(),
            &[
                "--recovery".as_ref(),
                "--recovery-key-file".as_ref(),
                file.as_os_str(),
            ],
        )
    }

    /// `atomos approve` of the publication of the machine held, signed
    /// with `key` or as `more` says: what it said.
    fn approving(&self, at: &Path, key: &Path, more: &[&std::ffi::OsStr]) -> String {
        let keys = self.second.join("keys");
        let against = as_published((&self.slotted, &at.join("first")));
        let mut arguments: Vec<&std::ffi::OsStr> = vec![
            "--yes".as_ref(),
            "approve".as_ref(),
            "--config".as_ref(),
            self.second.as_os_str(),
            "--machine".as_ref(),
            self.slotted.machine().as_ref(),
            "--keys".as_ref(),
            keys.as_os_str(),
            "--against".as_ref(),
            against.as_os_str(),
            "--because".as_ref(),
            "the acceptance tests' bulk work".as_ref(),
        ];
        arguments.extend_from_slice(more);
        let said = atomos_typed_as(key, &arguments, &[PASSPHRASE]);
        assert!(
            said.contains("administrator_grants") || said.contains("publications"),
            "{said}"
        );
        said
    }

    /// Later versions of the systems `asked` names, each of its moment's
    /// minute, built for real as [`updated_braked`] built them -- the
    /// first's as it is, the second's with [`AFTER`] -- each build stamping
    /// its version into its `os-release` and its UKI's signed `.osrel`
    /// (decision 0078, amended 2026-12-23), so that `atomos publish` keeps,
    /// signs and counts it as any version, and the machine running another
    /// system takes it for another version and writes it where its velocity
    /// brake lets it pass. Built side by side, each in a directory of its
    /// own ([`Updated::built_again`]). `braking` is what [`updated_braked`]
    /// was given: the co-signer's plane is written again where it names one,
    /// and nobody is admitted again. Each version, and the finished build to
    /// hand `atomos publish` ([`Updated::publishing_of`]), in the order
    /// asked.
    pub(crate) fn published_again<const N: usize>(
        &self,
        braking: &Braking<'_>,
        asked: [(std::time::SystemTime, SystemBuilt); N],
    ) -> [(String, PathBuf); N] {
        let again = Braking {
            granted: 0,
            recovery: None,
            ..*braking
        };
        std::thread::scope(|scope| {
            asked
                .map(|(moment, system)| {
                    scope.spawn(move || self.built_again(&again, (moment, system)))
                })
                .map(|building| {
                    building
                        .join()
                        .unwrap_or_else(|panicked| std::panic::resume_unwind(panicked))
                })
        })
    }

    /// One build of [`Updated::published_again`]: `system`, of `moment`'s
    /// minute, built in `again/<version>` beside the two builds -- of the
    /// project the second was built of, as `atomos publish` holds what a
    /// version declares to the project's file as it is now, with the keys
    /// the first signed with, and from the cache the earlier build of the
    /// same system left, linked in warm: builds of one cache share its
    /// steps under its locks (docs/build/cache.md). The version, and the
    /// finished build.
    fn built_again(
        &self,
        braking: &Braking<'_>,
        (moment, system): (std::time::SystemTime, SystemBuilt),
    ) -> (String, PathBuf) {
        let version = atomos_engine::moment::versioned(moment);
        let first = self.second.with_file_name("first");
        let (earlier, added) = match system {
            SystemBuilt::First => (&first, ""),
            SystemBuilt::Second => (&self.second, AFTER),
        };
        let at = self.second.with_file_name("again").join(&version);
        std::fs::create_dir_all(&at).expect("a directory for the build");
        std::os::unix::fs::symlink(earlier.join("cache"), at.join("cache"))
            .expect("the earlier build's cache, linked in");
        the_keys_of(&first, &at);
        project_handed(&self.second, &at);
        let quiet = Fitted {
            pushed: true,
            breaking: false,
            sealed: false,
            laid_over: &[],
        };
        let (tested, built) =
            version_built_braked((&self.slotted, &at), added, (quiet, &version), braking);
        assert_eq!(built, version, "the version asked for");
        (version, publishable(&at, &tested, false))
    }

    /// `atomos publish` of the finished build at `image` to the machine
    /// behind `port`.
    pub(crate) fn publishing_of(&self, image: &Path, port: u16) -> Publishing {
        Publishing::of(&self.second.join(self.slotted.file_name()), image, port)
    }
}
