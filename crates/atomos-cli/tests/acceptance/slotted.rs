// SPDX-License-Identifier: Apache-2.0

//! The machines whose two slots the tests of `acceptance::slots` write, and
//! how a test build of one is made: the flipped machine of nothing else
//! ([`FLIPPED`]), the same machine with a service keeping its data on a
//! pool, as its version before and after an update builds it ([`KEEPING`],
//! [`KEPT`]), the same machine with a person's home on a pool, before and
//! after a newcomer is added ([`HOME_WRITTEN`], [`HOME_KEPT`]), the flipped
//! machine with a desktop session ([`DESKTOP`]), and the one member of its
//! site's cluster ([`MEMBER`]), each its fixture, the names its project
//! gives it, and what a build of it that takes pushed versions carries
//! beside the fixture's own lines.

use crate::common::administrator::Acknowledged;
use crate::common::fixtures;

/// A machine whose slots a test writes: its fixture, and what a build of it
/// that takes pushed versions carries beside the fixture's own lines.
#[derive(Clone, Copy)]
pub(crate) struct Slotted {
    /// Its machine's file, below the crate.
    pub(crate) file: &'static str,
    /// Its project's name and its own, as its project names them: what a
    /// manifest is signed for, and what the machine's report says it is.
    pub(crate) named: (&'static str, &'static str),
    /// Its machine's file as a build of it made as `fitted` says carries it.
    pub(crate) carried: fn(String, Fitted) -> String,
    /// Its project's file as a build of it that takes pushed versions
    /// carries it.
    pub(crate) wired: fn(&str) -> String,
    /// What its machine's file raises as a build made as `fitted` says
    /// carries it, which a test builds anyway and acknowledges.
    pub(crate) acknowledges: fn(Fitted) -> &'static [Acknowledged],
    /// Whether its form adds a pool to a fixture sized without one: it is
    /// started with as much memory as the pooled machine, which OpenZFS
    /// asks more of the machine for.
    pub(crate) pooled: bool,
}

impl Slotted {
    /// The machine's name.
    pub(crate) fn machine(&self) -> &'static str {
        self.named.1
    }

    /// Its machine's file's name, as a build's directory holds it.
    pub(crate) fn file_name(&self) -> String {
        format!("{}.atomos.yaml", self.machine())
    }
}

/// How a test build is made: whether its machine takes pushed versions,
/// and whether its daemon breaks each claim once it asked them all.
#[derive(Clone, Copy)]
pub(crate) struct Fitted {
    /// Whether the project admits an administrator, who pushes versions.
    pub(crate) pushed: bool,
    /// Whether the claims are broken after they are asked (Q-230).
    pub(crate) breaking: bool,
    /// What its test image lays over it besides
    /// ([`atomos_test_image::fitting::TestFitting::laid`]): a fault no
    /// configuration says, which a check of the boot's assessment meets.
    pub(crate) laid_over: &'static [(&'static str, &'static str)],
}

/// A virtual machine of nothing else, written as a disk and as its UKI,
/// whose system a test puts into a slot as it chooses.
pub(crate) const FLIPPED: Slotted = Slotted {
    file: "data/machines/flipped/flipped.atomos.yaml",
    named: ("flipped", "flipped"),
    carried: flipped_carried,
    wired: fixtures::flipped_project_wired,
    acknowledges: flipped_acknowledges,
    pooled: false,
};

/// [`FLIPPED`] taking pushed versions on a pool, its service `keeper`
/// making a file in what it keeps as it starts
/// ([`fixtures::flipped_keeping`]): the version before an update, of a
/// project whose plane is on it ([`fixtures::flipped_project_planed`]).
pub(crate) const KEEPING: Slotted = Slotted {
    carried: |fixture, _| fixtures::flipped_keeping(&fixture),
    wired: fixtures::flipped_project_planed,
    acknowledges: |_| fixtures::KEEPING_ON_A_POOL,
    pooled: true,
    ..FLIPPED
};

/// [`KEEPING`]'s version after the update: `keeper` makes nothing, and the
/// project's test asks that the file the version before made is there
/// ([`fixtures::flipped_kept`]).
pub(crate) const KEPT: Slotted = Slotted {
    carried: |fixture, _| fixtures::flipped_kept(&fixture),
    ..KEEPING
};

/// [`FLIPPED`] with a desktop session for `ada`, a person, whose session
/// and inhibitors decide when it restarts into a version written (M9.63):
/// her lines, her key among them, what a test adds
/// ([`fixtures::its_person`]). Of a project whose machines look up their
/// location with nobody; root's SSH acknowledged.
pub(crate) const DESKTOP: Slotted = Slotted {
    carried: |fixture, fitted| desktop_carried(&fixture, fitted),
    wired: fixtures::flipped_project_of_a_desktop,
    acknowledges: |_| fixtures::ROOT_READS_THE_DESKTOP,
    ..FLIPPED
};

/// [`FLIPPED`] taking pushed versions, `ada`'s home a dataset of its pool,
/// the project's test writing a file of hers there
/// ([`fixtures::flipped_home_written`]): the version before a newcomer
/// whose name leads to her id is added.
pub(crate) const HOME_WRITTEN: Slotted = Slotted {
    carried: |fixture, _| fixtures::flipped_home_written(&fixture),
    acknowledges: |_| fixtures::HOME_ON_A_POOL,
    pooled: true,
    ..FLIPPED
};

/// [`HOME_WRITTEN`]'s version after: the newcomer written apart, and the
/// project's tests that her file is still hers and not his
/// ([`fixtures::flipped_home_kept`]).
pub(crate) const HOME_KEPT: Slotted = Slotted {
    carried: |fixture, _| fixtures::flipped_home_kept(&fixture),
    ..HOME_WRITTEN
};

/// The one member of its site's cluster (decision 0148): etcd's data on the
/// pool whose partition the installer lays on its disk, at the address
/// QEMU's network forwards the receiver's port to, its version keeping
/// twelve buckets ([`fixtures::member_s_bucket`]). Its files carry its
/// network, its vault and its receiver themselves, and acknowledge what
/// they raise.
pub(crate) const MEMBER: Slotted = Slotted {
    file: "data/machines/member/member.atomos.yaml",
    named: ("member", "member"),
    carried: member_carried,
    wired: str::to_owned,
    acknowledges: |_| &[],
    pooled: false,
};

/// The member's file as a build of it carries it: as it is, as it carries
/// its network, its receiver and the vault its TPM opens itself.
fn member_carried(fixture: String, fitted: Fitted) -> String {
    assert!(fitted.pushed, "the member is built to take pushed versions");
    fixture
}

/// The flipped machine's file as a build made as `fitted` says carries it:
/// on its network with the vault its TPM opens and the receiver of a
/// machine that takes pushed versions, where it takes them.
fn flipped_carried(fixture: String, fitted: Fitted) -> String {
    if fitted.pushed {
        fixtures::flipped_pushed(&fixture)
    } else {
        fixture
    }
}

/// What the flipped machine's file raises as a build made as `fitted` says
/// carries it ([`flipped_carried`]): its vault's findings where it takes
/// pushed versions ([`fixtures::SEALED_ACKNOWLEDGES`]), and nothing where it
/// is its fixture alone.
fn flipped_acknowledges(fitted: Fitted) -> &'static [Acknowledged] {
    if fitted.pushed {
        fixtures::SEALED_ACKNOWLEDGES
    } else {
        &[]
    }
}

/// The desktop's file as a build of it carries it: as one that takes
/// pushed versions, its vault the one its TPM opens.
fn desktop_carried(fixture: &str, fitted: Fitted) -> String {
    assert!(
        fitted.pushed,
        "the desktop is built to take pushed versions, its vault the one its TPM opens"
    );
    fixtures::flipped_pushed(fixture)
}
