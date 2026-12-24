// SPDX-License-Identifier: Apache-2.0

//! What a package's maintainer script enabled, taken back again (Q-398): a
//! plain package brings programs, and a service runs only through a module.
//!
//! Debian's scripts enable the units their packages ship as the packages are
//! installed -- `deb-systemd-helper enable`, or `systemctl enable` -- and an
//! enabled unit is a link under `/etc/systemd/system`: in a target's or a
//! unit's `.wants`, `.requires` or `.upholds` directory, or beside the units
//! as an alias, which the bus starts a service by. On a machine somebody
//! administers that is Debian's decision taken for them. On an image built
//! from a configuration it is a daemon nobody declared: confined by nothing,
//! logging where its package says -- `postgresql-17` as a plain package started
//! `pg_ctlcluster`, which writes a file under `/var/log/postgresql` -- and
//! started on every machine the image boots.
//!
//! So after every install the package facility ([`crate::apt`]) takes back
//! every such link the install made ([`take_back`]), whichever module or
//! plain `packages` list asked for the package. A socket, a timer or a path
//! unit counts as much as a service: each starts one. What stays:
//!
//! - a link that was there before the install -- the root's, or one a
//!   module made, which the build records as that module's;
//! - a link of systemd's own units ([`crate::systemd::OWN`]), which no module
//!   installs and every image has;
//! - a link to `/dev/null`, which masks a unit and starts nothing.
//!
//! A module that runs a unit a package ships makes its link itself, after its
//! install (`crate::systemd::enable`, `crate::systemd::alias`), and says
//! which units it decides (`Module::package_units`), so that the build can
//! name it where a unit is left disabled.
//!
//! deb-systemd-helper's own record of what it enabled, under
//! `/var/lib/systemd/deb-systemd-helper-enabled`, stays as it is (§12a): it
//! is how it remembers a unit an administrator disabled -- the package's
//! script, run again by an upgrade, sees the link gone and does not make it
//! again -- and it is what the build reads at its end to say, as a notice,
//! what it left disabled.

use std::collections::BTreeSet;

use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::{Content, Rootfs};

/// The directories a link in makes the unit start with what the directory
/// is named for: `multi-user.target.wants`, `ssh.service.requires`.
const PULLED_IN: &[&str] = &["wants", "requires", "upholds"];

/// What a unit's name ends in, by its kind: what a link is named for when it
/// starts something.
const KINDS: &[&str] = &[
    ".service",
    ".socket",
    ".timer",
    ".path",
    ".target",
    ".mount",
    ".automount",
    ".swap",
    ".slice",
];

/// Where a masking link points.
const MASKED: &str = "/dev/null";

/// Every link under `/etc/systemd/system` that makes a unit start, as the
/// image keys it: one in a `.wants`, `.requires` or `.upholds` directory, or
/// an alias beside the units, named as a unit is. A link to `/dev/null` masks
/// a unit and is not one; a unit's own file and a drop-in are no links.
#[must_use]
pub fn enabling(image: &Rootfs) -> BTreeSet<String> {
    let units = format!("{}/", crate::systemd::DIRECTORY.trim_start_matches('/'));
    image
        .entries()
        .range(units.clone()..)
        .take_while(|(path, _)| path.starts_with(&units))
        .filter(|(path, entry)| {
            let starts = matches!(&entry.content, Content::Symlink(target) if target != MASKED);
            let rest = &path[units.len()..];
            let (directory, name) = rest.rsplit_once('/').unwrap_or(("", rest));
            let placed = directory.is_empty()
                || (!directory.contains('/')
                    && directory
                        .rsplit_once('.')
                        .is_some_and(|(_, kind)| PULLED_IN.contains(&kind)));
            starts && placed && KINDS.iter().any(|kind| name.ends_with(kind))
        })
        .map(|(path, _)| path.clone())
        .collect()
}

/// Take back every link that starts a unit and was not there `before` the
/// install, but systemd's own; answer the units each taken link started, by
/// the name it has, in the order of the links' paths.
///
/// # Errors
///
/// [`Error::Tree`], naming the link that could not be taken back.
pub fn take_back(image: &mut Rootfs, before: &BTreeSet<String>) -> Result<Vec<String>, Error> {
    let made: Vec<String> = enabling(image)
        .into_iter()
        .filter(|link| !before.contains(link))
        .collect();
    let mut taken = Vec::new();
    for link in made {
        let unit = link.rsplit('/').next().unwrap_or(&link).to_owned();
        if crate::systemd::OWN.contains(&unit.as_str()) {
            continue;
        }
        tracing::debug!("/{link}: {unit}, which a package's script enabled, taken back");
        crate::systemd::take_back(
            image,
            &format!("/{link}"),
            format!("taking back {unit}, which a package's script enabled"),
        )?;
        taken.push(unit);
    }
    Ok(taken)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
    use proptest::prelude::{
        Just, Strategy, prop, prop_assert, prop_assert_eq, prop_oneof, proptest,
    };

    use super::{enabling, take_back};

    /// An image with a link at each of `links`, to a unit of a package's.
    fn with_links<'a>(links: impl IntoIterator<Item = &'a str>) -> Rootfs {
        let mut image = Rootfs::new();
        for link in links {
            let unit = link.rsplit('/').next().expect("a name");
            image
                .link(link, &format!("/usr/lib/systemd/system/{unit}"))
                .expect("linked");
        }
        image
    }

    #[test]
    fn a_link_that_starts_a_unit_is_found_and_nothing_else_is() {
        let mut image = with_links([
            "/etc/systemd/system/multi-user.target.wants/postgresql.service",
            "/etc/systemd/system/sockets.target.wants/ssh.socket",
            "/etc/systemd/system/timers.target.wants/man-db.timer",
            "/etc/systemd/system/paths.target.wants/cups.path",
            "/etc/systemd/system/ssh.service.requires/sshd-keygen.service",
            "/etc/systemd/system/graphical.target.upholds/kiosk.service",
            // An alias, which the bus starts a service by.
            "/etc/systemd/system/dbus-org.freedesktop.nm-dispatcher.service",
            // A link in a directory that pulls nothing in, a link further
            // down, and one named as no unit is.
            "/etc/systemd/system/postgresql.service.d/override.conf",
            "/etc/systemd/system/a/multi-user.target.wants/deep.service",
            "/etc/systemd/system/multi-user.target.wants/README",
            // Not under the machine's units at all: a user's, which the
            // package's user units are (pipewire's).
            "/etc/systemd/user/default.target.wants/pipewire.service",
        ]);
        // A mask, a unit of the machine's own and a drop-in are no links that
        // start anything.
        image
            .link("/etc/systemd/system/ctrl-alt-del.target", "/dev/null")
            .expect("masked");
        image
            .write(
                "/etc/systemd/system/web.service",
                b"# a unit of the machine's own\n",
                0o644,
            )
            .expect("written");
        assert_eq!(
            enabling(&image).into_iter().collect::<Vec<_>>(),
            [
                "etc/systemd/system/dbus-org.freedesktop.nm-dispatcher.service",
                "etc/systemd/system/graphical.target.upholds/kiosk.service",
                "etc/systemd/system/multi-user.target.wants/postgresql.service",
                "etc/systemd/system/paths.target.wants/cups.path",
                "etc/systemd/system/sockets.target.wants/ssh.socket",
                "etc/systemd/system/ssh.service.requires/sshd-keygen.service",
                "etc/systemd/system/timers.target.wants/man-db.timer",
            ]
        );
        assert_eq!(enabling(&Rootfs::new()), BTreeSet::new());
    }

    #[test]
    fn what_an_install_enabled_is_taken_back_and_what_was_there_stays() {
        let before_install = [
            "/etc/systemd/system/multi-user.target.wants/nftables.service",
            "/etc/systemd/system/timers.target.wants/fstrim.timer",
        ];
        let mut image = with_links(before_install);
        let before = enabling(&image);
        for link in [
            "/etc/systemd/system/multi-user.target.wants/postgresql.service",
            "/etc/systemd/system/sockets.target.wants/ssh.socket",
            "/etc/systemd/system/smartd.service",
            // systemd's own, which every image has.
            "/etc/systemd/system/getty.target.wants/getty@tty1.service",
            "/etc/systemd/system/multi-user.target.wants/remote-fs.target",
            "/etc/systemd/system/sysinit.target.wants/systemd-pstore.service",
        ] {
            let unit = link.rsplit('/').next().expect("a name");
            image
                .link(link, &format!("/usr/lib/systemd/system/{unit}"))
                .expect("linked");
        }
        let taken = take_back(&mut image, &before).expect("taken back");
        assert_eq!(
            taken,
            ["postgresql.service", "smartd.service", "ssh.socket"],
            "in the order of the links' paths"
        );
        for gone in [
            "/etc/systemd/system/multi-user.target.wants/postgresql.service",
            "/etc/systemd/system/sockets.target.wants/ssh.socket",
            "/etc/systemd/system/smartd.service",
        ] {
            assert!(!image.exists(gone), "{gone} still starts its unit");
        }
        for kept in before_install.iter().chain(&[
            "/etc/systemd/system/getty.target.wants/getty@tty1.service",
            "/etc/systemd/system/multi-user.target.wants/remote-fs.target",
            "/etc/systemd/system/sysinit.target.wants/systemd-pstore.service",
        ]) {
            assert!(image.exists(kept), "{kept} was taken back");
        }
        // Asked again after nothing was installed, nothing goes.
        let before = enabling(&image);
        assert_eq!(
            take_back(&mut image, &before).expect("asked"),
            Vec::<String>::new()
        );
        assert_eq!(enabling(&image), before);
    }

    #[test]
    fn a_link_that_cannot_be_reached_is_refused_naming_the_unit() {
        // A tree put back unchecked, with a link above the target's
        // directory: the link is not taken back through it.
        let mut image = Rootfs::new();
        image
            .restore(
                "/etc/systemd/system/multi-user.target.wants/iperf3.service",
                Entry {
                    content: Content::Symlink("/usr/lib/systemd/system/iperf3.service".to_owned()),
                    ..Entry::file("", 0o777)
                },
            )
            .expect("restored");
        image
            .restore(
                "/etc/systemd/system/multi-user.target.wants",
                Entry {
                    content: Content::Symlink("/elsewhere".to_owned()),
                    ..Entry::file("", 0o777)
                },
            )
            .expect("restored");
        let said = take_back(&mut image, &BTreeSet::new())
            .expect_err("refused")
            .to_string();
        assert!(
            said.contains("taking back iperf3.service, which a package's script enabled"),
            "{said}"
        );
    }

    /// A link's place: in a directory that pulls a unit in, or beside the
    /// units as an alias.
    fn place() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("multi-user.target.wants/".to_owned()),
            Just("sockets.target.wants/".to_owned()),
            Just("ssh.service.requires/".to_owned()),
            Just(String::new()),
        ]
    }

    /// A link that starts a unit: a package's, or systemd's own.
    fn link() -> impl Strategy<Value = String> {
        let unit = prop_oneof![
            "[a-z]{1,6}(\\.service|\\.socket|\\.timer|\\.path)",
            prop::sample::select(crate::systemd::OWN).prop_map(str::to_owned),
        ];
        (place(), unit).prop_map(|(place, unit)| format!("/etc/systemd/system/{place}{unit}"))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn only_what_an_install_made_goes_and_never_systemd_s_own(
            there in prop::collection::btree_set(link(), 0..6),
            made in prop::collection::btree_set(link(), 0..6),
        ) {
            let mut image = with_links(there.iter().map(String::as_str));
            let before = enabling(&image);
            for link in made.difference(&there) {
                let unit = link.rsplit('/').next().expect("a name");
                image
                    .link(link, &format!("/usr/lib/systemd/system/{unit}"))
                    .expect("linked");
            }
            take_back(&mut image, &before).expect("taken back");
            for link in &there {
                prop_assert!(image.exists(link), "{} was there before and went", link);
            }
            for link in made.difference(&there) {
                let own = crate::systemd::OWN
                    .iter()
                    .any(|unit| link.ends_with(&format!("/{unit}")));
                prop_assert_eq!(image.exists(link), own, "{}", link);
            }
        }
    }
}
